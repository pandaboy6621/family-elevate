# CI entry point: start a local elevate-server, register a device, run the integration test.
# One step on purpose: the Actions runner kills background processes when a step ends.
param([Parameter(Mandatory)][string]$ServerDir)
$ErrorActionPreference = 'Stop'
$env:DB_PATH = Join-Path $env:RUNNER_TEMP 'elevate.db'
$env:RP_ID = 'localhost'; $env:ORIGIN = 'http://localhost:3000'; $env:PORT = '3000'; $env:HOST = '127.0.0.1'
$env:ELEVATE_URL = 'http://127.0.0.1:3000'
$env:ENROLL_TOKEN = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$phoneFile = Join-Path $env:RUNNER_TEMP 'ci-phone.json'
$outLog = Join-Path $env:RUNNER_TEMP 'server.out'
$errLog = Join-Path $env:RUNNER_TEMP 'server.err'

$server = Start-Process -FilePath node -ArgumentList 'dist/index.js' -WorkingDirectory $ServerDir -WindowStyle Hidden `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru
$code = 1
try {
    $up = $false
    for ($i = 0; $i -lt 30 -and -not $up; $i++) {
        try { Invoke-RestMethod http://127.0.0.1:3000/healthz | Out-Null; $up = $true } catch { Start-Sleep 1 }
    }
    if (-not $up) { throw 'server did not start' }

    Push-Location $ServerDir
    try { $out = node dist/cli.js add-device 'CI runner' } finally { Pop-Location }
    $id = ($out | Select-String 'DeviceId:\s+(\S+)').Matches[0].Groups[1].Value
    $secret = ($out | Select-String 'DeviceSecret:\s+(\S+)').Matches[0].Groups[1].Value
    Write-Output "::add-mask::$secret"

    # Enroll a software passkey through the real /enroll page, then export the bundle PCs pin.
    Push-Location $ServerDir
    try {
        $o = & npx --no-install tsx scripts/ci-tool.ts setup-passkey $phoneFile
        if ($LASTEXITCODE -ne 0) { throw "setup-passkey failed: $o" }
        $bundle = @(node dist/cli.js export-passkeys) | Where-Object { $_ -like 'FEPK1.*' } | Select-Object -First 1
    } finally { Pop-Location }
    if (-not $bundle) { throw 'export-passkeys produced no bundle' }

    & (Join-Path $PSScriptRoot 'integration.ps1') -ServerUrl 'http://127.0.0.1:3000' -DeviceId $id -DeviceSecret $secret -ServerDir $ServerDir `
        -Passkeys $bundle -PhoneFile $phoneFile
    $code = $LASTEXITCODE
    if ($code -eq 0) {
        & (Join-Path $PSScriptRoot 'setup-test.ps1') -ServerDir $ServerDir -Origin $env:ORIGIN
        $code = $LASTEXITCODE
    }
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Write-Host '----- server log (tail) -----'
    Get-Content $outLog, $errLog -ErrorAction SilentlyContinue | Select-Object -Last 40
}
exit $code
