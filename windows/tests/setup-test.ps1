# End-to-end test of installing without the repository: the downloadable .cmd installer, then a
# reinstall with the pasted one-liner (both fetch setup.ps1 and the agent from the server), and a
# used code being refused. Runs after integration.ps1 has uninstalled the agent.
param(
    [Parameter(Mandatory)][string]$ServerDir,
    [Parameter(Mandatory)][string]$Origin
)
$ErrorActionPreference = 'Stop'
$failures = 0
function Assert($cond, [string]$name) {
    if ($cond) { Write-Host "  ok   $name" -ForegroundColor Green } else { Write-Host "  FAIL $name" -ForegroundColor Red; $script:failures++ }
}
function CiTool([string[]]$a) {
    Push-Location $ServerDir
    try { $o = & npx --no-install tsx scripts/ci-tool.ts @a; if ($LASTEXITCODE -ne 0) { throw "ci-tool $($a[0]) failed: $o" } } finally { Pop-Location }
    $o | ConvertFrom-Json
}
function ConfigDeviceId { (Get-Content -Raw (Join-Path $env:ProgramData 'FamilyElevate\config.json') | ConvertFrom-Json).DeviceId }

Push-Location $ServerDir
try { $out = node dist/cli.js add-device 'CI setup test' } finally { Pop-Location }
$id = ($out | Select-String 'DeviceId:\s+(\S+)').Matches[0].Groups[1].Value
$task = 'FamilyElevate Agent'

Write-Host '== 1. downloadable .cmd installer'
$cmdFile = Join-Path $env:RUNNER_TEMP 'FamilyElevate-Install-CI.cmd'
$c1 = CiTool @('install-code', $id, $cmdFile)
$log = cmd.exe /c "`"$cmdFile`" < NUL" 2>&1 | Out-String
Write-Host $log
Assert ($log -match 'Done\. The passkey fingerprint') '.cmd ran setup.ps1 to the end'
Assert ([bool](Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) 'agent task registered'
Assert ((ConfigDeviceId) -eq $id) 'config has the device id'
Assert (Test-Path (Join-Path $env:ProgramFiles 'FamilyElevate\update-passkeys.ps1')) 'helper scripts installed'
$cpInproc = 'HKLM:\SOFTWARE\Classes\CLSID\{9A504CC6-B067-4022-AEB4-FB4A87E06798}\InprocServer32'
Assert (Test-Path (Join-Path $env:ProgramFiles 'FamilyElevate\FamilyElevateCP.dll')) 'UAC prompt tile sent by the server'
Assert (Test-Path (Join-Path $env:ProgramFiles 'FamilyElevate\set-uac-account.ps1')) 'set-uac-account.ps1 installed'
Assert (Test-Path -LiteralPath $cpInproc) 'UAC prompt tile added without asking anything'
$fa = Get-LocalUser -Name FamilyElevateAdmin -ErrorAction SilentlyContinue
Assert ($fa -and $fa.Enabled) 'FamilyElevateAdmin account made by the installer'
Assert (-not (Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'FamilyElevate-setup-*' -Directory -ErrorAction SilentlyContinue)) 'temporary files removed'

Write-Host '== 2. used code is refused'
$refused = $false
try { & ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing "$Origin/agent/setup.ps1"))) -ServerUrl $Origin -Code $c1.code } catch { $refused = $_.Exception.Message -match 'already used or expired' }
Assert $refused 'second use of the code fails with a clear message'

Write-Host '== 3. manual one-liner (reinstall)'
$c2 = CiTool @('install-code', $id, (Join-Path $env:RUNNER_TEMP 'unused.cmd'))
Invoke-Expression $c2.command
Assert ((ConfigDeviceId) -eq $id) 'reinstalled with the pasted command'
Assert ((Get-ScheduledTask -TaskName $task).State -ne 'Disabled') 'agent task still enabled'
Assert (@(Get-LocalUser | Where-Object Name -eq 'FamilyElevateAdmin').Count -eq 1) 'reinstall reuses FamilyElevateAdmin'

Write-Host '== 4. uninstall'
& (Join-Path $env:ProgramFiles 'FamilyElevate\uninstall.ps1')
Assert (-not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) 'uninstalled'
Assert (-not (Test-Path -LiteralPath $cpInproc)) 'UAC prompt tile removed'
Assert (-not (Get-LocalUser -Name FamilyElevateAdmin -ErrorAction SilentlyContinue)) 'FamilyElevateAdmin removed'

if ($failures) { Write-Host "$failures setup check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'Setup tests passed' -ForegroundColor Green
exit 0
