#Requires -Version 5.1
<#
.SYNOPSIS
  Install the Family Elevate agent with a one-time install code. No copy of the repository needed.
.DESCRIPTION
  The account page (Family PCs) gives you a downloadable installer, or this command to paste into
  Windows PowerShell opened as an administrator:

    & ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing 'https://elevate.example.com/agent/setup.ps1'))) -ServerUrl 'https://elevate.example.com' -Code 'XXXXX-XXXXX-XXXXX-XXXXX'

  It trades the code for this PC's device secret, its passkey bundle and the agent files, checks
  each file's SHA-256, and runs install.ps1. The code works once and expires after 24 hours.
  The secret goes straight to install.ps1 (in this process); it is never shown or written here.
#>
param(
    [Parameter(Mandatory)][string]$ServerUrl,
    [Parameter(Mandatory)][string]$Code
)

$ErrorActionPreference = 'Stop'
function Say([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this as an administrator: right-click Windows PowerShell and choose "Run as administrator".'
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run this from 64-bit Windows PowerShell.' }

$ServerUrl = $ServerUrl.TrimEnd('/')
$uri = $null
if (-not [Uri]::TryCreate($ServerUrl, 'Absolute', [ref]$uri)) { throw "ServerUrl is not a URL: $ServerUrl" }
$isLocal = $uri.Host -in 'localhost', '127.0.0.1'
if ($uri.Scheme -ne 'https' -and -not ($uri.Scheme -eq 'http' -and $isLocal)) { throw 'ServerUrl must be https://' }
if ($uri.AbsolutePath -ne '/') { throw 'ServerUrl must not include a path' }

# The files below are written by this script, but the default policy (Restricted) would still
# refuse to run them. This only affects this PowerShell window.
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

Say "Fetching the agent from $ServerUrl"
try {
    $r = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$ServerUrl/agent/claim" -ContentType 'application/json' `
        -Body (@{ code = $Code } | ConvertTo-Json -Compress)
} catch {
    $status = $null
    if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
    if ($status -eq 401) { throw 'That install code is wrong, already used or expired. Make a new one on the account page: Family PCs > New install code.' }
    if ($status -eq 409) { throw 'Nobody can approve for this PC yet. Check its approvers on the account page.' }
    throw "Could not reach $ServerUrl ($($_.Exception.Message))"
}

if ($r.server_url -ne $ServerUrl) { throw "The server answered for $($r.server_url), not $ServerUrl" }
foreach ($k in 'device_id', 'device_secret', 'passkeys', 'files') {
    if (-not $r.$k) { throw "The server's answer is missing $k" }
}

$expected = 'install.ps1', 'FamilyElevate.Common.psm1', 'FamilyElevate.User.psm1', 'Agent.ps1', 'Notifier.ps1',
    'RequestAdmin.ps1', 'RequestAdmin.vbs', 'uninstall.ps1', 'update-passkeys.ps1', 'set-uac-account.ps1',
    'unattended-mode.ps1', 'update-key.json'
$optional = @('FamilyElevateCP.dll', 'agent-manifest.json', 'agent-manifest.sig')   # the UAC prompt tile; a release's signed file list
$dir = Join-Path ([IO.Path]::GetTempPath()) ('FamilyElevate-setup-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir -Force | Out-Null
try {
    $sha = [Security.Cryptography.SHA256]::Create()
    $seen = @{}
    foreach ($f in $r.files) {
        if (($expected + $optional) -notcontains $f.name -or $seen.ContainsKey($f.name)) { throw "Unexpected file from the server: $($f.name)" }
        $bytes = [Convert]::FromBase64String($f.data)
        $hash = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
        if ($hash -ne $f.sha256) { throw "$($f.name) arrived damaged (SHA-256 mismatch); run the installer again" }
        [IO.File]::WriteAllBytes((Join-Path $dir $f.name), $bytes)
        $seen[$f.name] = $true
    }
    foreach ($n in $expected) { if (-not $seen.ContainsKey($n)) { throw "The server did not send $n" } }

    Say "Installing Family Elevate as '$($r.device_name)'"
    & (Join-Path $dir 'install.ps1') -ServerUrl $r.server_url -DeviceId $r.device_id -DeviceSecret $r.device_secret -Passkeys $r.passkeys
    Write-Host ''
    Write-Host "Done. The passkey fingerprint above must be $($r.fingerprint), as on the account page." -ForegroundColor Green
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
