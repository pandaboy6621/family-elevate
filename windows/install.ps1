#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Install the Family Elevate agent on this PC.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerUrl https://elevate.example.com -DeviceId dev_... -DeviceSecret <64 hex> -Passkeys FEPK1....
.NOTES
  Run once as an administrator (e.g. over RustDesk). Re-running upgrades the files and keeps
  state, but keeps the protected-admin list recorded at first install unless -ResetProtectedAdmins.
  The secret is passed on the command line once; it is stored only in config.json (SYSTEM + Administrators).
  -Passkeys is the output of `elevate export-passkeys` on the server: the public keys of the
  passkeys allowed to approve. The agent checks every approval's passkey signature against them.
  Required on first install; on a re-install the pinned passkeys are kept unless given.
#>
param(
    [Parameter(Mandatory)][string]$ServerUrl,
    [Parameter(Mandatory)][string]$DeviceId,
    [Parameter(Mandatory)][string]$DeviceSecret,
    [string]$Passkeys,
    [switch]$ResetProtectedAdmins,
    [switch]$SkipSelfTest,
    [switch]$NoUacTile,     # don't add the "Request admin approval" tile to the UAC prompt
    # The local admin account an approved UAC prompt finishes as (e.g. a parent's). Asked for when
    # not given and none is stored yet; kept on re-install.
    [string]$UacAccount,
    [Security.SecureString]$UacPassword
)

$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
Import-Module (Join-Path $src 'FamilyElevate.Common.psm1') -Force
$Paths = Get-FEPaths

function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

# ------------------------------------------------------------------ validate input

$ServerUrl = $ServerUrl.TrimEnd('/')
$uri = $null
if (-not [Uri]::TryCreate($ServerUrl, 'Absolute', [ref]$uri)) { throw "ServerUrl is not a URL: $ServerUrl" }
$isLocal = $uri.Host -in 'localhost', '127.0.0.1'
if ($uri.Scheme -ne 'https' -and -not ($uri.Scheme -eq 'http' -and $isLocal)) { throw 'ServerUrl must be https:// (http is allowed only for localhost testing)' }
if ($uri.AbsolutePath -ne '/') { throw 'ServerUrl must not include a path' }
if ($DeviceId -cnotmatch '^dev_[A-Za-z0-9_-]{22}$') { throw 'DeviceId should look like dev_ followed by 22 characters' }
if ($DeviceSecret -notmatch '^[0-9a-fA-F]{64}$') { throw 'DeviceSecret should be 64 hex characters' }
$DeviceSecret = $DeviceSecret.ToLowerInvariant()
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run this from 64-bit PowerShell' }
$pinned = $null
if ($Passkeys) {
    $pinned = ConvertFrom-FEPasskeyBundle $Passkeys
} else {
    try { $prev = Read-FEJson $Paths.Config; if ($prev -and (Test-FEHasProp $prev 'Passkeys') -and $prev.Passkeys) { $pinned = $prev.Passkeys } } catch { }
    if (-not $pinned) { throw 'Give -Passkeys (run `elevate export-passkeys` on the server and paste the FEPK1... line)' }
}

# ------------------------------------------------------------------ stop a running agent

$TaskName = 'FamilyElevate Agent'

# With UAC off, every program the user starts while elevated runs as administrator, and
# closing elevated programs at expiry closes all of theirs (Explorer included).
$lua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA
if ($lua -eq 0) {
    Write-Warning 'UAC is turned off on this PC. Turn it on (Control Panel > User Accounts > Change User Account Control settings) before relying on Family Elevate.'
}

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Step 'Stopping existing agent'
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

# ------------------------------------------------------------------ program files

Step "Copying files to $($Paths.Install)"
New-Item -ItemType Directory -Path $Paths.Install -Force | Out-Null
foreach ($f in 'FamilyElevate.Common.psm1', 'Agent.ps1', 'uninstall.ps1', 'update-passkeys.ps1', 'set-uac-account.ps1', 'FamilyElevate.User.psm1', 'RequestAdmin.ps1', 'RequestAdmin.vbs', 'Notifier.ps1') {
    $p = Join-Path $src $f
    if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination $Paths.Install -Force }
}
# The UAC prompt tile: next to the scripts when installed from the server, in credprov\bin in a repo build.
$cpSrc = @((Join-Path $src 'FamilyElevateCP.dll'), (Join-Path $src 'credprov\bin\FamilyElevateCP.dll')) |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$cpDll = Join-Path $Paths.Install 'FamilyElevateCP.dll'
Get-ChildItem -LiteralPath $Paths.Install -Filter 'FamilyElevateCP.dll.*.old' -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
if ($cpSrc -and -not $NoUacTile) { Copy-FELockedFile -Source $cpSrc -Destination $cpDll }
# Users may read and run, never change, the agent code.
Set-FEExactAcl -Path $Paths.Install -Rules ((Get-FEDataRules) + @(New-FERule $UsersSid 'ReadAndExecute'))
Get-ChildItem -LiteralPath $Paths.Install -File | ForEach-Object {
    Set-FEExactAcl -Path $_.FullName -Rules ((Get-FEDataRules) + @(New-FERule $UsersSid 'ReadAndExecute' 'None' 'None'))
}

# ------------------------------------------------------------------ data folders + ACLs

Step "Creating $($Paths.Data) with locked-down permissions"
foreach ($d in $Paths.Data, $Paths.Queue, $Paths.Status, $Paths.Logs) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
Set-FEExactAcl -Path $Paths.Data -Rules (Get-FEDataRules)
Set-FEExactAcl -Path $Paths.Logs -Rules (Get-FEDataRules)
Set-FEExactAcl -Path $Paths.Status -Rules (Get-FEDataRules)
Set-FEExactAcl -Path $Paths.Queue -Rules (Get-FEQueueRules)

# ------------------------------------------------------------------ config + protected admins

$old = $null
try { $old = Read-FEJson $Paths.Config } catch { }
if ($old -and $old.ProtectedAdmins -and -not $ResetProtectedAdmins) {
    $protected = @($old.ProtectedAdmins)
    Step 'Keeping protected administrators recorded at first install'
} else {
    $protected = @(Get-FEAdminMemberSids)
    Step 'Recording current Administrators as protected (never added or removed by the agent)'
}
$protected | ForEach-Object { Write-Host ('      {0}  {1}' -f $_, (ConvertTo-FEAccountName $_)) }

Step 'Pinning passkeys allowed to approve'
$pinned.keys | ForEach-Object { Write-Host ('      {0}  ({1}...)' -f $_.label, $_.id.Substring(0, 12)) }
Write-Host "      Fingerprint: $(Get-FEPasskeyFingerprint $pinned)  (compare with: elevate export-passkeys)"
$pinnedOrigin = [Uri]$pinned.origin
if ($pinnedOrigin.Host -ne $uri.Host -and -not ($isLocal -and $pinnedOrigin.Host -eq 'localhost')) {
    Write-Warning "Passkeys are for $($pinned.origin) but the server URL is $ServerUrl. Approvals will be refused if these don't belong together."
}

$config = [ordered]@{
    ServerUrl       = $ServerUrl
    DeviceId        = $DeviceId
    DeviceSecret    = $DeviceSecret
    Passkeys        = $pinned
    ProtectedAdmins = $protected
    InstalledUtc    = (Get-FEUnixTime)
}
Write-FEJsonAtomic -Path $Paths.Config -Object ([pscustomobject]$config)
Set-FEExactAcl -Path $Paths.Config -Rules (Get-FEDataRules)

# ------------------------------------------------------------------ event log source

if (-not [Diagnostics.EventLog]::SourceExists('FamilyElevate')) {
    Step 'Registering Event Log source FamilyElevate (Application log)'
    New-EventLog -LogName Application -Source FamilyElevate
}
Initialize-FELog -LogDir $Paths.Logs -Name 'install.log'
Write-FELog "Installed/updated agent for device $DeviceId, server $ServerUrl" -EventId 1000

# ------------------------------------------------------------------ self-test before starting

if (-not $SkipSelfTest) {
    Step 'Self-test: contacting the server with this device key'
    $cfgObj = [pscustomobject]$config
    # A well-formed id that doesn't exist: 404 means our signature was accepted, 401 means it wasn't.
    $r = Invoke-FEApi -Config $cfgObj -Method GET -Path '/api/requests/AAAAAAAAAAAAAAAAAAAAAA'
    switch ($r.Status) {
        404 { Write-Host '      OK: server reachable and device key accepted' -ForegroundColor Green }
        401 { throw 'Self-test failed: server rejected the device key. Check DeviceId/DeviceSecret, that the device is not revoked, and that the PC clock is correct.' }
        0 { throw "Self-test failed: could not reach $ServerUrl ($($r.Error))" }
        default { throw "Self-test failed: unexpected HTTP $($r.Status)" }
    }
}

# ------------------------------------------------------------------ scheduled task

<#
  One SYSTEM task with two triggers:
    - At startup: start the long-running loop (which first removes anything past expiry).
    - Every minute: watchdog. If the loop is still running, Task Scheduler ignores the new
      instance (MultipleInstances = IgnoreNew); if it died, this restarts it within a minute.
#>
Step "Registering scheduled task '$TaskName'"
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $Paths.Install 'Agent.ps1'))
$atStartup = New-ScheduledTaskTrigger -AtStartup
$watchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($atStartup, $watchdog) -Principal $principal `
    -Settings $settings -Description 'Family Elevate: temporary admin rights approved by passkey' -Force | Out-Null

Step 'Starting agent'
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 3
$state = (Get-ScheduledTask -TaskName $TaskName).State
if ($state -ne 'Running') { throw "Agent task is '$state', expected Running. See $($Paths.Logs)\agent.log" }
Write-Host '      OK: agent running' -ForegroundColor Green

# ------------------------------------------------------------------ Start Menu shortcut (request UI)

$ui = Join-Path $Paths.Install 'RequestAdmin.vbs'
if (Test-Path -LiteralPath $ui) {
    Step 'Creating Start Menu shortcut for all users'
    $lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Request Admin Access.lnk'
    $sh = New-Object -ComObject WScript.Shell
    $s = $sh.CreateShortcut($lnk)
    $s.TargetPath = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $s.Arguments = '"' + $ui + '"'
    $s.WorkingDirectory = $Paths.Install
    $s.IconLocation = (Join-Path $env:SystemRoot 'System32\imageres.dll') + ',73'
    $s.Description = 'Ask for temporary administrator access'
    $s.Save()

    # Notifier at sign-in: shows the outcome of a request that finished while signed out
    # (e.g. admin removed after a restart) and keeps toasting if a grant is still running.
    # It exits straight away when there's nothing to tell.
    Step 'Creating sign-in notifier shortcut for all users'
    $n = $sh.CreateShortcut((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp\Family Elevate Notifier.lnk'))
    $n.TargetPath = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $n.Arguments = '"' + $ui + '" notifier'
    $n.WorkingDirectory = $Paths.Install
    $n.Description = 'Family Elevate notifications'
    $n.Save()
}

# ------------------------------------------------------------------ UAC prompt tile

if ($NoUacTile) {
    if (Get-FECredentialProviderDll) { Step 'Removing the UAC prompt tile (-NoUacTile)'; Unregister-FECredentialProvider }
} elseif (Test-Path -LiteralPath $cpDll) {
    $canAsk = -not [Console]::IsInputRedirected
    if (-not $UacAccount -and -not (Test-Path -LiteralPath $Paths.UacAccount) -and $canAsk) {
        Write-Host ''
        Write-Host 'The UAC prompt tile finishes an approved admin prompt as an administrator account on this PC,'
        Write-Host 'so the family member never types a password. Its password is stored encrypted, readable only by'
        Write-Host 'SYSTEM and Administrators.'
        $UacAccount = Read-Host 'Admin account to use (for example Dad; press Enter to skip the tile)'
    }
    if ($UacAccount) {
        for ($try = 1; ; $try++) {
            $pw = if ($UacPassword) { $UacPassword } else { Read-Host "Password for $UacAccount" -AsSecureString }
            try {
                $n = Set-FEUacAccount -User $UacAccount -Password $pw
                Write-Host "      OK: the UAC prompt will finish as $n" -ForegroundColor Green
                break
            } catch {
                if ($UacPassword) { throw "UAC prompt admin account: $($_.Exception.Message)" }
                Write-Warning $_.Exception.Message
                if ($try -ge 3 -or -not $canAsk) { break }
            }
        }
    }
    if (Test-Path -LiteralPath $Paths.UacAccount) {
        Step 'Adding "Request admin approval" to the UAC prompt'
        Register-FECredentialProvider -DllPath $cpDll
    } else {
        if (Get-FECredentialProviderDll) { Unregister-FECredentialProvider }
        Write-Warning 'No admin account set for the UAC prompt tile, so it was not added. Add it later with set-uac-account.ps1 in the install folder.'
    }
} else {
    Write-Warning 'FamilyElevateCP.dll not found: the UAC prompt tile was not installed (the Start Menu shortcut still works).'
}

Write-Host ''
Write-Host 'Family Elevate installed.' -ForegroundColor Green
Write-Host "  Logs:   $($Paths.Logs)"
Write-Host '  Events: Event Viewer > Windows Logs > Application, source FamilyElevate'
