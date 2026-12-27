#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Remove Family Elevate: stop the agent, take away any temporary admin it granted, delete files.
.NOTES
  Group membership is restored from state.json: everyone the agent added is removed, protected
  (pre-existing) administrators are never touched. Run from the install folder or the repo.
#>
param([switch]$KeepLogs)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
Import-Module (Join-Path $here 'FamilyElevate.Common.psm1') -Force
$Paths = Get-FEPaths
$TaskName = 'FamilyElevate Agent'

function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Step 'Stopping and removing the agent task'
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
# Make sure no agent process survives (it holds the state file).
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
    Where-Object { $_.CommandLine -like '*FamilyElevate\Agent.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

$protected = @()
$cfg = $null
try { $cfg = Read-FEJson $Paths.Config; if ($cfg) { $protected = @($cfg.ProtectedAdmins) } } catch { }

# Best effort: the server raises an alert for grants that never report back.
function Send-Report([string]$RequestId, $Body) {
    if (-not $cfg -or -not $RequestId) { return }
    try {
        $r = Invoke-FEApi -Config $cfg -Method POST -Path "/api/requests/$RequestId/report" -Body $Body -TimeoutSec 10
        if ($r.Status -ne 200) { Write-Warning "Report for $RequestId not delivered (HTTP $($r.Status))" }
    } catch { Write-Warning "Report for $RequestId not delivered: $($_.Exception.Message)" }
}

Step 'Removing temporary administrators granted by the agent'
$state = $null
try { $state = Read-FEJson $Paths.State } catch { Write-Warning "state.json unreadable: $($_.Exception.Message)" }
$failed = 0
if ($state -and $state.elevations) {
    foreach ($e in @($state.elevations)) {
        if ($protected -contains $e.sid) { continue }
        try {
            Remove-FEAdmin $e.sid
            Write-Host "      removed $($e.user)"
            try { Write-EventLog -LogName Application -Source FamilyElevate -EventId 1003 -Message "Uninstall: removed $($e.user) from Administrators" } catch { }
            $closed = @()
            try { $closed = @(Stop-FEElevatedProcesses -Sid $e.sid) } catch { }
            if ($closed.Count) { Write-Host "      closed $($closed.Count) elevated program(s): $($closed -join ', ')" }
            $linger = @(); try { $linger = @(Get-FEAdminCapableSessions -Sid $e.sid) } catch { }
            if ($linger.Count) { Write-Warning "$($e.user) signed in while an administrator and can still approve admin prompts until they sign out." }
            try { Send-Report $e.request_id (New-FEGrantReport -RequestId $e.request_id -Outcome removed -Detail 'uninstalled' -Closed $closed -Lingering $linger) } catch { }
        } catch {
            $failed++
            Write-Warning "Could not remove $($e.user) ($($e.sid)): $($_.Exception.Message)"
        }
    }
} else {
    Write-Host '      none active'
}
if ($state -and $state.PSObject.Properties.Name -contains 'reports') {
    foreach ($q in @($state.reports)) { if ($q) { Send-Report $q.request_id $q.body } }
}
if ($failed) { throw "$failed account(s) could not be removed from Administrators; fix that before deleting state. Nothing else was removed." }

if (Test-FEUnattended) { Step 'Turning off unattended mode'; Disable-FEUnattended }
if (Get-FECredentialProviderDll) { Step 'Removing the UAC prompt tile'; Unregister-FECredentialProvider }
Step 'Removing the FamilyElevateAdmin account'
try { Remove-FEUacAccount } catch { Write-Warning "Could not remove FamilyElevateAdmin: $($_.Exception.Message)" }
Remove-Item -Path 'HKLM:\SOFTWARE\FamilyElevate' -Recurse -Force -ErrorAction SilentlyContinue

$lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Request Admin Access.lnk'
if (Test-Path -LiteralPath $lnk) { Step 'Removing Start Menu shortcut'; Remove-Item -LiteralPath $lnk -Force }
$notify = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp\Family Elevate Notifier.lnk'
if (Test-Path -LiteralPath $notify) { Remove-Item -LiteralPath $notify -Force }

Step "Deleting $($Paths.Data)"
if ($KeepLogs -and (Test-Path -LiteralPath $Paths.Logs)) {
    Get-ChildItem -LiteralPath $Paths.Data -Force | Where-Object { $_.FullName -ne $Paths.Logs } | Remove-Item -Recurse -Force
} elseif (Test-Path -LiteralPath $Paths.Data) {
    Remove-Item -LiteralPath $Paths.Data -Recurse -Force
}

Step "Deleting $($Paths.Install)"
if (Test-Path -LiteralPath $Paths.Install) {
    # This script may be running from there; Windows lets us delete the other files.
    Get-ChildItem -LiteralPath $Paths.Install -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Paths.Install -Recurse -Force -ErrorAction SilentlyContinue
}

if ([Diagnostics.EventLog]::SourceExists('FamilyElevate')) {
    Write-EventLog -LogName Application -Source FamilyElevate -EventId 1000 -Message 'Family Elevate uninstalled' -ErrorAction SilentlyContinue
    Remove-EventLog -Source FamilyElevate
}

Write-Host 'Family Elevate removed.' -ForegroundColor Green
