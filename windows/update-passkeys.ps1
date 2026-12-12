#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Replace the passkeys this PC accepts approvals from (after adding or removing a passkey).
.EXAMPLE
  & "C:\Program Files\FamilyElevate\update-passkeys.ps1" -Passkeys FEPK1....
.NOTES
  Get the bundle on the server with `elevate export-passkeys`. Compare the fingerprint printed
  here with the one it prints. Restarts the agent; pending requests carry on.
#>
param([Parameter(Mandatory)][string]$Passkeys)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'FamilyElevate.Common.psm1') -Force
$Paths = Get-FEPaths
$TaskName = 'FamilyElevate Agent'

$pinned = ConvertFrom-FEPasskeyBundle $Passkeys
$config = Read-FEJson $Paths.Config
if (-not $config) { throw "Family Elevate isn't installed here ($($Paths.Config) missing)" }

Write-Host 'Passkeys allowed to approve:'
$pinned.keys | ForEach-Object { Write-Host ('  {0}  ({1}...)' -f $_.label, $_.id.Substring(0, 12)) }
Write-Host "Fingerprint: $(Get-FEPasskeyFingerprint $pinned)"

if (Test-FEHasProp $config 'Passkeys') { $config.Passkeys = $pinned }
else { $config | Add-Member -NotePropertyName Passkeys -NotePropertyValue $pinned }
Write-FEJsonAtomic -Path $Paths.Config -Object $config
Set-FEExactAcl -Path $Paths.Config -Rules (Get-FEDataRules)

Initialize-FELog -LogDir $Paths.Logs -Name 'install.log'
Write-FELog "Pinned passkeys updated ($(@($pinned.keys).Count) key(s), fingerprint $(Get-FEPasskeyFingerprint $pinned))" -EventId 1000

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName
    Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
        Where-Object { $_.CommandLine -like '*FamilyElevate\Agent.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-ScheduledTask -TaskName $TaskName
    Write-Host 'Agent restarted.' -ForegroundColor Green
}
