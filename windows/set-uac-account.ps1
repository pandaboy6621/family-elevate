#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Set up, repair or remove the hidden FamilyElevateAdmin account the "Request admin approval"
  UAC prompt tile finishes approved prompts as.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File "C:\Program Files\FamilyElevate\set-uac-account.ps1"
.NOTES
  With no options: creates the account if needed, gives it a new random password, stores it for
  the tile and adds the tile to the UAC prompt. Nobody ever needs to know that password; the
  agent changes it after each use, when a timed grant ends and once a day.
  -Remove takes the tile off the UAC prompt and deletes the account and its stored password.
#>
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'FamilyElevate.Common.psm1') -Force
$Paths = Get-FEPaths
if ($Remove) {
    Disable-FEUnattended   # it needs the tile
    Unregister-FECredentialProvider
    Remove-FEUacAccount
    Write-Host 'UAC prompt tile removed, and the FamilyElevateAdmin account and its stored password deleted.' -ForegroundColor Green
    return
}
$n = Initialize-FEUacAccount
$dll = Join-Path $Paths.Install 'FamilyElevateCP.dll'
if (Test-Path -LiteralPath $dll) { Register-FECredentialProvider -DllPath $dll }
Write-Host "OK: approved UAC prompts finish as $n, with a new random password." -ForegroundColor Green
