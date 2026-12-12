#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Set (or change) the admin account the "Request admin approval" UAC prompt tile finishes as.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File "C:\Program Files\FamilyElevate\set-uac-account.ps1" -User Dad
.NOTES
  Run it again after changing that account's password, or approved prompts will fail to finish.
  -Remove takes the tile off the UAC prompt and deletes the stored password.
#>
param([string]$User, [switch]$Remove)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'FamilyElevate.Common.psm1') -Force
$Paths = Get-FEPaths
if ($Remove) {
    Unregister-FECredentialProvider
    Remove-Item -LiteralPath $Paths.UacAccount -Force -ErrorAction SilentlyContinue
    Write-Host 'UAC prompt tile removed and the stored password deleted.' -ForegroundColor Green
    return
}
if (-not $User) { $User = Read-Host 'Admin account to use (for example Dad)' }
$pw = Read-Host "Password for $User" -AsSecureString
$n = Set-FEUacAccount -User $User -Password $pw
$dll = Join-Path $Paths.Install 'FamilyElevateCP.dll'
if (Test-Path -LiteralPath $dll) { Register-FECredentialProvider -DllPath $dll }
Write-Host "OK: approved UAC prompts will finish as $n." -ForegroundColor Green
