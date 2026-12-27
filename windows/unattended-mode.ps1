#Requires -Version 5.1
<#
.SYNOPSIS
  Unattended mode: every UAC prompt on this PC asks for approval on the phone by itself.
.EXAMPLE
  & "C:\Program Files\FamilyElevate\unattended-mode.ps1" -On
.NOTES
  On:  the "Request admin approval" tile is picked and sent as soon as a UAC prompt opens, for
       standard users and administrators. Administrators get that prompt instead of Yes/No
       (Windows policy ConsentPromptBehaviorAdmin = 1), and an approved program runs as
       FamilyElevateAdmin. A passkey approval is still needed every time.
       Typing an administrator's own password in the prompt still works, e.g. when offline.
  Off: puts the previous Windows setting back.
  With neither, shows whether it's on. -On and -Off need an administrator.
#>
param([switch]$On, [switch]$Off)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'FamilyElevate.Common.psm1') -Force
if ($On -and $Off) { throw 'Use -On or -Off, not both' }
if ($On -or $Off) {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this as an administrator' }
}
if ($On) {
    if (-not (Get-FECredentialProviderDll) -or -not (Test-Path -LiteralPath (Get-FEPaths).UacAccount)) {
        throw 'The UAC prompt tile is not set up on this PC. Run set-uac-account.ps1 first.'
    }
    if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA -eq 0) {
        throw 'UAC is turned off on this PC, so there are no prompts to approve. Turn it on first.'
    }
    Enable-FEUnattended
}
if ($Off) { Disable-FEUnattended }
if (Test-FEUnattended) { Write-Host 'Unattended mode is ON: every UAC prompt asks for approval on the phone.' -ForegroundColor Green }
else { Write-Host 'Unattended mode is off.' }
