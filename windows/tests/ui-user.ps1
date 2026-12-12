# Runs AS the standard test user, using the INSTALLED user-side code (Program Files):
#   -Mode submit : what the Request Admin window's "Send request" button does; writes {ref} to ResultFile
#   -Mode notify : one notifier pass; writes the toasts it would show to ResultFile
param(
    [Parameter(Mandatory)][ValidateSet('submit', 'notify')][string]$Mode,
    [Parameter(Mandatory)][string]$UserRoot,
    [Parameter(Mandatory)][string]$ResultFile,
    [string]$Reason = 'Integration test request',
    [int]$Minutes = 15
)
$ErrorActionPreference = 'Stop'
$inst = Join-Path $env:ProgramFiles 'FamilyElevate'
if ($Mode -eq 'submit') {
    Import-Module (Join-Path $inst 'FamilyElevate.User.psm1') -Force
    $paths = Get-FEUserPaths -UserRoot $UserRoot
    $ref = Submit-FERequest -Reason $Reason -Minutes $Minutes -Paths $paths
    [IO.File]::WriteAllText($ResultFile, (@{ ref = $ref } | ConvertTo-Json))
} else {
    & (Join-Path $inst 'Notifier.ps1') -Once -PlanFile $ResultFile -UserRoot $UserRoot
}
