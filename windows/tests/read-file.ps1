# Runs AS the test user: exit 0 if the file can be read, 3 if not.
param([Parameter(Mandatory)][string]$Path)
try { [IO.File]::ReadAllBytes($Path) | Out-Null; exit 0 } catch { exit 3 }
