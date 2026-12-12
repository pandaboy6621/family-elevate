# Runs AS the test user: read own status file (prints JSON or DENIED/MISSING).
param([Parameter(Mandatory)][string]$ClientRef, [Parameter(Mandatory)][string]$ResultFile)
$p = Join-Path $env:ProgramData "FamilyElevate\status\$ClientRef.json"
try { $t = [IO.File]::ReadAllText($p) } catch [IO.FileNotFoundException] { $t = 'MISSING' } catch { $t = 'DENIED' }
Set-Content -LiteralPath $ResultFile -Value $t -Encoding ASCII
