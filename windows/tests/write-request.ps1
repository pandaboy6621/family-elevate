# Runs AS the standard test user (Start-Process -Credential). Drops a request file into the queue
# the way the Request UI will, and probes what the user can and can't access.
param(
    [string]$ClientRef = ([guid]::NewGuid().ToString()),
    [string]$Reason = 'Integration test request',
    [int]$Minutes = 1,
    [string]$ClaimSid,          # default: own SID
    [string]$ClaimName,         # default: own name
    [string]$ResultFile         # probe results (JSON) go here
)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$data = Join-Path $env:ProgramData 'FamilyElevate'
$res = [ordered]@{ user = $me.Name; sid = $me.User.Value; wrote = $false; error = $null }
try {
    $obj = [ordered]@{
        client_ref = $ClientRef
        user_sid = $(if ($ClaimSid) { $ClaimSid } else { $me.User.Value })
        windows_user = $(if ($ClaimName) { $ClaimName } else { $me.Name })
        reason = $Reason; minutes = $Minutes; created_utc = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    }
    [IO.File]::WriteAllText((Join-Path $data "queue\$ClientRef.json"), ($obj | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
    $res.wrote = $true
} catch { $res.error = $_.Exception.Message }

function Probe([scriptblock]$sb) { try { & $sb | Out-Null; 'allowed' } catch { 'denied' } }
$res.list_queue = Probe { Get-ChildItem (Join-Path $data 'queue') -ErrorAction Stop }
$res.read_config = Probe { [IO.File]::ReadAllText((Join-Path $data 'config.json')) }
$res.read_state = Probe { [IO.File]::ReadAllText((Join-Path $data 'state.json')) }
$res.write_install = Probe { [IO.File]::WriteAllText((Join-Path $env:ProgramFiles 'FamilyElevate\x.txt'), 'x') }
if ($ResultFile) { ($res | ConvertTo-Json) | Set-Content -LiteralPath $ResultFile -Encoding ASCII }
