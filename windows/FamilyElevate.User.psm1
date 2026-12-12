# Family Elevate - helpers for the parts that run as the signed-in (standard) user:
# the Request Admin window and the background notifier. Windows PowerShell 5.1, ASCII only.
#
# The user can create files in the queue and read their own status files by name, but cannot
# list either folder. So each user keeps their own list of requests (client_ref + when) in
# %LOCALAPPDATA%\FamilyElevate\requests.json, and the notifier follows those.

Set-StrictMode -Version 2.0

$script:RefPattern = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
$script:Durations = @(15, 30, 60)
# States the agent writes that still change later.
$script:OpenStates = @('submitting', 'pending', 'active')
# How long a request may show no status file before we give up on it (agent not running).
$script:NoPickupSeconds = 120
# Forget finished requests after this long.
$script:KeepSeconds = 2 * 86400

function Get-FEUserPaths {
    param([string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'),
          [string]$UserRoot = (Join-Path $env:LOCALAPPDATA 'FamilyElevate'))
    [pscustomobject]@{
        Queue   = Join-Path $DataRoot 'queue'
        Status  = Join-Path $DataRoot 'status'
        User    = $UserRoot
        Tracked = Join-Path $UserRoot 'requests.json'
    }
}

function Get-FENow { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function Get-FEDurations { $script:Durations }

function Test-FEReason {
    <# Returns $null when fine, otherwise a short message for the window. #>
    param([string]$Reason)
    $r = ([string]$Reason).Trim()
    if ($r.Length -lt 10) { return "Please write at least 10 characters ($($r.Length) so far)." }
    if ($r.Length -gt 500) { return "Please keep it under 500 characters ($($r.Length) now)." }
    $null
}

function New-FERequestObject {
    <# The queue file contents. The agent checks the file owner against user_sid and windows_user. #>
    param([Parameter(Mandatory)][string]$Reason, [Parameter(Mandatory)][int]$Minutes,
          [string]$ClientRef = ([guid]::NewGuid().ToString()), [long]$Now = (Get-FENow))
    $bad = Test-FEReason $Reason
    if ($bad) { throw $bad }
    if ($script:Durations -notcontains $Minutes) { throw "Duration must be one of $($script:Durations -join ', ') minutes." }
    if ($ClientRef -notmatch $script:RefPattern) { throw 'Bad client_ref' }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    [ordered]@{
        client_ref = $ClientRef; user_sid = $me.User.Value; windows_user = $me.Name
        reason = $Reason.Trim(); minutes = $Minutes; created_utc = $Now
    }
}

function Read-FETracked {
    param([Parameter(Mandatory)]$Paths)
    try {
        if (-not (Test-Path -LiteralPath $Paths.Tracked)) { return @() }
        $j = [IO.File]::ReadAllText($Paths.Tracked) | ConvertFrom-Json
        @($j | Where-Object { $_ -and ([string]$_.client_ref) -match $script:RefPattern })
    } catch { @() }
}

function Save-FETracked {
    param([Parameter(Mandatory)]$Paths, [object[]]$Items = @())
    if (-not (Test-Path -LiteralPath $Paths.User)) { New-Item -ItemType Directory -Path $Paths.User -Force | Out-Null }
    $tmp = "$($Paths.Tracked).tmp"
    $json = if (@($Items).Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($Items) -Depth 5 }
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding $false))
    if (Test-Path -LiteralPath $Paths.Tracked) { [IO.File]::Replace($tmp, $Paths.Tracked, [NullString]::Value) }
    else { [IO.File]::Move($tmp, $Paths.Tracked) }
}

function Submit-FERequest {
    <# Writes the queue file and starts tracking it. Returns the client_ref. #>
    param([Parameter(Mandatory)][string]$Reason, [Parameter(Mandatory)][int]$Minutes, [Parameter(Mandatory)]$Paths)
    $obj = New-FERequestObject -Reason $Reason -Minutes $Minutes
    $json = $obj | ConvertTo-Json
    # Written in one go; the agent ignores files younger than 2 seconds. (Users can't rename or
    # delete in the queue, so no write-then-rename.)
    $final = Join-Path $Paths.Queue "$($obj.client_ref).json"
    [IO.File]::WriteAllText($final, $json, (New-Object Text.UTF8Encoding $false))
    Add-FETracked $Paths $obj.client_ref $obj.created_utc $obj.minutes
    $obj.client_ref
}

function Add-FETracked {
    <# Starts following a request (Start Menu window or the UAC prompt tile). Ignores repeats and bad input. #>
    param([Parameter(Mandatory)]$Paths, [Parameter(Mandatory)][string]$ClientRef, [long]$CreatedUtc, [int]$Minutes)
    if ($ClientRef -notmatch $script:RefPattern -or $script:Durations -notcontains $Minutes) { return }
    $old = @(Read-FETracked $Paths)
    if (@($old | Where-Object { $_.client_ref -eq $ClientRef }).Count) { return }
    Save-FETracked $Paths ($old + [pscustomobject]@{ client_ref = $ClientRef; created_utc = $CreatedUtc; minutes = $Minutes; notified = '' })
}

function Read-FEStatus {
    <# The agent's status file for one request, or $null if it isn't there (yet). #>
    param([Parameter(Mandatory)]$Paths, [Parameter(Mandatory)][string]$ClientRef)
    if ($ClientRef -notmatch $script:RefPattern) { return $null }
    try { [IO.File]::ReadAllText((Join-Path $Paths.Status "$ClientRef.json")) | ConvertFrom-Json } catch { $null }
}

function Get-FEProp { param($Obj, [string]$Name, $Default = $null)
    if ($null -ne $Obj -and $Obj.PSObject.Properties.Name -contains $Name -and $null -ne $Obj.$Name) { $Obj.$Name } else { $Default }
}

function Format-FELocalTime {
    param([long]$Utc)
    if ($Utc -le 0) { return '' }
    [DateTimeOffset]::FromUnixTimeSeconds($Utc).ToLocalTime().ToString('t')
}

function Get-FEStatusKey {
    <# One word for where a request is. 'ending' = active with the 5-minute warning. 'lost' = never picked up. #>
    param($Status, [long]$CreatedUtc = 0, [long]$Now = (Get-FENow))
    if ($null -eq $Status) {
        if ($CreatedUtc -gt 0 -and ($Now - $CreatedUtc) -gt $script:NoPickupSeconds) { return 'lost' }
        return 'sending'
    }
    $s = [string](Get-FEProp $Status 'state' '')
    if ($s -eq 'active' -and (Get-FEProp $Status 'warning' '') -eq 'ending_soon') { return 'ending' }
    if (@('submitting', 'pending', 'active', 'denied', 'expired', 'rejected', 'error', 'removed') -contains $s) { return $s }
    'error'
}

function Test-FEOpenKey { param([string]$Key) @('sending', 'submitting', 'pending', 'active', 'ending') -contains $Key }

$script:HowTo = "Your current sign-in doesn't have admin rights yet. To do something as administrator:`r`n" +
    "  1. Right-click the program (or installer) and choose 'Run as administrator'.`r`n" +
    "  2. When Windows asks, type YOUR OWN password (the one you sign in with).`r`n`r`n" +
    "Don't sign out and back in to get admin rights - just use 'Run as administrator' each time."

function Get-FEStatusView {
    <#
      What the window shows for a request: Kind (busy|ok|warn|bad|done), Title, Body.
    #>
    param($Status, [long]$CreatedUtc = 0, [long]$Now = (Get-FENow))
    $key = Get-FEStatusKey $Status $CreatedUtc $Now
    $msg = [string](Get-FEProp $Status 'message' '')
    $until = Format-FELocalTime ([long](Get-FEProp $Status 'expires_utc' 0))
    switch ($key) {
        'sending' { return [pscustomobject]@{ Key = $key; Kind = 'busy'; Title = 'Sending your request...'; Body = 'This usually takes a few seconds.' } }
        'lost' { return [pscustomobject]@{ Key = $key; Kind = 'bad'; Title = "Your request wasn't picked up"
                    Body = "The Family Elevate service on this computer didn't respond. Restart the computer and try again, or ask your family admin to check it." } }
        'submitting' { return [pscustomobject]@{ Key = $key; Kind = 'busy'; Title = 'Sending your request...'; Body = 'Contacting the approval server.' } }
        'pending' {
            $b = 'Your request has been sent for approval. You can close this window - you will get a notification when there is an answer.'
            if ($until) { $b += "`r`n`r`nIf nobody answers by $until, the request expires and you can ask again." }
            return [pscustomobject]@{ Key = $key; Kind = 'busy'; Title = 'Waiting for approval...'; Body = $b } }
        'active' { return [pscustomobject]@{ Key = $key; Kind = 'ok'; Title = "Approved - admin access until $until"
                    Body = $script:HowTo + "`r`n`r`nAt $until admin access is removed and programs running as administrator are closed, so save your work before then." } }
        'ending' { return [pscustomobject]@{ Key = $key; Kind = 'warn'; Title = "Admin access ends at $until"
                    Body = "Save your work now. At $until programs running as administrator will be closed.`r`n`r`n" + $script:HowTo } }
        'denied' { return [pscustomobject]@{ Key = $key; Kind = 'bad'; Title = 'Request denied'; Body = 'Your request was not approved. Nothing was changed on this computer.' } }
        'expired' { return [pscustomobject]@{ Key = $key; Kind = 'bad'; Title = 'Request expired'
                    Body = $(if ($msg) { "$msg Nothing was changed on this computer." } else { 'Nobody answered in time. Nothing was changed. You can ask again.' }) } }
        'rejected' { return [pscustomobject]@{ Key = $key; Kind = 'bad'; Title = "Request couldn't be sent"; Body = $(if ($msg) { $msg } else { 'The request was not accepted.' }) } }
        'removed' {
            $b = 'Admin access has ended. Your account is a standard account again.'
            $closed = [int](Get-FEProp $Status 'closed' 0)
            if ($closed -gt 0) { $b += " $closed program(s) that were running as administrator were closed." }
            if ((Get-FEProp $Status 'signout_needed' $false) -eq $true) {
                # Put first, so the toast (first line) carries it.
                $b = "Please sign out now (Start > your name > Sign out) to finish: you signed in while you had admin rights, and until you sign out Windows still lets you approve admin prompts.`r`n`r`n" + $b
                return [pscustomobject]@{ Key = $key; Kind = 'warn'; Title = 'Admin access ended - please sign out'; Body = $b }
            }
            return [pscustomobject]@{ Key = $key; Kind = 'done'; Title = 'Admin access ended'; Body = $b } }
        default { return [pscustomobject]@{ Key = 'error'; Kind = 'bad'; Title = 'Something went wrong'
                    Body = $(if ($msg) { $msg } else { 'The request could not be completed. Nothing was changed.' }) } }
    }
}

function Get-FEOpenRequest {
    <# The newest tracked request that is still in progress (so the window shows it instead of the form). #>
    param([Parameter(Mandatory)]$Paths, [long]$Now = (Get-FENow))
    foreach ($t in @(Read-FETracked $Paths | Sort-Object { [long]$_.created_utc } -Descending)) {
        $st = Read-FEStatus $Paths $t.client_ref
        if (Test-FEOpenKey (Get-FEStatusKey $st ([long]$t.created_utc) $Now)) { return $t }
    }
    $null
}

# ---------------------------------------------------------------- notifications

# Which status changes produce a toast. 'sending', 'submitting' and 'pending' don't.
$script:ToastKeys = @('active', 'ending', 'denied', 'expired', 'rejected', 'error', 'removed', 'lost')

function Get-FEToast {
    <# Title/body for a toast, from the same wording the window uses (first paragraph only). #>
    param($Status, [long]$CreatedUtc = 0, [long]$Now = (Get-FENow), [switch]$Approved)
    if ($Approved) {
        # Short grants start inside the 5-minute warning; still lead with the approval and how-to.
        $Status = [pscustomobject]@{ state = 'active'; expires_utc = [long](Get-FEProp $Status 'expires_utc' 0) }
    }
    $v = Get-FEStatusView $Status $CreatedUtc $Now
    $body = switch ($v.Key) {
        'active' { "Right-click a program and choose 'Run as administrator', then enter your own password." }
        'ending' { 'Save your work. Programs running as administrator will be closed then.' }
        default { ($v.Body -split "`r`n")[0] }
    }
    [pscustomobject]@{ Key = $v.Key; Title = $v.Title; Body = $body }
}

function Get-FENotifierPlan {
    <#
      Pure decision step for the notifier. Given tracked requests and a status reader, returns
      Toasts (to show now), Tracked (updated list to save) and Open (anything still in progress).
      A request is toasted once per key; going straight from pending to removed (e.g. approved
      while the PC was off) still gives the 'removed' toast.
    #>
    param([object[]]$Tracked = @(), [Parameter(Mandatory)][scriptblock]$ReadStatus, [long]$Now = (Get-FENow))
    $toasts = @(); $keep = @(); $open = $false
    foreach ($t in @($Tracked)) {
        if (-not $t) { continue }
        $created = [long](Get-FEProp $t 'created_utc' 0)
        $st = & $ReadStatus ([string]$t.client_ref)
        $key = Get-FEStatusKey $st $created $Now
        $notified = [string](Get-FEProp $t 'notified' '')
        if ($script:ToastKeys -contains $key -and $notified -ne $key) {
            # Don't step backwards: once 'ending' was shown, a re-read 'active' isn't news.
            if ($key -eq 'ending' -and @('active', 'ending') -notcontains $notified) {
                $toasts += Get-FEToast $st $created $Now -Approved
                $notified = $key
            } elseif (-not ($key -eq 'active' -and $notified -eq 'ending')) {
                $toasts += Get-FEToast $st $created $Now
                $notified = $key
            }
        }
        $isOpen = Test-FEOpenKey $key
        if ($isOpen) { $open = $true }
        # Forget finished requests once toasted and old; forget anything very old.
        $age = $Now - $created
        if ((-not $isOpen -and $notified -eq $key -and $age -gt 3600) -or $age -gt $script:KeepSeconds) { continue }
        $keep += [pscustomobject]@{ client_ref = [string]$t.client_ref; created_utc = $created
                                    minutes = [int](Get-FEProp $t 'minutes' 0); notified = $notified }
    }
    [pscustomobject]@{ Toasts = $toasts; Tracked = $keep; Open = $open }
}

function ConvertTo-FEXmlText {
    param([string]$Text)
    [Security.SecurityElement]::Escape([string]$Text)
}

function Get-FEToastXml {
    param([Parameter(Mandatory)][string]$Title, [string]$Body = '', [switch]$Urgent)
    $scenario = if ($Urgent) { ' scenario="reminder"' } else { '' }
    $actions = if ($Urgent) { '<actions><action content="OK" arguments="dismiss" activationType="system"/></actions>' } else { '' }
    "<toast$scenario><visual><binding template=`"ToastGeneric`"><text>$(ConvertTo-FEXmlText $Title)</text><text>$(ConvertTo-FEXmlText $Body)</text></binding></visual>$actions</toast>"
}

Export-ModuleMember -Function Get-FEUserPaths, Get-FENow, Get-FEDurations, Test-FEReason, New-FERequestObject,
    Read-FETracked, Save-FETracked, Add-FETracked, Submit-FERequest, Read-FEStatus, Get-FEProp, Format-FELocalTime,
    Get-FEStatusKey, Test-FEOpenKey, Get-FEStatusView, Get-FEOpenRequest, Get-FEToast, Get-FENotifierPlan,
    ConvertTo-FEXmlText, Get-FEToastXml
