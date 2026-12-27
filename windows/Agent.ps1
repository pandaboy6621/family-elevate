#Requires -Version 5.1
<#
  Family Elevate agent. Runs as SYSTEM from the "FamilyElevate Agent" scheduled task.

  Loop (every 2 s):
    1. Queue:   pick up request files, check the owner SID, delete the file, POST to the server.
    2. Pending: poll each submitted request every 4 s until decided or expired.
    3. Verify:  HMAC signature, request id, device id, unused nonce, decision <= 2 min old, and for
                approvals the passkey's own signature (Face ID / Touch ID) checked against the keys
                pinned at install, over a challenge rebuilt from this PC's own record of the request
                (including a random nonce the agent chose). The server can't forge or reuse one.
    4. Elevate: add the user to Administrators (S-1-5-32-544) and record the expiry in state.json.
    5. Expire:  remove the user when time is up. On every start, anything past expiry is removed
                first, so a crash or reboot never leaves standing admin.
    6. Clean up: close programs the user still has running as administrator, compare the machine
                with a snapshot taken just before the grant (admins, accounts, tasks, services,
                agent files), and report both to the server, retrying until it arrives.
    7. Rotate:  give the UAC prompt tile's FamilyElevateAdmin account a new random password
                shortly after each one-action approval, as soon as a timed grant ends, and daily.
    8. Check in: about once an hour, tell the server this PC's agent version. If a newer release is
                offered and its signature matches the update key pinned at install, copy it in and
                exit; the task's 1-minute watchdog starts the new version.
  Users who were admins at install time are protected and never added or removed.

  -Once runs a single iteration (tests). ASCII-only file: Windows PowerShell 5.1 reads it as ANSI.
#>
param(
    [switch]$Once,
    [string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate')
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'FamilyElevate.Common.psm1') -Force

$Paths = Get-FEPaths -DataRoot $DataRoot
Initialize-FELog -LogDir $Paths.Logs

$PollSeconds = 4
$SubmitRetrySeconds = 10
$SubmitGiveUpSeconds = 120
$WarnBeforeSeconds = 300
$MaxQueueFileBytes = 8KB
$NonceKeepSeconds = 30 * 24 * 3600
$ReportRetrySeconds = 30
$ReportGiveUpSeconds = 7 * 24 * 3600
# Our own clock, not the server's: a decision must arrive within this long of asking.
$LocalDecisionDeadlineSeconds = 13 * 60
# FamilyElevateAdmin's password changes this long after a one-action approval (the UAC prompt
# uses it within seconds), right after a timed grant ends, and at least this often.
$RotateAfterOnceSeconds = 120
$RotateEverySeconds = 24 * 3600
$RotateRetrySeconds = 300
$CheckInSeconds = 3600
$CheckInRetrySeconds = 900
try {
    $o = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\FamilyElevate' -Name RotateAfterOnceSeconds -ErrorAction Stop).RotateAfterOnceSeconds
    if ([int]$o -ge 5) { $RotateAfterOnceSeconds = [int]$o }   # tests use a short delay
} catch { }

# ------------------------------------------------------------------ single instance

$mutex = New-Object Threading.Mutex ($false, 'Global\FamilyElevateAgent')
if (-not $mutex.WaitOne(0)) { exit 0 }   # another instance is running (watchdog trigger)

try {
    $Config = Read-FEJson $Paths.Config
    if ($null -eq $Config -or -not $Config.ServerUrl -or -not $Config.DeviceId -or -not $Config.DeviceSecret) {
        Write-FELog 'config.json missing or incomplete; agent not started' -Level Error -EventId 1200
        exit 1
    }
    $Protected = @($Config.ProtectedAdmins)
    $Passkeys = if ((Test-FEHasProp $Config 'Passkeys') -and $Config.Passkeys) { $Config.Passkeys } else { $null }
    if ($null -eq $Passkeys) {
        # Keep running: removals must still happen. Approvals will all be refused.
        Write-FELog 'No passkeys pinned in config.json: every approval will be refused. Run update-passkeys.ps1.' -Level Error -EventId 1200
    }

    # -------------------------------------------------------------- state

    function New-State { [pscustomobject]@{ version = 1; pending = @(); elevations = @(); nonces = @(); reports = @(); counters = @(); uac_rotate_utc = 0; uac_rotated_utc = 0 } }

    function Load-State {
        try {
            $s = Read-FEJson $Paths.State
        } catch {
            $bad = "$($Paths.State).corrupt-$(Get-FEUnixTime)"
            Copy-Item -LiteralPath $Paths.State -Destination $bad -ErrorAction SilentlyContinue
            Write-FELog "state.json unreadable; saved as $bad and starting fresh" -Level Error -EventId 1200
            $s = $null
        }
        if ($null -eq $s) { return New-State }
        foreach ($k in 'uac_rotate_utc', 'uac_rotated_utc') {
            if ($s.PSObject.Properties.Name -notcontains $k) { $s | Add-Member -NotePropertyName $k -NotePropertyValue 0 -Force }
        }
        foreach ($k in 'pending', 'elevations', 'nonces', 'reports', 'counters') {
            if ($s.PSObject.Properties.Name -notcontains $k -or $null -eq $s.$k) {
                $s | Add-Member -NotePropertyName $k -NotePropertyValue @() -Force
            } else {
                $s.$k = @($s.$k)
            }
        }
        $s
    }

    function Save-State { Write-FEJsonAtomic -Path $Paths.State -Object $script:State }

    $script:State = Load-State

    # -------------------------------------------------------------- status files for the user

    function Write-Status {
        param([string]$ClientRef, [string]$Sid, [hashtable]$Fields)
        if ($ClientRef -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return }
        $path = Join-Path $Paths.Status "$ClientRef.json"
        $obj = [ordered]@{ client_ref = $ClientRef; updated_utc = (Get-FEUnixTime) }
        foreach ($k in $Fields.Keys) { $obj[$k] = $Fields[$k] }
        try {
            Write-FEJsonAtomic -Path $path -Object ([pscustomobject]$obj)
            # Readable by that user only (plus SYSTEM/Administrators).
            Set-FEExactAcl -Path $path -Rules ((Get-FEDataRules) + @(New-FERule $Sid 'Read' 'None' 'None'))
        } catch {
            Write-FELog "Could not write status file ${ClientRef}: $($_.Exception.Message)" -Level Warning
        }
    }

    # -------------------------------------------------------------- 5. expiry

    function Invoke-Expiry {
        param([switch]$Startup)
        $now = Get-FEUnixTime
        $keep = @()
        $changed = $false
        foreach ($e in @($script:State.elevations)) {
            if ($now -lt [long]$e.expires_utc) {
                $keep += $e
                # Warn the user (via the status file) once, 5 minutes before removal.
                if (-not $e.warned -and ([long]$e.expires_utc - $now) -le $WarnBeforeSeconds) {
                    $e | Add-Member -NotePropertyName warned -NotePropertyValue $true -Force
                    Write-Status $e.client_ref $e.sid @{ state = 'active'; user = $e.user; request_id = $e.request_id; expires_utc = [long]$e.expires_utc; warning = 'ending_soon'; message = 'Admin access ends in 5 minutes. Programs running as administrator will be closed then.' }
                    $changed = $true
                }
                continue
            }
            $changed = $true
            if ($Protected -contains $e.sid) {
                Write-FELog "$($e.user) is a protected administrator; not removing" -Level Warning -EventId 1100
                continue
            }
            try {
                Remove-FEAdmin $e.sid
            } catch {
                # Keep it in state so the next pass retries.
                $keep += $e
                Write-FELog "Failed to remove $($e.user) from Administrators: $($_.Exception.Message)" -Level Error -EventId 1200
                continue
            }
            $why = if ($Startup) { ' (on agent start)' } else { '' }
            Write-FELog "Removed $($e.user) from Administrators: time up$why. Request $($e.request_id)" -EventId 1003
            # As an administrator they could have read the UAC tile's stored password.
            Request-UacRotate $now
            Complete-Grant $e $(if ($Startup) { 'on agent start' } else { 'time up' })
        }
        $script:State.elevations = @($keep)
        if ($changed) { Save-State }
    }

    # -------------------------------------------------------------- 6. clean up and report

    function Complete-Grant {
        param($e, [string]$Detail)
        $closed = @()
        try { $closed = @(Stop-FEElevatedProcesses -Sid $e.sid) } catch {
            Write-FELog "Could not check $($e.user)'s programs: $($_.Exception.Message)" -Level Error -EventId 1200
        }
        if ($closed.Count) {
            Write-FELog "Closed $($closed.Count) program(s) $($e.user) was still running as administrator: $($closed -join ', ')" -Level Warning -EventId 1007
        }
        # A sign-in made during the grant keeps a linked admin token until it signs out.
        $linger = @()
        try { $linger = @(Get-FEAdminCapableSessions -Sid $e.sid) } catch {
            Write-FELog "Could not check $($e.user)'s sign-ins: $($_.Exception.Message)" -Level Error -EventId 1200
        }
        if ($linger.Count) {
            $desc = @($linger | ForEach-Object { "session $($_.SessionId) ($($_.Count) program(s): $(@($_.Names | Select-Object -First 5) -join ', '))" }) -join '; '
            Write-FELog "$($e.user) signed in while an administrator; until that sign-in ends it can still approve admin prompts: $desc" -Level Warning -EventId 1009
        }
        $msg = if ($closed.Count) { "Admin access ended. $($closed.Count) program(s) running as administrator were closed." } else { 'Admin access ended.' }
        Write-Status $e.client_ref $e.sid @{ state = 'removed'; user = $e.user; request_id = $e.request_id; message = $msg; closed = $closed.Count; signout_needed = ($linger.Count -gt 0) }

        $report = $null
        try { $report = New-FEGrantReport -RequestId $e.request_id -Outcome removed -Detail $Detail -Closed $closed -Lingering $linger } catch {
            Write-FELog "Change report for $($e.request_id) failed: $($_.Exception.Message)" -Level Error -EventId 1200
            $report = [ordered]@{ outcome = 'removed'; detail = $Detail; baseline = 'error'
                closed_processes = @($closed | Select-Object -First 30); changes = @(); changes_total = 0 }
        }
        if ($report.changes_total -gt 0) {
            $lines = @($report.changes | ForEach-Object { "$($_.change) $($_.kind): $($_.name)" })
            Write-FELog "Changes during $($e.user)'s grant (request $($e.request_id)), $($report.changes_total) in total:`r`n  $($lines -join "`r`n  ")" -Level Warning -EventId 1008
        } elseif ($report.baseline -ne 'ok') {
            Write-FELog "No usable baseline for request $($e.request_id) ($($report.baseline)); changes during the grant unknown" -Level Warning -EventId 1100
        }
        Add-Report $e.request_id $report
    }

    function Add-Report {
        param([string]$RequestId, $Report)
        $now = Get-FEUnixTime
        $script:State.reports = @($script:State.reports) + [pscustomobject]@{ request_id = $RequestId; body = $Report; queued_utc = $now; next_utc = 0 }
        Save-State
        Send-Reports
    }

    function Send-Reports {
        $now = Get-FEUnixTime
        $keep = @(); $changed = $false
        foreach ($q in @($script:State.reports)) {
            if ($now -lt [long]$q.next_utc) { $keep += $q; continue }
            $changed = $true
            $r = Invoke-FEApi -Config $Config -Method POST -Path "/api/requests/$($q.request_id)/report" -Body $q.body
            if ($r.Status -eq 200) {
                Write-FELog "Report for request $($q.request_id) delivered"
            } elseif ($r.Status -in 400, 404, 409) {
                Write-FELog "Server refused the report for request $($q.request_id) (HTTP $($r.Status)); dropped" -Level Error -EventId 1200
            } elseif ($now - [long]$q.queued_utc -gt $ReportGiveUpSeconds) {
                Write-FELog "Gave up delivering the report for request $($q.request_id)" -Level Error -EventId 1200
            } else {
                $q.next_utc = $now + $ReportRetrySeconds
                $keep += $q
            }
        }
        if ($changed) { $script:State.reports = @($keep); Save-State }
    }

    # -------------------------------------------------------------- 1. queue

    function Reject-Local {
        param([string]$ClientRef, [string]$Sid, [string]$Message, [int]$EventId = 1006, [string]$Level = 'Warning')
        Write-FELog $Message -Level $Level -EventId $EventId
        if ($Sid) { Write-Status $ClientRef $Sid @{ state = 'rejected'; message = $Message } }
    }

    function Invoke-Queue {
        $files = @(Get-ChildItem -LiteralPath $Paths.Queue -File -Force -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            # Give the writer a moment to finish.
            if (((Get-Date) - $f.LastWriteTime).TotalSeconds -lt 2) { continue }

            $ownerSid = $null; $text = $null
            try {
                $ownerSid = Get-FEFileOwnerSid $f.FullName
                if ($f.Length -le $MaxQueueFileBytes -and $f.Extension -eq '.json') {
                    $text = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
                }
            } catch { }
            try { Remove-Item -LiteralPath $f.FullName -Force } catch {
                Write-FELog "Could not delete queue file $($f.Name): $($_.Exception.Message)" -Level Error -EventId 1200
                continue
            }

            if (-not $text) { Write-FELog "Discarded queue file $($f.Name) (not a request)" -Level Warning -EventId 1006; continue }
            try { $req = $text | ConvertFrom-Json } catch { Write-FELog "Discarded queue file $($f.Name) (bad JSON)" -Level Warning -EventId 1006; continue }

            $clientRef = [string]$req.client_ref
            if ($clientRef -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
                Write-FELog "Discarded queue file $($f.Name) (bad client_ref)" -Level Warning -EventId 1006; continue
            }

            # The file owner is who asked. The claimed SID and user name must both be that person.
            $claimedSid = [string]$req.user_sid
            $claimedName = [string]$req.windows_user
            $nameSid = if ($claimedName) { ConvertTo-FESid $claimedName } else { $null }
            if (-not $ownerSid -or $claimedSid -ne $ownerSid -or $nameSid -ne $ownerSid) {
                $msg = "Rejected request $clientRef : file owner $ownerSid does not match claimed user '$claimedName' ($claimedSid)"
                Write-FELog $msg -Level Warning -EventId 1300
                # Tell the owner (not the claimed user) why.
                if ($ownerSid -and $ownerSid -like 'S-1-5-21-*') {
                    Write-Status $clientRef $ownerSid @{ state = 'rejected'; message = 'The request must come from your own account.' }
                }
                continue
            }
            if ($ownerSid -notlike 'S-1-5-21-*') {
                Write-FELog "Rejected request $clientRef from non-user account $ownerSid" -Level Warning -EventId 1006; continue
            }
            $user = ConvertTo-FEAccountName $ownerSid

            $reason = ([string]$req.reason).Trim()
            $minutes = 0
            [void][int]::TryParse([string]$req.minutes, [ref]$minutes)
            # once: from the UAC prompt tile. Approval finishes that one prompt as this PC's admin
            # account; nobody is added to Administrators. The reason is optional there.
            $once = (Test-FEHasProp $req 'once') -and ($req.once -eq $true)
            if ($once) {
                $minutes = 1
                if ($reason.Length -gt 500) { Reject-Local $clientRef $ownerSid "Request from $user rejected: reason must be under 500 characters"; continue }
                if (-not (Test-Path -LiteralPath $Paths.UacAccount)) { Reject-Local $clientRef $ownerSid "Request from $user rejected: no admin account is set up for the UAC prompt on this PC"; continue }
            } else {
                if ($reason.Length -lt 10 -or $reason.Length -gt 500) { Reject-Local $clientRef $ownerSid "Request from $user rejected: reason must be 10-500 characters"; continue }
                if ($minutes -lt 1 -or $minutes -gt 60) { Reject-Local $clientRef $ownerSid "Request from $user rejected: duration must be 1-60 minutes"; continue }
            }
            # In unattended mode administrators ask through the UAC prompt too.
            $adminMayAsk = $once -and (Test-FEUnattended)
            if (-not $adminMayAsk -and ($Protected -contains $ownerSid -or (Test-FEIsAdmin $ownerSid))) { Reject-Local $clientRef $ownerSid "$user is already an administrator"; continue }
            # A new UAC prompt means the one an earlier one-action request waited for was closed.
            if ($once) { Stop-OldOnce $ownerSid }
            if (@($script:State.pending | Where-Object { $_.sid -eq $ownerSid }).Count -gt 0) { Reject-Local $clientRef $ownerSid "$user already has a request waiting"; continue }
            if (@($script:State.elevations | Where-Object { $_.sid -eq $ownerSid }).Count -gt 0) { Reject-Local $clientRef $ownerSid "$user already has admin access right now"; continue }

            $p = [pscustomobject]@{
                client_ref = $clientRef; sid = $ownerSid; user = $user; reason = $reason; minutes = $minutes; once = $once
                queued_utc = (Get-FEUnixTime); request_id = $null; expires_at = 0; next_utc = 0
                agent_nonce = (New-FEAgentNonce)
            }
            $script:State.pending = @($script:State.pending) + $p
            Save-State
            Write-Status $clientRef $ownerSid @{ state = 'submitting'; user = $user; minutes = $minutes }
            Submit-Request $p
        }
    }

    function Stop-OldOnce {
        param([string]$Sid)
        foreach ($p in @($script:State.pending | Where-Object { $_.sid -eq $Sid -and (Test-FEOnce $_) })) {
            if ($p.request_id) { [void](Invoke-FEApi -Config $Config -Method POST -Path "/api/requests/$($p.request_id)/cancel" -Body @{}) }
            Drop-Pending $p 'expired' 'Replaced by a newer admin prompt.' 1005
        }
    }

    function Submit-Request {
        param($p)
        $body = [ordered]@{ windows_user = $p.user; reason = $p.reason; requested_minutes = [int]$p.minutes; agent_nonce = $p.agent_nonce }
        if (Test-FEOnce $p) { $body.once = $true }
        $r = Invoke-FEApi -Config $Config -Method POST -Path '/api/requests' -Body $body
        $now = Get-FEUnixTime
        switch ($r.Status) {
            201 {
                $p.request_id = [string]$r.Data.id
                $p.expires_at = [long]$r.Data.expires_at
                $p.next_utc = $now + $PollSeconds
                $what = if (Test-FEOnce $p) { 'one action (UAC prompt)' } else { "$($p.minutes) min" }
                Write-FELog "Submitted request $($p.request_id) for $($p.user), ${what}: $($p.reason)" -EventId 1001
                Write-Status $p.client_ref $p.sid @{ state = 'pending'; user = $p.user; minutes = [int]$p.minutes; request_id = $p.request_id; expires_utc = $p.expires_at }
            }
            0 {
                if ($now - [long]$p.queued_utc -gt $SubmitGiveUpSeconds) {
                    Drop-Pending $p 'error' "Couldn't reach the approval server. Check the internet connection and try again." 1200
                    return
                }
                $p.next_utc = $now + $SubmitRetrySeconds
                Write-FELog "Server unreachable submitting $($p.client_ref) ($($r.Error)); retrying" -Level Warning
            }
            429 { Drop-Pending $p 'error' 'Too many requests from this computer. Try again later.' 1100 }
            401 { Drop-Pending $p 'error' "This computer isn't authorised with the approval server (device revoked or clock wrong)." 1200 }
            default { Drop-Pending $p 'error' "The approval server refused the request (HTTP $($r.Status))." 1200 }
        }
        Save-State
    }

    function Drop-Pending {
        param($p, [string]$State, [string]$Message, [int]$EventId = 0, [hashtable]$Extra = @{})
        $script:State.pending = @($script:State.pending | Where-Object { $_.client_ref -ne $p.client_ref })
        $level = if ($EventId -ge 1200 -or $EventId -eq 1100) { if ($EventId -eq 1100) { 'Warning' } else { 'Error' } } else { 'Information' }
        Write-FELog "Request $($p.request_id) for $($p.user): $State. $Message" -Level $level -EventId $EventId
        $f = @{ state = $State; user = $p.user; request_id = $p.request_id; message = $Message }
        foreach ($k in $Extra.Keys) { $f[$k] = $Extra[$k] }
        Write-Status $p.client_ref $p.sid $f
        Save-State
    }

    # -------------------------------------------------------------- 2-4. poll, verify, elevate

    function Invoke-Pending {
        $now = Get-FEUnixTime
        foreach ($p in @($script:State.pending)) {
            if ($now -lt [long]$p.next_utc) { continue }
            if (-not $p.request_id) { Submit-Request $p; continue }
            if ($now -gt [long]$p.queued_utc + $LocalDecisionDeadlineSeconds) {
                Drop-Pending $p 'expired' 'No decision arrived in time.' 1005
                continue
            }

            $r = Invoke-FEApi -Config $Config -Method GET -Path "/api/requests/$($p.request_id)"
            $now = Get-FEUnixTime
            $p.next_utc = $now + $PollSeconds

            if ($r.Status -ne 200) {
                if ($now -gt [long]$p.expires_at + 60) {
                    Drop-Pending $p 'expired' 'No decision arrived in time.' 1005
                } elseif ($r.Status -ne 0) {
                    Write-FELog "Polling $($p.request_id) returned HTTP $($r.Status)" -Level Warning
                }
                continue
            }
            switch ([string]$r.Data.status) {
                'pending' { continue }
                'expired' { Drop-Pending $p 'expired' 'Nobody approved it within 10 minutes.' 1005; continue }
                { $_ -in 'approved', 'denied' } {
                    $v = Test-FEDecision -Response $r.Data -RequestId $p.request_id -DeviceId $Config.DeviceId `
                        -SecretHex $Config.DeviceSecret -SeenNonces @($script:State.nonces | ForEach-Object { $_.n }) -Now $now
                    if (-not $v.Ok) {
                        if ([string]$r.Data.status -eq 'approved') {
                            # The server thinks admin was granted; tell it why not.
                            Add-Report $p.request_id (New-FEGrantReport -RequestId $p.request_id -Outcome not_granted -Detail $v.Reason)
                        }
                        if ($v.Reason -eq 'decision_too_old') {
                            Drop-Pending $p 'expired' 'The approval arrived too late. Please ask again.' 1005
                        } else {
                            Drop-Pending $p 'error' "The decision could not be verified ($($v.Reason)). Nothing was changed." 1300
                        }
                        continue
                    }
                    $script:State.nonces = @($script:State.nonces | Where-Object { [long]$_.t -gt $now - $NonceKeepSeconds }) + [pscustomobject]@{ n = $v.Nonce; t = $now }
                    if ($v.Decision -eq 'denied') {
                        Drop-Pending $p 'denied' 'Request denied.' 1004
                        continue
                    }
                    # Admin only with an approver's passkey signature over exactly this approval.
                    $counters = @{}
                    foreach ($c in @($script:State.counters)) { if ($c) { $counters[[string]$c.id] = [long]$c.count } }
                    $agentNonce = if (Test-FEHasProp $p 'agent_nonce') { [string]$p.agent_nonce } else { '' }
                    $pa = Test-FEAssertion -Decision $r.Data.decision -RequestId $p.request_id -DeviceId $Config.DeviceId `
                        -AgentNonce $agentNonce -Passkeys $Passkeys -Counters $counters
                    if (-not $pa.Ok) {
                        Add-Report $p.request_id (New-FEGrantReport -RequestId $p.request_id -Outcome not_granted -Detail "passkey check failed: $($pa.Reason)")
                        Drop-Pending $p 'error' "The approval's passkey signature could not be verified ($($pa.Reason)). Nothing was changed." 1300
                        continue
                    }
                    $script:State.counters = @($script:State.counters | Where-Object { $_ -and $_.id -cne $pa.CredentialId }) + [pscustomobject]@{ id = $pa.CredentialId; count = $pa.SignCount }
                    Write-FELog "Passkey '$($pa.Label)' signature verified for request $($p.request_id)"
                    if (Test-FEOnce $p) { Approve-Once $p } else { Grant-Admin $p $v.Minutes }
                    continue
                }
                default { Write-FELog "Unexpected status '$($r.Data.status)' for $($p.request_id)" -Level Warning }
            }
        }
        Save-State
    }

    function Test-FEOnce($p) { (Test-FEHasProp $p 'once') -and ($p.once -eq $true) }

    function Approve-Once {
        <# The UAC prompt tile waiting on this request may now finish the prompt as the PC's admin account. #>
        param($p)
        $script:State.pending = @($script:State.pending | Where-Object { $_.client_ref -ne $p.client_ref })
        Save-State
        Write-FELog "Approved: one admin action for $($p.user) through the UAC prompt (request $($p.request_id))" -EventId 1002
        Write-Status $p.client_ref $p.sid @{ state = 'approved_once'; user = $p.user; request_id = $p.request_id }
        Request-UacRotate ((Get-FEUnixTime) + $RotateAfterOnceSeconds)
        Save-State
        Add-Report $p.request_id (New-FEGrantReport -RequestId $p.request_id -Outcome one_action -Detail 'UAC prompt finished as the admin account')
    }

    function Grant-Admin {
        param($p, [long]$Minutes)
        $now = Get-FEUnixTime
        $e = [pscustomobject]@{
            sid = $p.sid; user = $p.user; request_id = $p.request_id; client_ref = $p.client_ref
            added_utc = $now; expires_utc = $now + $Minutes * 60; warned = $false
        }
        # Baseline for the change report. Taken before admin is added, so nothing the user does
        # as admin can be in it.
        try { Save-FEBaseline -RequestId $p.request_id } catch {
            Write-FELog "Could not take the baseline snapshot for $($p.request_id): $($_.Exception.Message)" -Level Warning -EventId 1100
        }
        # Record before adding: if we crash in between, start-up removal is a harmless no-op.
        $script:State.elevations = @($script:State.elevations) + $e
        $script:State.pending = @($script:State.pending | Where-Object { $_.client_ref -ne $p.client_ref })
        Save-State
        try {
            Add-FEAdmin $p.sid
        } catch {
            $script:State.elevations = @($script:State.elevations | Where-Object { $_.request_id -ne $p.request_id })
            Save-State
            Write-FELog "Failed to add $($p.user) to Administrators: $($_.Exception.Message)" -Level Error -EventId 1200
            Write-Status $p.client_ref $p.sid @{ state = 'error'; user = $p.user; message = 'Approved, but adding admin rights failed.' }
            Remove-Item -LiteralPath (Join-Path $Paths.Baselines "$($p.request_id).json") -Force -ErrorAction SilentlyContinue
            Add-Report $p.request_id (New-FEGrantReport -RequestId $p.request_id -Outcome not_granted -Detail 'adding to Administrators failed')
            return
        }
        Write-FELog "Approved: $($p.user) added to Administrators for $Minutes min (request $($p.request_id))" -EventId 1002
        Write-Status $p.client_ref $p.sid @{ state = 'active'; user = $p.user; request_id = $p.request_id; minutes = [int]$Minutes; expires_utc = $e.expires_utc }
    }

    # -------------------------------------------------------------- 7. rotate the UAC account password

    function Request-UacRotate {
        <# Schedules a password change at $At (the earliest request wins). #>
        param([long]$At)
        $cur = [long]$script:State.uac_rotate_utc
        if ($cur -eq 0 -or $At -lt $cur) { $script:State.uac_rotate_utc = $At }
    }

    function Invoke-UacRotate {
        if (-not (Test-Path -LiteralPath $Paths.UacAccount)) { return }
        $now = Get-FEUnixTime
        if ([long]$script:State.uac_rotated_utc -eq 0) {
            # First run after install: install.ps1 has just set a fresh password.
            $script:State.uac_rotated_utc = $now
            Save-State
        }
        $due = [long]$script:State.uac_rotate_utc
        $daily = ($now - [long]$script:State.uac_rotated_utc) -ge $RotateEverySeconds
        if (-not $daily -and ($due -eq 0 -or $now -lt $due)) { return }
        # Not while the tile is about to use it: an approved prompt finishes within seconds.
        $recent = @(Get-ChildItem -LiteralPath $Paths.Status -File -Filter '*.json' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddSeconds(-15) })
        foreach ($f in $recent) {
            try { if ((Read-FEJson $f.FullName).state -eq 'approved_once') { return } } catch { }
        }
        try {
            Update-FEUacPassword -DataRoot $DataRoot
            $script:State.uac_rotate_utc = 0
            $script:State.uac_rotated_utc = $now
            Write-FELog 'Changed the FamilyElevateAdmin password' -EventId 1010
        } catch {
            $script:State.uac_rotate_utc = $now + $RotateRetrySeconds
            Write-FELog "Could not change the FamilyElevateAdmin password: $($_.Exception.Message)" -Level Error -EventId 1200
        }
        Save-State
    }

    # -------------------------------------------------------------- 8. check in and update

    $AgentVersion = Get-FEAgentVersion -InstallDir $PSScriptRoot
    $script:NextCheckIn = 0
    $script:Updated = $false

    function Invoke-CheckIn {
        $now = Get-FEUnixTime
        if ($now -lt $script:NextCheckIn) { return }
        $script:NextCheckIn = $now + $CheckInRetrySeconds
        $r = Invoke-FEApi -Config $Config -Method POST -Path '/api/checkin' -Body @{ agent_version = $AgentVersion; unattended = [bool](Test-FEUnattended) }
        if ($r.Status -ne 200) { return }   # offline, or a server from before check-ins
        $script:NextCheckIn = $now + $CheckInSeconds
        if (-not (Test-FEHasProp $r.Data 'update') -or $null -eq $r.Data.update) { return }

        $u = Test-FEUpdate -Update $r.Data.update -Key (Get-FEUpdateKey -InstallDir $PSScriptRoot) -Current $AgentVersion
        if (-not $u.Ok) {
            if ($u.Reason -eq 'not_newer') { return }
            $id = if ($u.Reason -eq 'bad_signature') { 1300 } else { 1100 }
            Write-FELog "Ignored an agent update from the server ($($u.Reason))" -Level Warning -EventId $id
            return
        }
        # Never in the middle of a request or a grant.
        if (@($script:State.pending).Count -or @($script:State.elevations).Count) { $script:NextCheckIn = $now + 120; return }
        $fetch = {
            param($name)
            $f = Invoke-FEApi -Config $Config -Method GET -Path "/api/agent/files/$name" -TimeoutSec 60
            if ($f.Status -ne 200) { throw "downloading $name failed (HTTP $($f.Status))" }
            , [Convert]::FromBase64String([string]$f.Data.data)
        }
        try {
            Install-FEUpdate -Checked $u -Signature ([string]$r.Data.update.signature) -Fetch $fetch -StageDir $Paths.Update -InstallDir $PSScriptRoot
        } catch {
            Write-FELog "Agent update to $($u.Version) failed, still on ${AgentVersion}: $($_.Exception.Message)" -Level Error -EventId 1200
            return
        }
        Write-FELog "Agent updated from $AgentVersion to $($u.Version); restarting within a minute" -EventId 1011
        $script:Updated = $true
    }

    # -------------------------------------------------------------- main

    # Status files are only for the user's window and notifier; drop ones nobody needs any more.
    function Clear-OldStatus {
        $cut = (Get-Date).AddDays(-3)
        $live = @(@($script:State.pending) + @($script:State.elevations) | ForEach-Object { $_.client_ref })
        Get-ChildItem -LiteralPath $Paths.Status -File -Filter '*.json' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $cut -and $live -notcontains $_.BaseName } |
            Remove-Item -Force -ErrorAction SilentlyContinue
        $script:NextStatusSweep = (Get-FEUnixTime) + 3600
    }

    Write-FELog "Agent $AgentVersion started (device $($Config.DeviceId), server $($Config.ServerUrl))" -EventId 1000
    Invoke-Expiry -Startup
    Clear-OldStatus

    do {
        try {
            Invoke-Queue
            Invoke-Pending
            Invoke-Expiry
            Send-Reports
            Invoke-UacRotate
            Invoke-CheckIn
            if ((Get-FEUnixTime) -ge $script:NextStatusSweep) { Clear-OldStatus }
        } catch {
            Write-FELog "Loop error: $($_.Exception.Message) at $($_.InvocationInfo.ScriptLineNumber)" -Level Error -EventId 1200
        }
        if (-not $Once -and -not $script:Updated) { Start-Sleep -Seconds 2 }
    } while (-not $Once -and -not $script:Updated)
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
