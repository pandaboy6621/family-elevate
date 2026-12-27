# Unit tests for FamilyElevate.Common.psm1. Run with Windows PowerShell 5.1:
#   powershell -NoProfile -ExecutionPolicy Bypass -File windows\tests\unit.ps1
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\FamilyElevate.Common.psm1') -Force
$script:fails = 0
function Assert($cond, [string]$name) {
    if ($cond) { Write-Host "PASS  $name" } else { Write-Host "FAIL  $name" -ForegroundColor Red; $script:fails++ }
}

Write-Host "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"

# ---- vectors shared with server/test/api.test.ts
$secret = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
$bodyHash = Get-FESha256Hex ([Text.Encoding]::UTF8.GetBytes('{"a":1}'))
Assert ($bodyHash -eq '015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862') 'sha256 of body'
Assert ((Get-FESha256Hex ([byte[]]@())) -eq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') 'sha256 of empty body'
$sts = Get-FEStringToSign 'post' '/api/requests' '1796731200' $bodyHash
Assert ($sts -ceq "POST`n/api/requests`n1796731200`n$bodyHash") 'string to sign'
Assert ((Get-FEHmacHex $secret $sts) -eq '07de1eb6d0711434e36ac1985fd8f99f33617c208949e0b45140657615631045') 'HMAC matches server vector'

# ---- hex helpers
Assert (Test-FEHexEqual ('a' * 64) ('a' * 64)) 'hex equal'
Assert (-not (Test-FEHexEqual ('a' * 64) ('b' * 64))) 'hex differ'
Assert (-not (Test-FEHexEqual ('A' * 64) ('A' * 64))) 'uppercase rejected'
Assert (-not (Test-FEHexEqual ('a' * 63) ('a' * 63))) 'short rejected'
Assert (-not (Test-FEHexEqual $null ('a' * 64))) 'null rejected'
$threw = $false; try { ConvertFrom-FEHex 'zz' | Out-Null } catch { $threw = $true }
Assert $threw 'bad hex throws'
Assert ((Get-FEDecisionString 'r' 'dev_x' 'approved' 15 'n' 1) -ceq 'v1|r|dev_x|approved|15|n|1') 'decision string'

# ---- decision verification
$dev = 'dev_' + ('A' * 22)
$rid = 'B' * 22
$now = 1800000000
function New-Resp([string]$decision = 'approved', [int]$minutes = 15, [long]$decidedAt = $now, [string]$nonce = ('ab' * 16),
    [string]$signFor = $rid, [string]$signDev = $dev, [string]$status = $decision, [string]$id = $rid, [string]$sigDecision = $decision) {
    $sig = Get-FEHmacHex $secret (Get-FEDecisionString $signFor $signDev $sigDecision $minutes $nonce $decidedAt)
    [pscustomobject]@{ id = $id; status = $status; decision = [pscustomobject]@{ decision = $decision; minutes = $minutes; nonce = $nonce; decided_at = $decidedAt; sig = $sig } }
}
function Check($resp, [string[]]$seen = @(), [long]$at = $now) {
    Test-FEDecision -Response $resp -RequestId $rid -DeviceId $dev -SecretHex $secret -SeenNonces $seen -Now $at
}

$ok = Check (New-Resp)
Assert ($ok.Ok -and $ok.Decision -eq 'approved' -and $ok.Minutes -eq 15) 'valid approval accepted'
$okD = Check (New-Resp -decision denied -minutes 0)
Assert ($okD.Ok -and $okD.Decision -eq 'denied') 'valid denial accepted'
Assert ((Check (New-Resp -sigDecision denied)).Reason -eq 'bad_signature') 'deny signature presented as approve'
Assert ((Check (New-Resp -decision denied -sigDecision approved)).Reason -eq 'bad_signature') 'approve signature presented as deny'
Assert ((Check (New-Resp -signFor ('C' * 22))).Reason -eq 'bad_signature') 'signature for another request'
Assert ((Check (New-Resp -id ('C' * 22) -signFor ('C' * 22))).Reason -eq 'request_id_mismatch') 'response for another request'
Assert ((Check (New-Resp -signDev ('dev_' + 'Z' * 22))).Reason -eq 'bad_signature') 'signature for another device'
Assert ((Check (New-Resp) @('ab' * 16)).Reason -eq 'replayed_nonce') 'replayed nonce'
Assert ((Check (New-Resp) @() ($now + 121)).Reason -eq 'decision_too_old') 'decision older than 2 minutes'
Assert ((Check (New-Resp) @() ($now + 120)).Ok) 'decision exactly 2 minutes old'
Assert ((Check (New-Resp -decidedAt ($now + 301))).Reason -eq 'decision_in_future') 'decision from the future'
Assert ((Check (New-Resp -minutes 61)).Reason -eq 'bad_minutes') 'approval over 60 minutes'
Assert ((Check (New-Resp -minutes 0)).Reason -eq 'bad_minutes') 'approval of 0 minutes'
Assert ((Check (New-Resp -status pending)).Reason -eq 'status_mismatch') 'status disagrees with decision'
$noSig = New-Resp; $noSig.decision.PSObject.Properties.Remove('sig')
Assert ((Check $noSig).Reason -eq 'missing_sig') 'missing signature'
Assert ((Check ([pscustomobject]@{ id = $rid; status = 'approved' })).Reason -eq 'no_decision') 'no decision block'
$bad = New-Resp; $bad.decision.sig = $bad.decision.sig.ToUpper()
Assert ((Check $bad).Reason -eq 'bad_signature') 'uppercase signature rejected'

# ---- JSON round trip
$tmp = Join-Path $env:TEMP ("fe-unit-" + [guid]::NewGuid() + '.json')
Write-FEJsonAtomic $tmp ([pscustomobject]@{ a = 1; b = @('x') })
Write-FEJsonAtomic $tmp ([pscustomobject]@{ a = 2; b = @('y') })
$back = Read-FEJson $tmp
Assert ($back.a -eq 2 -and $back.b[0] -eq 'y' -and -not (Test-Path "$tmp.tmp")) 'atomic JSON write/replace'
Remove-Item $tmp -Force

# ---- admin group lookup works by SID (any locale)
$members = @(Get-FEAdminMemberSids)
Assert ($members.Count -ge 1 -and ($members | Where-Object { $_ -isnot [string] }).Count -eq 0) "Administrators members are SID strings ($($members -join ', '))"
Assert (@(Get-FEAdminMemberSids) -contains 'S-1-5-21-0-0-0-0' -eq $false) 'unknown SID not a member'
$someAdmin = $members[0]
Assert (Test-FEIsAdmin $someAdmin) "Test-FEIsAdmin finds an existing member ($someAdmin)"
Assert ((ConvertTo-FEAccountName 'S-1-5-32-544') -match '\\') 'Administrators SID translates'

# ---- process token (this runner process is an elevated administrator)
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$tok = Get-FEProcessToken -ProcessId $PID
Assert ($tok -and $tok.Sid -eq $me) "token owner of this process is $me"
Assert ($tok -and $tok.Elevated) 'this (elevated) process reports elevated'
Assert ($null -eq (Get-FEProcessToken -ProcessId 999999)) 'missing process -> null'
Assert ($tok.ElevationType -in 1, 2, 3 -and $tok.SessionId -ge 0 -and $tok.LogonId -match '^[0-9a-f]+$') "token: elevation type $($tok.ElevationType), session $($tok.SessionId), logon $($tok.LogonId)"
Assert (@(Get-FEAdminCapableSessions -Sid 'S-1-5-21-1-2-3-999999').Count -eq 0) 'no admin-capable sign-ins for an unknown SID'
$lg = [pscustomobject]@{ SessionId = 2; Count = 9; Names = @('explorer', 'a', 'b', 'c', 'd', 'e') }
$gr = New-FEGrantReport -RequestId 'AAAAAAAAAAAAAAAAAAAAAA' -Outcome not_granted -Lingering @($lg)
Assert (@($gr.admin_capable_sessions).Count -eq 1 -and $gr.admin_capable_sessions[0].session_id -eq 2 -and $gr.admin_capable_sessions[0].process_count -eq 9 -and @($gr.admin_capable_sessions[0].processes).Count -eq 5) 'report carries admin-capable sign-ins (capped)'
$gr = New-FEGrantReport -RequestId 'AAAAAAAAAAAAAAAAAAAAAA' -Outcome not_granted
Assert (@($gr.admin_capable_sessions).Count -eq 0) 'report: none by default'
$mine = @(Get-FEElevatedProcesses -Sid $me)
Assert (@($mine | Where-Object { $_.Id -eq $PID }).Count -eq 1) "elevated process list includes this process ($($mine.Count) found)"
Assert (@(Get-FEElevatedProcesses -Sid 'S-1-5-21-0-0-0-1000').Count -eq 0) 'no elevated processes for an unknown SID'

# ---- snapshot comparison
$before = @{ 'admin|S-1-5-21-1' = @{ n = 'PC\a'; f = '' }; 'task|\T' = @{ n = '\T'; f = '1' }; 'service|S' = @{ n = 'S'; f = 'x' } }
$after = @{ 'admin|S-1-5-21-1' = @{ n = 'PC\a'; f = '' }; 'admin|S-1-5-21-2' = @{ n = 'PC\b'; f = '' }; 'task|\T' = @{ n = '\T'; f = '2' } }
$d = @(Compare-FESnapshot -Before $before -After $after)
Assert ($d.Count -eq 3) "three differences ($($d.Count))"
Assert ($d[0].kind -eq 'admin' -and $d[0].change -eq 'added' -and $d[0].name -eq 'PC\b') 'new admin listed first'
Assert (@($d | Where-Object { $_.kind -eq 'task' -and $_.change -eq 'changed' }).Count -eq 1) 'changed task'
Assert (@($d | Where-Object { $_.kind -eq 'service' -and $_.change -eq 'removed' }).Count -eq 1) 'removed service'

$t0 = Get-Date
$snap = Get-FESnapshot
Write-Host ("Snapshot: {0} entries in {1:n1} s" -f $snap.Count, ((Get-Date) - $t0).TotalSeconds)
Assert (@($snap.Keys | Where-Object { $_ -like 'admin|*' }).Count -ge 1) 'snapshot has administrators'
Assert (@($snap.Keys | Where-Object { $_ -like 'user|*' }).Count -ge 1) 'snapshot has local accounts'
Assert (@($snap.Keys | Where-Object { $_ -like 'task|*' }).Count -ge 10) 'snapshot has scheduled tasks'
Assert (@($snap.Keys | Where-Object { $_ -like 'service|*' }).Count -ge 50) 'snapshot has services'

# Baseline saved to disk, then reloaded: no spurious differences; a removed key shows up.
$root = Join-Path $env:TEMP ("fe-unit-" + [guid]::NewGuid())
Save-FEBaseline -RequestId 'req1' -DataRoot $root
$file = Join-Path $root 'baselines\req1.json'
$noise = @(Compare-FESnapshot -Before (Read-FEJson $file) -After (Get-FESnapshot))
Assert ($noise.Count -eq 0) "saved baseline matches a fresh snapshot ($(($noise | ForEach-Object { "$($_.change) $($_.kind) $($_.name)" }) -join '; '))"
$j = Read-FEJson $file
$adminKey = @($j.PSObject.Properties.Name | Where-Object { $_ -like 'admin|*' })[0]
$j.PSObject.Properties.Remove($adminKey)
Write-FEJsonAtomic -Path $file -Object $j
$rep = New-FEGrantReport -RequestId 'req1' -Outcome removed -Detail 'unit' -Closed @('cmd (pid 1)') -DataRoot $root
Assert ($rep.baseline -eq 'ok' -and $rep.changes_total -eq 1 -and $rep.changes[0].kind -eq 'admin' -and $rep.changes[0].change -eq 'added') 'report finds the admin missing from the baseline'
Assert (-not (Test-Path $file)) 'baseline deleted after the report'
# Single-element arrays must stay arrays through JSON (and a state.json round trip).
$wire = ($rep | ConvertTo-Json -Depth 10 | ConvertFrom-Json | ConvertTo-Json -Depth 10 -Compress)
Assert ($wire -match '"changes":\[\{' -and $wire -match '"closed_processes":\["cmd \(pid 1\)"\]') "report JSON keeps arrays: $wire"
$none = New-FEGrantReport -RequestId 'nope' -Outcome removed -DataRoot $root
Assert ($none.baseline -eq 'missing' -and $none.changes_total -eq 0) 'no baseline -> missing'
$emptyWire = ($none | ConvertTo-Json -Depth 10 -Compress)
Assert ($emptyWire -match '"changes":\[\]' -and $emptyWire -match '"closed_processes":\[\]') "empty lists serialise as []: $emptyWire"
Remove-Item $root -Recurse -Force

# ---- passkey assertion (end-to-end check the agent does itself)
Assert ((Get-FEApprovalChallenge -RequestId 'AAAAAAAAAAAAAAAAAAAAAA' -DeviceId 'dev_BBBBBBBBBBBBBBBBBBBBBB' -AgentNonce '0123456789abcdef0123456789abcdef' `
        -Decision approved -Minutes 15 -Nonce 'fedcba9876543210fedcba9876543210') -ceq '6XwEW9J5jnR0_cK0PUNYRfy4H9BN0cCZDn5f1Y4uGzQ') 'approval challenge matches server vector'
Assert ((ConvertTo-FEBase64Url (ConvertFrom-FEBase64Url 'AQIDBA')) -ceq 'AQIDBA') 'base64url round trip'
Assert ((New-FEAgentNonce) -match '^[0-9a-f]{32}$') 'agent nonce is 32 hex'

function New-TestKey {
    $ec = New-Object Security.Cryptography.ECDsaCng 256
    $blob = $ec.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    [pscustomobject]@{ Ec = $ec; X = [byte[]]$blob[8..39]; Y = [byte[]]$blob[40..71] }
}
function ConvertTo-TestDer([byte[]]$P1363) {
    $enc = {
        param([byte[]]$v)
        $i = 0; while ($i -lt $v.Length - 1 -and $v[$i] -eq 0) { $i++ }
        [byte[]]$t = $v[$i..($v.Length - 1)]
        if ($t[0] -band 0x80) { $t = [byte[]](@(0) + $t) }
        [byte[]](@(2, $t.Length) + $t)
    }
    [byte[]]$body = (& $enc $P1363[0..31]) + (& $enc $P1363[32..63])
    [byte[]](@(0x30, $body.Length) + $body)
}
$rpId = 'elevate.example.test'; $origin = 'https://elevate.example.test'
$k1 = New-TestKey; $k2 = New-TestKey
$cred = 'Y3JlZGVudGlhbC1pZC0x'
$pk = [pscustomobject]@{ rp_id = $rpId; origin = $origin; keys = @([pscustomobject]@{ id = $cred; label = 'iPhone'; x = (ConvertTo-FEBase64Url $k1.X); y = (ConvertTo-FEBase64Url $k1.Y) }) }
$req = 'RRRRRRRRRRRRRRRRRRRRRR'; $dev = 'dev_DDDDDDDDDDDDDDDDDDDDDD'; $an = 'aaaabbbbccccddddeeeeffff00001111'; $dn = '0011223344556677' * 2
function New-TestDecision {
    param([long]$Minutes = 15, [string]$Decision = 'approved', $Key = $k1, [int]$Flags = 5, [long]$Count = 0, [string]$Type = 'webauthn.get',
          [string]$Origin = $origin, [string]$RpId = $rpId, [long]$SignedMinutes = -1, [string]$SignedAgentNonce = $an, [string]$Cred = $cred)
    if ($SignedMinutes -lt 0) { $SignedMinutes = $Minutes }
    $ch = Get-FEApprovalChallenge -RequestId $req -DeviceId $dev -AgentNonce $SignedAgentNonce -Decision $Decision -Minutes $SignedMinutes -Nonce $dn
    $cdj = [Text.Encoding]::UTF8.GetBytes((@{ type = $Type; challenge = $ch; origin = $Origin; crossOrigin = $false } | ConvertTo-Json -Compress))
    $sha = [Security.Cryptography.SHA256]::Create()
    [byte[]]$ad = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($RpId)) + @([byte]$Flags) + [byte[]]@((($Count -shr 24) -band 255), (($Count -shr 16) -band 255), (($Count -shr 8) -band 255), ($Count -band 255))
    [byte[]]$signed = $ad + $sha.ComputeHash($cdj)
    $sig = ConvertTo-TestDer $Key.Ec.SignData($signed)
    [pscustomobject]@{ decision = $Decision; minutes = $Minutes; nonce = $dn; assertion = [pscustomobject]@{
        credential_id = $Cred; authenticator_data = (ConvertTo-FEBase64Url $ad); client_data_json = (ConvertTo-FEBase64Url $cdj); signature = (ConvertTo-FEBase64Url $sig) } }
}
function Check-Assertion($d, [hashtable]$Counters = @{}, $Passkeys = $pk, [string]$AgentNonce = $an) {
    Test-FEAssertion -Decision $d -RequestId $req -DeviceId $dev -AgentNonce $AgentNonce -Passkeys $Passkeys -Counters $Counters
}
$good = Check-Assertion (New-TestDecision)
Assert ($good.Ok -and $good.Label -eq 'iPhone' -and $good.SignCount -eq 0) "valid passkey assertion accepted ($($good.Reason))"
Assert ((Check-Assertion (New-TestDecision -Minutes 60 -SignedMinutes 1)).Reason -eq 'challenge_mismatch') 'server changed the minutes'
Assert ((Check-Assertion (New-TestDecision) -AgentNonce ('9' * 32)).Reason -eq 'challenge_mismatch') 'assertion for another request (agent nonce) refused'
Assert ((Check-Assertion (New-TestDecision -SignedAgentNonce ('9' * 32))).Reason -eq 'challenge_mismatch') 'replayed assertion from another request refused'
$swap = New-TestDecision -Decision denied -Minutes 0; $swap.decision = 'approved'; $swap.minutes = 15
Assert ((Check-Assertion $swap).Reason -eq 'challenge_mismatch') 'denial presented as approval'
Assert ((Check-Assertion (New-TestDecision -Key $k2)).Reason -eq 'bad_passkey_signature') 'unpinned key using the pinned id'
Assert ((Check-Assertion (New-TestDecision -Cred 'b3RoZXItY3JlZGVudGlhbA')).Reason -eq 'unknown_passkey') 'unknown credential id'
Assert ((Check-Assertion (New-TestDecision -Flags 1)).Reason -eq 'no_user_verification') 'no Face ID / Touch ID (UV flag)'
Assert ((Check-Assertion (New-TestDecision -Flags 4)).Reason -eq 'no_user_presence') 'no user presence'
Assert ((Check-Assertion (New-TestDecision -Origin 'https://evil.example')).Reason -eq 'bad_origin') 'other origin'
Assert ((Check-Assertion (New-TestDecision -RpId 'evil.example')).Reason -eq 'bad_rp') 'other RP id'
Assert ((Check-Assertion (New-TestDecision -Type 'webauthn.create')).Reason -eq 'bad_type') 'registration response refused'
Assert ((Check-Assertion (New-TestDecision -Count 5) -Counters @{ $cred = 5 }).Reason -eq 'counter_not_increasing') 'repeated sign count refused'
Assert ((Check-Assertion (New-TestDecision -Count 6) -Counters @{ $cred = 5 }).Ok) 'increasing sign count accepted'
$noA = New-TestDecision; $noA.PSObject.Properties.Remove('assertion')
Assert ((Check-Assertion $noA).Reason -eq 'no_assertion') 'approval without an assertion refused'
Assert ((Check-Assertion (New-TestDecision) -Passkeys $null).Reason -eq 'no_pinned_passkeys') 'nothing pinned -> refuse'
Assert ((Check-Assertion (New-TestDecision) -AgentNonce '').Reason -eq 'no_agent_nonce') 'no agent nonce -> refuse'
$bad = New-TestDecision; $sigB = ConvertFrom-FEBase64Url $bad.assertion.signature; $sigB[$sigB.Length - 1] = $sigB[$sigB.Length - 1] -bxor 1; $bad.assertion.signature = ConvertTo-FEBase64Url $sigB
Assert ((Check-Assertion $bad).Reason -eq 'bad_passkey_signature') 'flipped signature bit refused'
$junk = New-TestDecision; $junk.assertion.signature = 'AAAA'
Assert ((Check-Assertion $junk).Reason -eq 'bad_passkey_signature') 'malformed DER refused'

# Bundle parsing and fingerprint (same algorithm as the server).
$bundleJson = '{"rp_id":"elevate.example.test","origin":"https://elevate.example.test","keys":[{"id":"' + $cred + '","label":"iPhone","x":"' + $pk.keys[0].x + '","y":"' + $pk.keys[0].y + '"}]}'
$bundle = 'FEPK1.' + (ConvertTo-FEBase64Url ([Text.Encoding]::UTF8.GetBytes($bundleJson)))
$parsed = ConvertFrom-FEPasskeyBundle $bundle
Assert ($parsed.rp_id -eq $rpId -and @($parsed.keys).Count -eq 1 -and $parsed.keys[0].x -eq $pk.keys[0].x) 'passkey bundle parses'
Assert ((Get-FEPasskeyFingerprint $parsed) -match '^[0-9a-f]{16}$') 'fingerprint computed'
$fpv = [pscustomobject]@{ rp_id = 'elevate.example.test'; origin = 'https://elevate.example.test'; keys = @(
    [pscustomobject]@{ id = 'bbbbbbbbbbbbbbbbbbbb'; x = 'x2'; y = 'y2' },
    [pscustomobject]@{ id = 'AAAAAAAAAAAAAAAAAAAA'; x = 'x1'; y = 'y1' },
    [pscustomobject]@{ id = '_zzzzzzzzzzzzzzzzzzz'; x = 'x3'; y = 'y3' }) }
Assert ((Get-FEPasskeyFingerprint $fpv) -eq 'ad2edc6f0cf21153') 'fingerprint matches server vector (ordinal sort)'
$threw = $false; try { ConvertFrom-FEPasskeyBundle 'FEPK1.bm90IGpzb24' | Out-Null } catch { $threw = $true }
Assert $threw 'damaged bundle refused'
$threw = $false; try { ConvertFrom-FEPasskeyBundle 'hello' | Out-Null } catch { $threw = $true }
Assert $threw 'non-bundle refused'

# ---- user side: Request Admin window + notifier (FamilyElevate.User.psm1)
Import-Module (Join-Path $PSScriptRoot '..\FamilyElevate.User.psm1') -Force
Assert ((Test-FEReason 'short') -like '*at least 10*') 'reason under 10 chars refused'
Assert ($null -eq (Test-FEReason 'Install a printer')) 'reason of 10+ chars accepted'
Assert ((Test-FEReason ('x' * 501)) -like '*under 500*') 'reason over 500 chars refused'
Assert ($null -ne (Test-FEReason '          a')) 'whitespace does not count'
$o = New-FERequestObject -Reason '  Install a printer  ' -Minutes 30 -Now 100
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
Assert ($o.reason -eq 'Install a printer' -and $o.minutes -eq 30 -and $o.user_sid -eq $me.User.Value -and $o.windows_user -eq $me.Name -and $o.client_ref -match '^[0-9a-f-]{36}$') 'request object has own SID/name'
$threw = $false; try { New-FERequestObject -Reason 'Install a printer' -Minutes 20 | Out-Null } catch { $threw = $true }
Assert $threw 'only 15/30/60 minutes offered'

$now = 1000000
$st = { param($state, $extra = @{}) $h = @{ state = $state; expires_utc = $now + 900; message = 'm' }; foreach ($k in $extra.Keys) { $h[$k] = $extra[$k] }; [pscustomobject]$h }
Assert ((Get-FEStatusKey $null ($now - 10) $now) -eq 'sending') 'no status yet: sending'
Assert ((Get-FEStatusKey $null ($now - 600) $now) -eq 'lost') 'no status after 2 min: lost'
Assert ((Get-FEStatusKey (& $st 'active' @{ warning = 'ending_soon' }) 0 $now) -eq 'ending') 'warning flag: ending'
Assert ((Get-FEStatusKey (& $st 'weird') 0 $now) -eq 'error') 'unknown state: error'
foreach ($k in 'submitting', 'pending', 'active', 'denied', 'expired', 'rejected', 'error', 'removed') {
    $v = Get-FEStatusView (& $st $k) 0 $now
    Assert ($v.Title -and $v.Body -and $v.Kind) "window view for $k"
}
$v = Get-FEStatusView (& $st 'active') 0 $now
Assert ($v.Body -like "*Run as administrator*" -and $v.Body -like '*YOUR OWN password*' -and $v.Body -like "*Don't sign out and back in*") 'approved view explains Run as administrator + own password'
Assert ((Get-FEStatusView (& $st 'removed' @{ closed = 2 }) 0 $now).Body -like '*2 program(s)*') 'removed view says programs were closed'
$v = Get-FEStatusView (& $st 'removed' @{ closed = 0; signout_needed = $true }) 0 $now
Assert ($v.Title -like '*please sign out*' -and $v.Kind -eq 'warn' -and $v.Body -like 'Please sign out now*') 'removed view asks to sign out when a sign-in can still elevate'
Assert ((Get-FEToast (& $st 'removed' @{ signout_needed = $true }) 0 $now).Body -like 'Please sign out now*') 'ended toast asks to sign out'

# notifier plan: one toast per change, no repeats, exits when nothing is open
$statuses = @{}
$reader = { param($r) $statuses[$r] }
$ref = '11111111-2222-3333-4444-555555555555'
$tr = @([pscustomobject]@{ client_ref = $ref; created_utc = $now - 5; minutes = 15; notified = '' })
$p = Get-FENotifierPlan -Tracked $tr -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 0 -and $p.Open -and $p.Tracked.Count -eq 1) 'plan: sending -> no toast, keep running'
$statuses[$ref] = & $st 'pending'
$p = Get-FENotifierPlan -Tracked $p.Tracked -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 0 -and $p.Open) 'plan: pending -> no toast'
$statuses[$ref] = & $st 'active'
$p = Get-FENotifierPlan -Tracked $p.Tracked -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 1 -and $p.Toasts[0].Key -eq 'active' -and $p.Toasts[0].Body -like '*Run as administrator*' -and $p.Open) 'plan: approved toast'
$p = Get-FENotifierPlan -Tracked $p.Tracked -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 0) 'plan: approved toast not repeated'
$statuses[$ref] = & $st 'active' @{ warning = 'ending_soon' }
$p = Get-FENotifierPlan -Tracked $p.Tracked -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 1 -and $p.Toasts[0].Key -eq 'ending') 'plan: 5-minute warning toast'
$statuses[$ref] = & $st 'removed' @{ closed = 1 }
$p = Get-FENotifierPlan -Tracked $p.Tracked -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 1 -and $p.Toasts[0].Key -eq 'removed' -and -not $p.Open) 'plan: ended toast, then nothing open'
$p = Get-FENotifierPlan -Tracked $p.Tracked -ReadStatus $reader -Now ($now + 7200)
Assert ($p.Toasts.Count -eq 0 -and $p.Tracked.Count -eq 0) 'plan: finished request forgotten after an hour'
# A 5-minute grant is inside the warning from the start: the first toast is still the approval.
$statuses[$ref] = & $st 'active' @{ warning = 'ending_soon' }
$p = Get-FENotifierPlan -Tracked @([pscustomobject]@{ client_ref = $ref; created_utc = $now; notified = 'pending' }) -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 1 -and $p.Toasts[0].Key -eq 'active' -and $p.Toasts[0].Body -like '*Run as administrator*' -and $p.Tracked[0].notified -eq 'ending') 'plan: short grant leads with the approval how-to'
$statuses[$ref] = & $st 'removed' @{ closed = 1 }
# Approved while signed out, removed before sign-in (reboot case): straight to "ended".
$p = Get-FENotifierPlan -Tracked @([pscustomobject]@{ client_ref = $ref; created_utc = $now; notified = '' }) -ReadStatus $reader -Now $now
Assert ($p.Toasts.Count -eq 1 -and $p.Toasts[0].Key -eq 'removed') 'plan: pending -> removed still toasts once'
$p = Get-FENotifierPlan -Tracked @([pscustomobject]@{ client_ref = $ref; created_utc = $now - 600; notified = '' }) -ReadStatus { $null } -Now $now
Assert ($p.Toasts.Count -eq 1 -and $p.Toasts[0].Key -eq 'lost' -and -not $p.Open) 'plan: never picked up -> one toast, stop'
foreach ($k in 'denied', 'expired', 'rejected', 'error') {
    $statuses[$ref] = & $st $k
    $p = Get-FENotifierPlan -Tracked @([pscustomobject]@{ client_ref = $ref; created_utc = $now; notified = '' }) -ReadStatus $reader -Now $now
    Assert ($p.Toasts.Count -eq 1 -and $p.Toasts[0].Key -eq $k -and -not $p.Open) "plan: $k toast"
}
$x = Get-FEToastXml -Title 'A & B <c>' -Body '"q"' -Urgent
$doc = New-Object Xml.XmlDocument; $doc.LoadXml($x)
Assert ($doc.toast.visual.binding.text[0] -eq 'A & B <c>' -and $doc.toast.scenario -eq 'reminder') 'toast XML escapes text; warning stays on screen'

# tracked list + real files, then the scripts themselves
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("fe-ui-" + [guid]::NewGuid().ToString('N'))
$dataRoot = Join-Path $tmp 'data'; $userRoot = Join-Path $tmp 'user'
New-Item -ItemType Directory -Path (Join-Path $dataRoot 'queue'), (Join-Path $dataRoot 'status') -Force | Out-Null
$up = Get-FEUserPaths -DataRoot $dataRoot -UserRoot $userRoot
Assert (@(Read-FETracked $up).Count -eq 0) 'no tracked requests at first'
$ref2 = Submit-FERequest -Reason 'Install a scanner app' -Minutes 60 -Paths $up
$q = [IO.File]::ReadAllText((Join-Path $dataRoot "queue\$ref2.json")) | ConvertFrom-Json
Assert ($q.client_ref -eq $ref2 -and $q.minutes -eq 60 -and $q.user_sid -eq $me.User.Value) 'Send writes the queue file the agent expects'
Assert (@(Read-FETracked $up).Count -eq 1 -and (Get-FEOpenRequest $up).client_ref -eq $ref2) 'request tracked and shown as open'
[IO.File]::WriteAllText((Join-Path $dataRoot "status\$ref2.json"), '{"client_ref":"' + $ref2 + '","state":"denied","message":"x"}')
Assert ($null -eq (Get-FEOpenRequest $up)) 'finished request not shown as open'
$planFile = Join-Path $tmp 'plan.json'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot '..\Notifier.ps1') -Once -PlanFile $planFile -DataRoot $dataRoot -UserRoot $userRoot
$pj = [IO.File]::ReadAllText($planFile) | ConvertFrom-Json
Assert ($LASTEXITCODE -eq 0 -and @($pj.toasts).Count -eq 1 -and $pj.toasts[0].Key -eq 'denied' -and -not $pj.open) 'Notifier.ps1 -Once plans the denied toast'
Assert ((@(Read-FETracked $up))[0].notified -eq 'denied') 'Notifier.ps1 remembers what it showed'
$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot '..\RequestAdmin.ps1') -SelfTest -DataRoot $dataRoot -UserRoot $userRoot 2>&1
Assert ($LASTEXITCODE -eq 0 -and ($out -join ' ') -like '*self-test OK*') "RequestAdmin.ps1 builds its window ($($out -join ' '))"
Remove-Item -LiteralPath $tmp -Recurse -Force

# ---- UAC account password generator
$pws = @(1..200 | ForEach-Object { New-FERandomPassword })
Assert (@($pws | Where-Object { $_.Length -ne 40 }).Count -eq 0) 'random password is 40 characters'
Assert (@($pws | Select-Object -Unique).Count -eq 200) 'random passwords differ'
Assert (@($pws | Where-Object { $_ -cnotmatch '[A-Z]' -or $_ -cnotmatch '[a-z]' -or $_ -notmatch '[0-9]' -or $_ -notmatch '[^A-Za-z0-9]' }).Count -eq 0) 'every class present (meets complexity rules)'
Assert (@($pws | Where-Object { $_ -match '[\s"''`$,;&|<>\\/]' }).Count -eq 0) 'no characters that need quoting'
$first = @{}; foreach ($p in $pws) { $first[$p[0]] = 1 }
Assert ($first.Count -gt 20) 'character positions are shuffled'

# ---- signed agent updates (vector signed by Node with a throwaway key, like scripts/sign-agent.ts)
$updKey = [pscustomobject]@{ x = 'aC1EPk2-ibIjuHV06fvGxpjgbWYiLye3Kb_5EoLAO-s'; y = '_hZseF4fAM-AxjoyuE5_2CEtsTattOhoAw1ULjOHL1Q' }
$upd = [pscustomobject]@{
    manifest = 'eyJ2ZXJzaW9uIjoiMS4yLjAiLCJmaWxlcyI6W3sibmFtZSI6IkFnZW50LnBzMSIsInNoYTI1NiI6ImNlOGMxZjMyMmQyYTJhOTRlOWRjOGE2M2Q4YmQ1NDg1Nzg3YmM2YjBlYzU0ZjRhZWE3NDYzNjc1ZmNhYzFjMTcifSx7Im5hbWUiOiJGYW1pbHlFbGV2YXRlLkNvbW1vbi5wc20xIiwic2hhMjU2IjoiZTc3ODczYmNjMDk2NmJlNmFlNzA2MjYyOGZiMGExYmUzY2NjYWQ3NTFhNDRiNTA1YzdkZmQxOGJjYTkzYmIzZCJ9LHsibmFtZSI6InVwZGF0ZS1rZXkuanNvbiIsInNoYTI1NiI6IjUwY2RlMzQyMTc2NTZlYzQ3NmIzYmE3OGNlMDU1NzZlYjUxMjA3OTQ3Y2RkZjU3OTA1YjEwMzIzNjdhYzk5NjgifSx7Im5hbWUiOiJpbnN0YWxsLnBzMSIsInNoYTI1NiI6Ijc4NjYwMmY2YWFhOWRmZDUwMmMwMDM4YjNhNTc2NjNjMTdiMGE1ZGViZWNlNmUwNDVmZTZkZDkzZTVlNTZiZmUifSx7Im5hbWUiOiJuZXctZmlsZS5wczEiLCJzaGEyNTYiOiI1ZGVjNTgzNDNmMWYxMDdkMGM0MWVmNTViNTE4ZmIyZDhjMGRlYmYwODZhNjVmOTBlY2NhMDgxODNiMGRjZTM5In1dfQ=='
    signature = 'MEUCID-C7tnKk3LWH4JMG35e3_3sUUJeyreZSpEmtoJ21TZIAiEA8wktuKiE5GCxW2_0jmtJQ7tnCUIY065JfUoHnPAfmiI'
}
$updFiles = @{ 'Agent.ps1' = "'agent two'`n"; 'FamilyElevate.Common.psm1' = "function Get-Two { 2 }`n"; 'update-key.json' = '{"x":"k","y":"k"}' + "`n"; 'install.ps1' = "'installer'`n"; 'new-file.ps1' = "'new'`n" }
$u = Test-FEUpdate -Update $upd -Key $updKey -Current '1.1.0'
Assert ($u.Ok -and $u.Version -eq '1.2.0' -and $u.Files.Count -eq 5) "signed newer update accepted ($($u.Reason))"
Assert ((Test-FEUpdate -Update $upd -Key $updKey -Current '0.0.0').Ok) 'unsigned build may update to a release'
Assert ((Test-FEUpdate -Update $upd -Key $updKey -Current '1.2.0').Reason -eq 'not_newer') 'same version ignored'
Assert ((Test-FEUpdate -Update $upd -Key $updKey -Current '1.10.0').Reason -eq 'not_newer') 'downgrade refused (1.10 is newer than 1.2)'
Assert ((Test-FEUpdate -Update $upd -Key $null -Current '1.1.0').Reason -eq 'no_update_key') 'no pinned key, no updates'
$otherKey = [pscustomobject]@{ x = $updKey.y; y = $updKey.x }
Assert ((Test-FEUpdate -Update $upd -Key $otherKey -Current '1.1.0').Reason -eq 'bad_signature') 'update signed by another key refused'
$text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($upd.manifest)).Replace('1.2.0', '1.3.0')
$forged = [pscustomobject]@{ manifest = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)); signature = $upd.signature }
Assert ((Test-FEUpdate -Update $forged -Key $updKey -Current '1.1.0').Reason -eq 'bad_signature') 'edited manifest refused'
Assert ((Test-FEUpdate -Update ([pscustomobject]@{ manifest = 'x'; signature = 'y' }) -Key $updKey -Current '1.1.0').Reason -eq 'malformed') 'garbage refused'

$root = Join-Path ([IO.Path]::GetTempPath()) ('fe-upd-' + [guid]::NewGuid().ToString('N'))
$inst = Join-Path $root 'install'; $stage = Join-Path $root 'update'
New-Item -ItemType Directory -Path $inst -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $inst 'Agent.ps1'), 'old agent')
Assert ((Get-FEAgentVersion -InstallDir $inst) -eq '0.0.0') 'no manifest: version 0.0.0'
$good = { param($n) , [Text.Encoding]::UTF8.GetBytes($updFiles[$n]) }
$bad = { param($n) $t = $updFiles[$n]; if ($n -eq 'new-file.ps1') { $t = 'evil' }; , [Text.Encoding]::UTF8.GetBytes($t) }
$threw = $false; try { Install-FEUpdate -Checked $u -Signature $upd.signature -Fetch $bad -StageDir $stage -InstallDir $inst } catch { $threw = $_.Exception.Message -like '*signed list*' }
Assert ($threw -and [IO.File]::ReadAllText((Join-Path $inst 'Agent.ps1')) -eq 'old agent' -and @(Get-ChildItem $inst).Count -eq 1) 'a swapped file stops the update before anything changes'
# One target can't be written (it's open): everything goes back.
[IO.File]::WriteAllText((Join-Path $inst 'update-key.json'), 'old key')
$lock = [IO.File]::Open((Join-Path $inst 'update-key.json'), 'Open', 'Read', 'Read')
$threw = $false; try { Install-FEUpdate -Checked $u -Signature $upd.signature -Fetch $good -StageDir $stage -InstallDir $inst } catch { $threw = $true } finally { $lock.Dispose() }
Assert ($threw -and [IO.File]::ReadAllText((Join-Path $inst 'Agent.ps1')) -eq 'old agent' -and (Get-FEAgentVersion -InstallDir $inst) -eq '0.0.0' -and -not (Test-Path (Join-Path $inst 'new-file.ps1'))) 'failed copy rolls back'
Install-FEUpdate -Checked $u -Signature $upd.signature -Fetch $good -StageDir $stage -InstallDir $inst
Assert ([IO.File]::ReadAllText((Join-Path $inst 'Agent.ps1')) -eq $updFiles['Agent.ps1'] -and (Test-Path (Join-Path $inst 'new-file.ps1'))) 'update copied in, new files included'
Assert ((Get-FEAgentVersion -InstallDir $inst) -eq '1.2.0' -and -not (Test-Path (Join-Path $inst 'install.ps1')) -and -not (Test-Path $stage)) 'version recorded, staging folder removed'
Remove-Item -LiteralPath $root -Recurse -Force

# ---- unattended mode (on throwaway registry keys)
$rk = 'HKCU:\Software\FamilyElevateUnitTest'
Remove-Item -Path $rk -Recurse -Force -ErrorAction SilentlyContinue
New-Item -Path "$rk\Policy" -Force | Out-Null
$ua = @{ FeKey = "$rk\FE"; PolicyKey = "$rk\Policy" }
function AdminPrompt { (Get-ItemProperty "$rk\Policy").ConsentPromptBehaviorAdmin }
Set-ItemProperty "$rk\Policy" -Name ConsentPromptBehaviorAdmin -Value 2 -Type DWord
Assert (-not (Test-FEUnattended -FeKey $ua.FeKey)) 'unattended mode off by default'
Enable-FEUnattended @ua; Enable-FEUnattended @ua
Assert ((Test-FEUnattended -FeKey $ua.FeKey) -and (AdminPrompt) -eq 1) 'on: administrators get the credential prompt'
Disable-FEUnattended @ua
Assert (-not (Test-FEUnattended -FeKey $ua.FeKey) -and (AdminPrompt) -eq 2) 'off: previous Windows setting restored (also after turning it on twice)'
Enable-FEUnattended @ua
Set-ItemProperty "$rk\Policy" -Name ConsentPromptBehaviorAdmin -Value 3 -Type DWord
Disable-FEUnattended @ua
Assert ((AdminPrompt) -eq 3) "off: someone else's later change is kept"
Remove-Item -Path $rk -Recurse -Force

if ($script:fails) { Write-Host "$script:fails failure(s)" -ForegroundColor Red; exit 1 }
Write-Host 'All unit tests passed.' -ForegroundColor Green
