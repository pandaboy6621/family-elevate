# End-to-end test of install -> request -> approve -> admin -> expiry -> reboot recovery -> uninstall.
# Runs on a GitHub Actions windows runner (Windows PowerShell 5.1, as an administrator) against a
# local elevate-server. server/scripts/ci-tool.ts stands in for the admin's phone (a software passkey
# going through the real approval page) and for a compromised server (forged decisions).
param(
    [Parameter(Mandatory)][string]$ServerUrl,
    [Parameter(Mandatory)][string]$DeviceId,
    [Parameter(Mandatory)][string]$DeviceSecret,
    [Parameter(Mandatory)][string]$ServerDir,
    [Parameter(Mandatory)][string]$Passkeys,
    [Parameter(Mandatory)][string]$PhoneFile
)
$ErrorActionPreference = 'Stop'
$win = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $win 'FamilyElevate.Common.psm1') -Force
$Paths = Get-FEPaths
$script:fails = 0
$work = Join-Path $env:RUNNER_TEMP 'fe-it'
New-Item -ItemType Directory -Path $work -Force | Out-Null
# The test user writes probe results here.
icacls $work /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null

function Assert($cond, [string]$name) {
    if ($cond) { Write-Host "PASS  $name" -ForegroundColor Green } else { Write-Host "FAIL  $name" -ForegroundColor Red; $script:fails++ }
}
function Wait-Until([scriptblock]$cond, [int]$Seconds = 30) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 500 }
    return [bool](& $cond)
}
function CiTool([string[]]$a) {
    Push-Location $ServerDir
    try { $out = & npx --no-install tsx scripts/ci-tool.ts @a 2>&1 } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "ci-tool $($a -join ' ') failed: $out" }
    ($out | Select-Object -Last 1) | ConvertFrom-Json
}

# ---------------------------------------------------------------- test user

$pw = 'Fe!' + [guid]::NewGuid().ToString('N') + 'a1'
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
if (Get-LocalUser -Name fe-test -ErrorAction SilentlyContinue) { Remove-LocalUser -Name fe-test }
New-LocalUser -Name fe-test -Password $sec -PasswordNeverExpires -AccountNeverExpires | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member fe-test
$cred = New-Object Management.Automation.PSCredential ("$env:COMPUTERNAME\fe-test", $sec)
# The UAC prompt tile's own account, made by install.ps1 (left over only if a run crashed).
if (Get-LocalUser -Name FamilyElevateAdmin -ErrorAction SilentlyContinue) { Remove-LocalUser -Name FamilyElevateAdmin }
$testSid = ConvertTo-FESid "$env:COMPUTERNAME\fe-test"
$adminBefore = @(Get-FEAdminMemberSids)
Write-Host "Test user SID $testSid; admins before: $($adminBefore -join ', ')"

function Get-StoredUacSecret {
    # What the tile would read: COMPUTER, user and password (the test runs as an administrator).
    Add-Type -AssemblyName System.Security
    $b = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($Paths.UacAccount),
        [Text.Encoding]::UTF8.GetBytes('FamilyElevate UAC account v1'), [Security.Cryptography.DataProtectionScope]::LocalMachine)
    $p = [Text.Encoding]::Unicode.GetString($b).Split("`n")
    [pscustomobject]@{ Domain = $p[0]; User = $p[1]; Password = $p[2] }
}
function Test-LocalPassword([string]$u, [string]$p) {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $c = New-Object DirectoryServices.AccountManagement.PrincipalContext ([DirectoryServices.AccountManagement.ContextType]::Machine)
    try { $c.ValidateCredentials($u, $p) } finally { $c.Dispose() }
}
function Get-AgentState { Read-FEJson $Paths.State }

function As-User([string]$script, [string[]]$a) {
    $args2 = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot $script)) + $a
    $p = Start-Process -FilePath powershell.exe -ArgumentList $args2 -Credential $cred -WorkingDirectory $env:SystemRoot -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) { throw "$script as fe-test exited $($p.ExitCode)" }
}
function Submit([string]$reason, [int]$minutes = 1, [string]$claimSid, [string]$claimName) {
    $ref = [guid]::NewGuid().ToString()
    $out = Join-Path $work "w-$ref.json"
    $a = @('-ClientRef', $ref, '-Reason', "`"$reason`"", '-Minutes', $minutes, '-ResultFile', $out)
    if ($claimSid) { $a += @('-ClaimSid', $claimSid) }
    if ($claimName) { $a += @('-ClaimName', "`"$claimName`"") }
    As-User 'write-request.ps1' $a
    [pscustomobject]@{ Ref = $ref; Probe = (Get-Content -LiteralPath $out -Raw | ConvertFrom-Json) }
}
function UserStatus([string]$ref) {
    $out = Join-Path $work "s-$ref.txt"
    As-User 'read-status.ps1' @('-ClientRef', $ref, '-ResultFile', $out)
    $t = (Get-Content -LiteralPath $out -Raw).Trim()
    if ($t -in 'MISSING', 'DENIED') { return $t }
    $t | ConvertFrom-Json
}
$uiHome = Join-Path $work 'ui-home'
function UiSubmit([string]$reason, [int]$minutes = 15) {
    $out = Join-Path $work "ui-$([guid]::NewGuid().ToString('N')).json"
    As-User 'ui-user.ps1' @('-Mode', 'submit', '-UserRoot', $uiHome, '-ResultFile', $out, '-Reason', "`"$reason`"", '-Minutes', $minutes)
    [pscustomobject]@{ Ref = (Get-Content -LiteralPath $out -Raw | ConvertFrom-Json).ref }
}
function UiNotify {
    $out = Join-Path $work "toast-$([guid]::NewGuid().ToString('N')).json"
    As-User 'ui-user.ps1' @('-Mode', 'notify', '-UserRoot', $uiHome, '-ResultFile', $out)
    $j = Get-Content -LiteralPath $out -Raw | ConvertFrom-Json
    Write-Host "Notifier: $($j | ConvertTo-Json -Depth 5 -Compress)"
    $j
}
function Status([string]$ref) { Read-FEJson (Join-Path $Paths.Status "$ref.json") }
function Report([string]$id) {
    $rep = $null
    [void](Wait-Until { $script:rep = CiTool @('report', $id); $null -ne $script:rep } 40)
    $script:rep
}
function WaitForRequest([string]$afterId) {
    $r = $null
    $ok = Wait-Until { $script:r = CiTool @('latest', $DeviceId); $script:r -and $script:r.id -ne $afterId -and $script:r.status -eq 'pending' } 30
    if (-not $ok) { throw 'request never reached the server' }
    $script:r
}

try {
    # ------------------------------------------------------------ install

    # Short delay before the post-approval password change, so the test can watch it happen.
    New-Item -Path 'HKLM:\SOFTWARE\FamilyElevate' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name RotateAfterOnceSeconds -Value 20 -Type DWord
    & (Join-Path $win 'install.ps1') -ServerUrl $ServerUrl -DeviceId $DeviceId -DeviceSecret $DeviceSecret -Passkeys $Passkeys
    $fa = Get-LocalUser -Name FamilyElevateAdmin -ErrorAction SilentlyContinue
    Assert ($fa -and $fa.Enabled -and (Test-FEIsAdmin $fa.SID.Value)) 'FamilyElevateAdmin created as an enabled administrator'
    Assert ($fa.PasswordExpires -eq $null -and -not $fa.UserMayChangePassword) 'its password never expires and only the agent changes it'
    $hidden = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -ErrorAction SilentlyContinue).FamilyElevateAdmin
    Assert ($hidden -eq 0) 'FamilyElevateAdmin hidden from the sign-in screen'
    Assert ((Get-FEUacAccountName) -eq "$env:COMPUTERNAME\FamilyElevateAdmin") 'UAC prompt account stored'
    $ua = (Get-Acl $Paths.UacAccount).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
    Assert ((@($ua) | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' }).Count -eq 0) 'stored account readable only by SYSTEM + Administrators'
    $s0 = Get-StoredUacSecret
    Assert ($s0.Password.Length -ge 40 -and (Test-LocalPassword FamilyElevateAdmin $s0.Password)) 'stored password is long, random and works'
    Assert (-not ([Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($Paths.UacAccount)) -match [regex]::Escape($s0.Password))) 'password not stored in plain text'
    $readOk = $true
    try { As-User 'read-file.ps1' @($Paths.UacAccount) } catch { $readOk = $false }
    Assert (-not $readOk) 'a standard user cannot read the stored account'
    $task = Get-ScheduledTask -TaskName 'FamilyElevate Agent'
    Assert ($task.State -eq 'Running') 'agent task running after install'
    Assert ($task.Principal.UserId -match 'SYSTEM|S-1-5-18') 'task runs as SYSTEM'
    Write-Host "Watchdog repetition: interval=$($task.Triggers[1].Repetition.Interval) duration='$($task.Triggers[1].Repetition.Duration)'"
    Assert ($task.Triggers[1].Repetition.Interval -eq 'PT1M') 'watchdog repeats every minute'
    Assert ([string]::IsNullOrEmpty($task.Triggers[1].Repetition.Duration)) 'watchdog repeats indefinitely'
    $cfg = Read-FEJson $Paths.Config
    Assert (@($cfg.ProtectedAdmins).Count -eq $adminBefore.Count) 'protected admins recorded'
    Assert ($cfg.Passkeys -and @($cfg.Passkeys.keys).Count -eq 1 -and $cfg.Passkeys.origin -eq 'http://localhost:3000') 'passkey pinned in config.json'
    Assert (@($cfg.ProtectedAdmins) -notcontains $testSid) 'test user not protected'
    $cfgAcl = (Get-Acl $Paths.Config).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
    Assert ((@($cfgAcl) | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' }).Count -eq 0) 'config.json readable only by SYSTEM + Administrators'
    Assert ([Diagnostics.EventLog]::SourceExists('FamilyElevate')) 'event log source registered'
    $menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
    Assert (Test-Path (Join-Path $menu 'Request Admin Access.lnk')) 'Start Menu shortcut created'
    Assert (Test-Path (Join-Path $menu 'StartUp\Family Elevate Notifier.lnk')) 'sign-in notifier shortcut created'
    foreach ($f in 'FamilyElevate.User.psm1', 'RequestAdmin.ps1', 'RequestAdmin.vbs', 'Notifier.ps1', 'FamilyElevateCP.dll') {
        Assert (Test-Path (Join-Path $Paths.Install $f)) "installed $f"
    }
    Assert ((Get-FECredentialProviderDll) -eq (Join-Path $Paths.Install 'FamilyElevateCP.dll')) 'UAC prompt tile registered to the installed DLL'

    # ------------------------------------------------------------ 1. approve, then "reboot" after expiry

    $latest = CiTool @('latest', $DeviceId)
    $s1 = Submit 'Install a printer driver please' 1
    Assert $s1.Probe.wrote 'standard user can create a request file'
    Assert ($s1.Probe.list_queue -eq 'denied') 'user cannot list the queue'
    Assert ($s1.Probe.read_config -eq 'denied') 'user cannot read config.json (device secret)'
    Assert ($s1.Probe.read_state -eq 'denied') 'user cannot read state.json'
    Assert ($s1.Probe.write_install -eq 'denied') 'user cannot modify the agent files'
    $r1 = WaitForRequest $(if ($latest) { $latest.id } else { '' })
    Assert ($r1.windows_user -like '*\fe-test') "server got the request for $($r1.windows_user)"
    Assert (-not (Test-Path (Join-Path $Paths.Queue "$($s1.Ref).json"))) 'queue file deleted'
    Assert (Wait-Until { (Status $s1.Ref).state -eq 'pending' } 10) 'status: pending'
    $us = UserStatus $s1.Ref
    Assert ($us -ne 'DENIED' -and $us -ne 'MISSING' -and $us.state -eq 'pending') 'user can read own status file'

    CiTool @('approve', $r1.id, '1', $PhoneFile) | Out-Null
    Assert (Wait-Until { Test-FEIsAdmin $testSid } 20) 'approved: user added to Administrators'
    Assert (Wait-Until { (Status $s1.Ref).state -eq 'active' } 10) 'status: active'
    $exp = [long]((Read-FEJson $Paths.State).elevations | Where-Object { $_.sid -eq $testSid }).expires_utc
    Assert ($exp -gt (Get-FEUnixTime)) 'expiry recorded in state.json'

    # Simulate a crash/reboot mid-elevation: agent down past the expiry.
    Disable-ScheduledTask -TaskName 'FamilyElevate Agent' | Out-Null
    Stop-ScheduledTask -TaskName 'FamilyElevate Agent'
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*FamilyElevate\Agent.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    while ((Get-FEUnixTime) -le $exp + 1) { Start-Sleep -Seconds 2 }
    Assert (Test-FEIsAdmin $testSid) 'still admin while agent is down (expected)'
    Enable-ScheduledTask -TaskName 'FamilyElevate Agent' | Out-Null
    Start-ScheduledTask -TaskName 'FamilyElevate Agent'
    Assert (Wait-Until { -not (Test-FEIsAdmin $testSid) } 20) 'expired elevation removed on agent start (reboot case)'
    Assert (Wait-Until { (Status $s1.Ref).state -eq 'removed' } 15) 'status: removed'
    $ev = Get-EventLog -LogName Application -Source FamilyElevate -InstanceId 1003 -Newest 1 -ErrorAction SilentlyContinue
    Assert ($ev -and $ev.Message -like '*on agent start*') 'event 1003 logged for start-up removal'
    $rep1 = Report $r1.id
    Assert ($rep1 -and $rep1.outcome -eq 'removed' -and $rep1.detail -eq 'on agent start' -and $rep1.baseline -eq 'ok') 'server got the removal report (reboot case)'

    # ------------------------------------------------------------ 2. deny

    #    Sent the way the Request Admin window sends it, followed by the notifier.
    $s2 = UiSubmit 'Need to install a game launcher' 15
    $r2 = WaitForRequest $r1.id
    Assert ($r2.reason -eq 'Need to install a game launcher' -and [int]$r2.minutes -eq 15) 'window request reached the server as typed'
    $n = UiNotify
    Assert (@($n.toasts).Count -eq 0 -and $n.open) 'notifier: nothing to say while pending'
    CiTool @('deny', $r2.id, $PhoneFile) | Out-Null
    Assert (Wait-Until { (Status $s2.Ref).state -eq 'denied' } 20) 'status: denied'
    Assert (-not (Test-FEIsAdmin $testSid)) 'denied: user stays standard'
    $n = UiNotify
    Assert (@($n.toasts).Count -eq 1 -and $n.toasts[0].Key -eq 'denied' -and -not $n.open) 'notifier: "Request denied" toast, then exits'
    $n = UiNotify
    Assert (@($n.toasts).Count -eq 0) 'notifier: no repeat toast'

    # ------------------------------------------------------------ 3. spoofed owner

    $adminSid = (Get-FEAdminMemberSids | Where-Object { $_ -like 'S-1-5-21-*' } | Select-Object -First 1)
    $s3 = Submit 'Pretending to be the admin user' 15 $adminSid (ConvertTo-FEAccountName $adminSid)
    Start-Sleep -Seconds 8
    $after = CiTool @('latest', $DeviceId)
    Assert ($after.id -eq $r2.id) 'spoofed request never reached the server'
    Assert ((Status $s3.Ref).state -eq 'rejected') 'spoofer told it was rejected'
    $ev = Get-EventLog -LogName Application -Source FamilyElevate -InstanceId 1300 -Newest 1 -ErrorAction SilentlyContinue
    Assert ($null -ne $ev) 'security event 1300 logged'

    # ------------------------------------------------------------ 4. stale approval

    $s4 = Submit 'Approval that arrives too late' 15
    $r4 = WaitForRequest $r2.id
    CiTool @('forge', $r4.id, '15', '-200', 'valid', $PhoneFile) | Out-Null
    Assert (Wait-Until { (Status $s4.Ref).state -eq 'expired' } 20) 'stale approval (200 s old) refused'
    Assert (-not (Test-FEIsAdmin $testSid)) 'stale approval: user stays standard'
    $rep4 = Report $r4.id
    Assert ($rep4 -and $rep4.outcome -eq 'not_granted' -and $rep4.detail -eq 'decision_too_old') 'server told the approval was not used'

    # ------------------------------------------------------------ 4b. compromised server
    #     Decisions written straight into the server database with a valid HMAC (the server has
    #     every device secret), but no genuine passkey signature for this approval.

    $lastId = $r4.id
    foreach ($case in @(
            @{ Mode = 'unpinned'; Why = 'bad_passkey_signature'; Name = 'signed with a key this PC never pinned' },
            @{ Mode = 'minutes'; Why = 'challenge_mismatch'; Name = 'admin approved 1 min, server says 15' },
            @{ Mode = "replay:$($r1.id)"; Why = 'replayed_nonce|challenge_mismatch'; Name = 'replays an earlier genuine approval' })) {
        $sf = Submit "Compromised server test: $($case.Mode.Split(':')[0])" 15
        $rf = WaitForRequest $lastId
        $lastId = $rf.id
        CiTool @('forge', $rf.id, '15', '0', $case.Mode, $PhoneFile) | Out-Null
        Assert (Wait-Until { (Status $sf.Ref).state -eq 'error' } 20) "forged approval refused: $($case.Name)"
        Assert (-not (Test-FEIsAdmin $testSid)) "forged approval: user stays standard ($($case.Mode.Split(':')[0]))"
        $repF = Report $rf.id
        Assert ($repF -and $repF.outcome -eq 'not_granted' -and $repF.detail -match $case.Why) "PC reported why it refused: $(if ($repF) { $repF.detail })"
    }
    $ev = Get-EventLog -LogName Application -Source FamilyElevate -InstanceId 1300 -Newest 1 -ErrorAction SilentlyContinue
    Assert ($ev -and $ev.Message -like '*could not be verified*') 'security event 1300 logged for forged approvals'

    # ------------------------------------------------------------ 5. expiry while running

    #     plus what a misbehaving admin might do: keep an elevated program open, add an admin
    #     account, add a scheduled task. All of it must be closed or reported.

    # A program fe-test started before the grant (standard token): must be left alone.
    $plain = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 900' `
        -Credential $cred -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -PassThru
    Assert (Wait-Until { $t = Get-FEProcessToken $plain.Id; $t -and $t.Sid -eq $testSid -and -not $t.Elevated } 10) 'standard program running as fe-test'

    $s5 = UiSubmit 'Short elevation, removed by the loop' 15
    $r5 = WaitForRequest $lastId
    CiTool @('approve', $r5.id, '1', $PhoneFile) | Out-Null
    Assert (Wait-Until { Test-FEIsAdmin $testSid } 20) 'approved again (asked for 15 min, approved for 1)'
    # 1 minute is inside the 5-minute warning; the first toast must still be the approval how-to.
    $n = UiNotify
    Assert (@($n.toasts).Count -eq 1 -and $n.toasts[0].Key -eq 'active' -and $n.toasts[0].Body -like '*Run as administrator*' -and $n.open) "notifier: approval toast ($(if (@($n.toasts).Count) { $n.toasts[0].Title }))"
    Assert (Wait-Until { (Status $s5.Ref).warning -eq 'ending_soon' } 10) 'status: 5-minute warning set'
    $n = UiNotify
    if (@($n.toasts).Count) { Assert ($n.toasts[0].Key -eq 'ending') 'notifier: "ends soon" toast' }

    # As fe-test, elevated ("Run as administrator"): a task at highest run level.
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Hidden -Command Start-Sleep 900'
    Register-ScheduledTask -TaskName 'FE-Test-Elevated' -Action $act -User "$env:COMPUTERNAME\fe-test" -Password $pw -RunLevel Highest | Out-Null
    Start-ScheduledTask -TaskName 'FE-Test-Elevated'
    Assert (Wait-Until { @(Get-FEElevatedProcesses -Sid $testSid).Count -ge 1 } 20) 'fe-test has an elevated program running'
    # A new sign-in while admin (like signing out and back in): split token, can elevate with a click.
    $late = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 900' `
        -Credential $cred -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -PassThru
    Assert (Wait-Until { $t = Get-FEProcessToken $late.Id; $t -and $t.ElevationType -eq 3 } 10) "sign-in during the grant has a split (admin-capable) token (type $((Get-FEProcessToken $late.Id).ElevationType))"
    Assert ((Get-FEProcessToken $plain.Id).ElevationType -ne 3) 'sign-in from before the grant has no admin token'
    New-LocalUser -Name fe-sneaky -NoPassword | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member fe-sneaky

    # The agent starts its daily schedule from install; note the password in use during the grant.
    Assert (Wait-Until { [long](Get-AgentState).uac_rotated_utc -gt 0 } 20) 'agent manages the FamilyElevateAdmin password'
    $sGrant = Get-StoredUacSecret
    Assert (Wait-Until { -not (Test-FEIsAdmin $testSid) } 80) 'removed by the running agent after 1 minute'
    Assert (Wait-Until { (Get-StoredUacSecret).Password -ne $sGrant.Password } 30) 'FamilyElevateAdmin password changed when the grant ended'
    Assert (-not (Test-LocalPassword FamilyElevateAdmin $sGrant.Password)) 'a password read during the grant no longer works'
    Assert (Wait-Until { @(Get-FEElevatedProcesses -Sid $testSid).Count -eq 0 } 15) 'elevated program closed at expiry'
    Assert ($null -ne (Get-Process -Id $plain.Id -ErrorAction SilentlyContinue)) 'standard program left running'
    Assert (Wait-Until { (Status $s5.Ref).state -eq 'removed' } 15) 'status: removed (loop)'
    Assert ([int](Status $s5.Ref).closed -ge 1) 'status tells the user programs were closed'
    Assert ((Status $s5.Ref).signout_needed -eq $true) 'status tells the user to sign out'
    $ev = Get-EventLog -LogName Application -Source FamilyElevate -InstanceId 1009 -Newest 1 -ErrorAction SilentlyContinue
    Assert ($ev -and $ev.Message -like '*can still approve admin prompts*') 'event 1009 logged for the admin-capable sign-in'
    $n = UiNotify
    Assert (@($n.toasts).Count -eq 1 -and $n.toasts[0].Key -eq 'removed' -and $n.toasts[0].Title -like '*please sign out*' -and $n.toasts[0].Body -like 'Please sign out now*' -and -not $n.open) 'notifier: "Admin access ended - please sign out" toast, then exits'
    $ev = Get-EventLog -LogName Application -Source FamilyElevate -InstanceId 1007 -Newest 1 -ErrorAction SilentlyContinue
    Assert ($null -ne $ev) 'event 1007 logged for closed programs'

    $rep5 = Report $r5.id
    Write-Host "Report: $($rep5 | ConvertTo-Json -Depth 5 -Compress)"
    Assert ($rep5 -and $rep5.outcome -eq 'removed' -and $rep5.baseline -eq 'ok') 'server got the report'
    Assert (@($rep5.closed_processes | Where-Object { $_ -like 'powershell (pid *' }).Count -ge 1) 'report lists the closed program'
    $has = { param($k, $c, $n) @($rep5.changes | Where-Object { $_.kind -eq $k -and $_.change -eq $c -and $_.name -like $n }).Count -eq 1 }
    Assert (& $has 'admin' 'added' '*\fe-sneaky') 'report: new administrator fe-sneaky'
    Assert (@($rep5.admin_capable_sessions).Count -eq 1 -and [int]$rep5.admin_capable_sessions[0].process_count -ge 1 -and @($rep5.admin_capable_sessions[0].processes) -contains 'powershell') 'report: one sign-in can still elevate (only the one made during the grant)'
    Assert (& $has 'user' 'added' 'fe-sneaky') 'report: new local account fe-sneaky'
    Assert (& $has 'task' 'added' '\FE-Test-Elevated') 'report: new scheduled task'
    Assert (@($rep5.changes | Where-Object { $_.kind -eq 'admin' -and $_.name -like '*\fe-test' }).Count -eq 0) "report doesn't list fe-test's own (removed) grant"
    $ev = Get-EventLog -LogName Application -Source FamilyElevate -InstanceId 1008 -Newest 1 -ErrorAction SilentlyContinue
    Assert ($ev -and $ev.Message -like '*fe-sneaky*') 'event 1008 lists the changes'

    Unregister-ScheduledTask -TaskName 'FE-Test-Elevated' -Confirm:$false
    Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member fe-sneaky
    Remove-LocalUser -Name fe-sneaky
    Stop-Process -Id $plain.Id, $late.Id -Force -ErrorAction SilentlyContinue

    # ------------------------------------------------------------ 5b. UAC prompt tile

    # fecptest.exe stands in for the UAC prompt (consent.exe): the tile only loads there, or in
    # the harness when CpTestMode is set. It finishes approved prompts as FamilyElevateAdmin.
    $cpDll = Join-Path $Paths.Install 'FamilyElevateCP.dll'
    $harness = Join-Path $work 'fecptest.exe'
    Copy-Item -LiteralPath (Join-Path $win 'credprov\bin\fecptest.exe') -Destination $harness -Force
    $E_NOTIMPL = '0x80004001'
    function Gate {
        $out = Join-Path $work "gate-$([guid]::NewGuid().ToString('N')).json"
        $p = Start-Process -FilePath $harness -ArgumentList @('gate', "`"$cpDll`"", "`"$out`"") -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -ne 0) { throw "fecptest gate exited $($p.ExitCode)" }
        Get-Content -LiteralPath $out -Raw | ConvertFrom-Json
    }
    $g = Gate
    Write-Host "Gate (test mode off): $($g | ConvertTo-Json -Compress)"
    Assert ($g.credui -eq $E_NOTIMPL -and $g.logon -eq $E_NOTIMPL) 'tile stays off outside the UAC prompt'
    if (-not (Test-Path 'HKLM:\SOFTWARE\FamilyElevate')) { New-Item -Path 'HKLM:\SOFTWARE\FamilyElevate' -Force | Out-Null }
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name CpTestMode -Value 1 -Type DWord
    # The harness runs as fe-test, who can't read the real file; give it a copy (test mode only),
    # once no password change is due.
    Assert (Wait-Until { [long](Get-AgentState).uac_rotate_utc -eq 0 } 60) 'no password change pending'
    $sTile = Get-StoredUacSecret
    $credCopy = Join-Path $work 'uac-account.bin'
    Copy-Item -LiteralPath $Paths.UacAccount -Destination $credCopy -Force
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name CpTestCredFile -Value $credCopy -Type String
    $g = Gate
    Write-Host "Gate (test mode on): $($g | ConvertTo-Json -Compress)"
    Assert ($g.credui -eq '0x00000000') 'tile offered on the admin prompt (CPUS_CREDUI)'
    Assert ($g.logon -eq $E_NOTIMPL -and $g.unlock -eq $E_NOTIMPL -and $g.change_password -eq $E_NOTIMPL) 'tile never on the sign-in, lock or change-password screens'
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name DisableUacTile -Value 1 -Type DWord
    Assert ((Gate).credui -eq $E_NOTIMPL) 'DisableUacTile=1 turns the tile off'
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name DisableUacTile
    $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $before = (Get-ItemProperty $policy).ConsentPromptBehaviorAdmin
    Assert ((Gate).autologon -eq $false) 'the tile waits for Submit normally'
    & (Join-Path $Paths.Install 'unattended-mode.ps1') -On
    Assert ((Gate).autologon -eq $true) 'unattended mode: the tile sends its request by itself'
    Assert ((Get-ItemProperty $policy).ConsentPromptBehaviorAdmin -eq 1) 'unattended mode: administrators get the same prompt'
    & (Join-Path $Paths.Install 'unattended-mode.ps1') -Off
    Assert ((Gate).autologon -eq $false -and (Get-ItemProperty $policy).ConsentPromptBehaviorAdmin -eq $before) 'unattended mode off: Windows setting restored'
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name CpTestCredFile -Value (Join-Path $work 'missing.bin') -Type String
    Assert ((Gate).credui -eq $E_NOTIMPL) 'no stored admin account: tile off'
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name CpTestCredFile -Value $credCopy -Type String

    function TileFlow([string]$reason) {
        $out = Join-Path $work "flow-$([guid]::NewGuid().ToString('N')).json"
        $a = @('flow', "`"$cpDll`"", "`"$out`"", "`"$reason`"", "`"$($sTile.Password)`"", '120')
        $p = Start-Process -FilePath $harness -ArgumentList $a -Credential $cred -WorkingDirectory $env:SystemRoot -PassThru -WindowStyle Hidden
        $null = $p.Handle   # without a cached handle, ExitCode stays empty for a -Credential process
        [pscustomobject]@{ Process = $p; Out = $out }
    }
    function TileResult($t) {
        if (-not $t.Process.WaitForExit(150000)) { $t.Process.Kill(); throw 'fecptest flow did not finish' }
        if ($t.Process.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $t.Out)) { throw "fecptest flow exited '$($t.Process.ExitCode)' without a result" }
        $j = Get-Content -LiteralPath $t.Out -Raw | ConvertFrom-Json
        Write-Host "Tile flow: $($j | ConvertTo-Json -Compress)"
        $j
    }

    $t1 = TileFlow 'Update the graphics driver'
    try { $r7 = WaitForRequest $r5.id } catch { try { TileResult $t1 | Out-Null } catch { }; throw }
    Assert ($r7.reason -eq 'Update the graphics driver' -and $r7.once -and [int]$r7.minutes -eq 1 -and $r7.windows_user -like '*\fe-test') 'tile request reached the server as one action, as fe-test'
    CiTool @('approve', $r7.id, '1', $PhoneFile) | Out-Null
    $j = TileResult $t1
    Assert ($j.usage -eq '0x00000000' -and $j.count -eq 1) 'tile shown'
    Assert ($j.submit_hr -eq '0x00000000' -and $j.submit_resp -eq 0 -and $j.status_waiting -like 'Waiting for approval*') 'submit: request sent, window stays open waiting'
    Assert ($j.edit_while_waiting -ne '0x00000000' -and $j.again_text -like 'Still waiting*') 'no edits or second submit while waiting'
    Assert ($j.changed -and $j.autologon_after -and $j.default_after -eq 0 -and $j.selected_autologon) 'approved: tile continues by itself'
    Assert ($j.final_resp -eq 2 -and $j.final_clsid -and $j.message_type -eq 2) 'approved: hands Windows a finished credential'
    Assert ($j.user -eq 'FamilyElevateAdmin' -and $j.domain -eq $env:COMPUTERNAME -and $j.password_matches) 'credential is FamilyElevateAdmin'
    Assert ($j.logon_ok -and $j.token_has_admins) 'that credential signs in as an administrator'
    Assert ($j.second_resp -eq 0) 'one action: no second credential without a new approval'
    Assert (-not (Test-FEIsAdmin $testSid)) 'fe-test was never added to Administrators'
    $rep7 = Report $r7.id
    Assert ($rep7 -and $rep7.outcome -eq 'one_action') "one action reported ($(if ($rep7) { $rep7.outcome }))"
    Assert (Wait-Until { (Get-StoredUacSecret).Password -ne $sTile.Password } 60) 'FamilyElevateAdmin password changed after the one action'
    Assert (-not (Test-LocalPassword FamilyElevateAdmin $sTile.Password)) 'the used password no longer works'
    Assert (Test-LocalPassword FamilyElevateAdmin (Get-StoredUacSecret).Password) 'the new stored password works'
    # The next prompt uses the new one.
    $sTile = Get-StoredUacSecret
    Copy-Item -LiteralPath $Paths.UacAccount -Destination $credCopy -Force

    $t2 = TileFlow ''
    try { $r8 = WaitForRequest $r7.id } catch { try { TileResult $t2 | Out-Null } catch { }; throw }
    Assert ($r8.reason -eq '' -and $r8.once) 'reason is optional on the tile'
    CiTool @('deny', $r8.id, $PhoneFile) | Out-Null
    $j = TileResult $t2
    Assert ($j.changed -and -not $j.autologon_after -and $j.status_after -like '*denied*') 'denied: tile says so and hands over nothing'
    Assert (-not (Test-FEIsAdmin $testSid)) 'denied: user stays standard'
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name CpTestMode
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\FamilyElevate' -Name CpTestCredFile

    # ------------------------------------------------------------ 6. uninstall while elevated

    $s6 = Submit 'Elevated when uninstall happens' 15
    $r6 = WaitForRequest $r8.id
    CiTool @('approve', $r6.id, '15', $PhoneFile) | Out-Null
    Assert (Wait-Until { Test-FEIsAdmin $testSid } 20) 'elevated before uninstall'
    & (Join-Path $Paths.Install 'uninstall.ps1')
    Assert (-not (Test-FEIsAdmin $testSid)) 'uninstall removed the temporary admin'
    $rep6 = Report $r6.id
    Assert ($rep6 -and $rep6.outcome -eq 'removed' -and $rep6.detail -eq 'uninstalled') 'uninstall reported the removal'
    $adminAfter = @(Get-FEAdminMemberSids)
    Assert ((Compare-Object $adminBefore $adminAfter) -eq $null) 'pre-existing admins untouched'
    Assert (-not (Get-ScheduledTask -TaskName 'FamilyElevate Agent' -ErrorAction SilentlyContinue)) 'task removed'
    Assert (-not (Test-Path $Paths.Data)) 'ProgramData folder removed'
    Assert (-not (Test-Path $Paths.Install)) 'Program Files folder removed'
    Assert (-not (Get-FECredentialProviderDll)) 'UAC prompt tile unregistered'
    Assert (-not (Test-Path 'HKLM:\SOFTWARE\FamilyElevate')) 'settings key removed'
    Assert (-not (Get-LocalUser -Name FamilyElevateAdmin -ErrorAction SilentlyContinue)) 'FamilyElevateAdmin removed'
    $hidden = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -ErrorAction SilentlyContinue
    Assert (-not ($hidden -and $hidden.PSObject.Properties.Name -contains 'FamilyElevateAdmin')) 'sign-in screen entry removed'
} catch {
    Write-Host "ERROR: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" -ForegroundColor Red
    $script:fails++
} finally {
    $log = Join-Path $Paths.Logs 'agent.log'
    if (Test-Path $log) { Write-Host '----- agent.log -----'; Get-Content $log -Tail 80 }
    if (Test-FEIsAdmin $testSid) { Remove-FEAdmin $testSid }
    Remove-Item -Path 'HKLM:\SOFTWARE\FamilyElevate' -Recurse -Force -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'FE-Test-Elevated' -Confirm:$false -ErrorAction SilentlyContinue
    if (Get-LocalUser -Name fe-sneaky -ErrorAction SilentlyContinue) {
        Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member fe-sneaky -ErrorAction SilentlyContinue
        Remove-LocalUser -Name fe-sneaky
    }
    Remove-LocalUser -Name fe-test -ErrorAction SilentlyContinue
    Remove-LocalUser -Name FamilyElevateAdmin -ErrorAction SilentlyContinue
}

if ($script:fails) { Write-Host "$script:fails failure(s)" -ForegroundColor Red; exit 1 }
Write-Host 'Integration test passed.' -ForegroundColor Green
