#Requires -Version 5.1
# Family Elevate - shared functions for the agent, installer and tests.
# Windows PowerShell 5.1 compatible. Keep this file ASCII-only (5.1 reads BOM-less files as ANSI).

Set-StrictMode -Version 3.0

$script:AdminsSid = 'S-1-5-32-544'
$script:UsersSid = 'S-1-5-32-545'
$script:SystemSid = 'S-1-5-18'
$script:OwnerRightsSid = 'S-1-3-4'
$script:EventSource = 'FamilyElevate'
$script:MaxMinutes = 60
$script:DecisionMaxAgeSeconds = 120
$script:DecisionMaxFutureSeconds = 300

# ---------------------------------------------------------------- paths

function Get-FEPaths {
    param([string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'))
    [pscustomobject]@{
        Data    = $DataRoot
        Queue   = Join-Path $DataRoot 'queue'
        Status  = Join-Path $DataRoot 'status'
        Logs    = Join-Path $DataRoot 'logs'
        Config  = Join-Path $DataRoot 'config.json'
        State   = Join-Path $DataRoot 'state.json'
        Baselines = Join-Path $DataRoot 'baselines'
        UacAccount = Join-Path $DataRoot 'uac-account.bin'   # the admin account the UAC prompt tile finishes as
        Update  = Join-Path $DataRoot 'update'       # where a new agent version is checked before it's copied in
        Install = Join-Path $env:ProgramFiles 'FamilyElevate'
    }
}

# ---------------------------------------------------------------- time / hex / crypto

function Get-FEUnixTime { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function ConvertFrom-FEHex {
    param([Parameter(Mandatory)][string]$Hex)
    if ($Hex.Length % 2 -ne 0 -or $Hex -notmatch '^[0-9a-fA-F]*$') { throw 'Invalid hex string' }
    $bytes = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    , $bytes
}

function ConvertTo-FEHex {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    ($Bytes | ForEach-Object { $_.ToString('x2') }) -join ''
}

function Get-FESha256Hex {
    param([byte[]]$Bytes = @())
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ConvertTo-FEHex $sha.ComputeHash([byte[]]$Bytes) } finally { $sha.Dispose() }
}

function Get-FEHmacHex {
    param([Parameter(Mandatory)][string]$SecretHex, [Parameter(Mandatory)][AllowEmptyString()][string]$Message)
    $h = New-Object Security.Cryptography.HMACSHA256 (, (ConvertFrom-FEHex $SecretHex))
    try { ConvertTo-FEHex $h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Message)) } finally { $h.Dispose() }
}

function Get-FEStringToSign {
    param([string]$Method, [string]$Path, [string]$Timestamp, [string]$BodySha256Hex)
    "{0}`n{1}`n{2}`n{3}" -f $Method.ToUpperInvariant(), $Path, $Timestamp, $BodySha256Hex
}

function Get-FEDecisionString {
    param([string]$RequestId, [string]$DeviceId, [string]$Decision, [long]$Minutes, [string]$Nonce, [long]$DecidedAt)
    (@('v1', $RequestId, $DeviceId, $Decision, $Minutes, $Nonce, $DecidedAt) -join '|')
}

# Constant-time comparison of two lowercase 64-char hex strings.
function Test-FEHexEqual {
    param([string]$A, [string]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    if ($A -cnotmatch '^[0-9a-f]{64}$' -or $B -cnotmatch '^[0-9a-f]{64}$') { return $false }
    $diff = 0
    for ($i = 0; $i -lt 64; $i++) { $diff = $diff -bor ([int][char]$A[$i] -bxor [int][char]$B[$i]) }
    return ($diff -eq 0)
}

# ---------------------------------------------------------------- decision verification

<#
  Returns [pscustomobject]@{ Ok; Reason; Decision; Minutes; Nonce }.
  Checks: shape, HMAC over the canonical string for OUR request and OUR device, nonce unseen,
  and that the decision is no older than 2 minutes (and not implausibly in the future).
#>
function Test-FEDecision {
    param(
        [Parameter(Mandatory)]$Response,           # parsed GET /api/requests/:id body
        [Parameter(Mandatory)][string]$RequestId,
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)][string]$SecretHex,
        [string[]]$SeenNonces = @(),
        [long]$Now = (Get-FEUnixTime)
    )
    $fail = { param($r) [pscustomobject]@{ Ok = $false; Reason = $r; Decision = $null; Minutes = 0; Nonce = $null } }

    if ($Response.id -cne $RequestId) { return & $fail 'request_id_mismatch' }
    $d = $null
    if ($Response.PSObject.Properties.Name -contains 'decision') { $d = $Response.decision }
    if ($null -eq $d) { return & $fail 'no_decision' }
    foreach ($p in 'decision', 'minutes', 'nonce', 'decided_at', 'sig') {
        if ($d.PSObject.Properties.Name -notcontains $p) { return & $fail "missing_$p" }
    }
    if ($d.decision -cne 'approved' -and $d.decision -cne 'denied') { return & $fail 'bad_decision' }
    if ($Response.status -cne $d.decision) { return & $fail 'status_mismatch' }
    if ($d.nonce -cnotmatch '^[0-9a-f]{32}$') { return & $fail 'bad_nonce' }
    $minutes = 0L; $decidedAt = 0L
    if (-not [long]::TryParse([string]$d.minutes, [ref]$minutes)) { return & $fail 'bad_minutes' }
    if (-not [long]::TryParse([string]$d.decided_at, [ref]$decidedAt)) { return & $fail 'bad_decided_at' }

    $expected = Get-FEHmacHex -SecretHex $SecretHex -Message (Get-FEDecisionString $RequestId $DeviceId $d.decision $minutes $d.nonce $decidedAt)
    if (-not (Test-FEHexEqual ([string]$d.sig) $expected)) { return & $fail 'bad_signature' }

    if ($SeenNonces -contains $d.nonce) { return & $fail 'replayed_nonce' }
    $age = $Now - $decidedAt
    if ($age -gt $script:DecisionMaxAgeSeconds) { return & $fail 'decision_too_old' }
    if ($age -lt -$script:DecisionMaxFutureSeconds) { return & $fail 'decision_in_future' }

    if ($d.decision -eq 'approved' -and ($minutes -lt 1 -or $minutes -gt $script:MaxMinutes)) { return & $fail 'bad_minutes' }
    [pscustomobject]@{ Ok = $true; Reason = 'ok'; Decision = $d.decision; Minutes = $minutes; Nonce = $d.nonce }
}

# ---------------------------------------------------------------- HTTP

<#
  Signed call to the elevate server. Returns [pscustomobject]@{ Status; Data }.
  Status 0 = network failure. Never throws for HTTP errors. The secret never appears in output.
#>
function Invoke-FEApi {
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][ValidateSet('GET', 'POST')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        $Body = $null,
        [int]$TimeoutSec = 15
    )
    # Windows PowerShell 5.1 defaults to TLS 1.0/1.1.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $bytes = [byte[]]@()
    if ($null -ne $Body) {
        $json = $Body | ConvertTo-Json -Compress -Depth 5
        $bytes = (New-Object Text.UTF8Encoding $false).GetBytes($json)
    }
    $ts = [string](Get-FEUnixTime)
    $sig = Get-FEHmacHex -SecretHex $Config.DeviceSecret -Message (Get-FEStringToSign $Method $Path $ts (Get-FESha256Hex $bytes))

    $req = [Net.HttpWebRequest]::Create($Config.ServerUrl.TrimEnd('/') + $Path)
    $req.Method = $Method
    $req.Timeout = $TimeoutSec * 1000
    $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.UserAgent = 'FamilyElevate-Agent/1'
    $req.Accept = 'application/json'
    $req.Headers.Add('X-Device-Id', $Config.DeviceId)
    $req.Headers.Add('X-Timestamp', $ts)
    $req.Headers.Add('X-Signature', $sig)
    $req.AllowAutoRedirect = $false
    try {
        if ($bytes.Length -gt 0) {
            $req.ContentType = 'application/json'
            $req.ContentLength = $bytes.Length
            $s = $req.GetRequestStream()
            try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Dispose() }
        }
        $resp = $req.GetResponse()
    } catch [Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { return [pscustomobject]@{ Status = 0; Data = $null; Error = $_.Exception.Status.ToString() } }
    } catch {
        return [pscustomobject]@{ Status = 0; Data = $null; Error = $_.Exception.GetType().Name }
    }
    try {
        $status = [int]$resp.StatusCode
        $reader = New-Object IO.StreamReader ($resp.GetResponseStream(), [Text.Encoding]::UTF8)
        $text = $reader.ReadToEnd()
        $reader.Dispose()
    } finally { $resp.Dispose() }
    $data = $null
    if ($text) { try { $data = $text | ConvertFrom-Json } catch { $data = $null } }
    [pscustomobject]@{ Status = $status; Data = $data; Error = $null }
}

# ---------------------------------------------------------------- JSON files

function Read-FEJson {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
}

# Write via temp file + replace, so a crash never leaves a half-written file. Keeps the target's ACL.
function Write-FEJsonAtomic {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Object)
    $json = $Object | ConvertTo-Json -Depth 10
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding $false))
    if (Test-Path -LiteralPath $Path) {
        # [NullString]::Value, not $null: PowerShell passes $null to a string parameter as "".
        [IO.File]::Replace($tmp, $Path, [NullString]::Value)
    } else {
        [IO.File]::Move($tmp, $Path)
    }
}

# ---------------------------------------------------------------- ACLs

function New-FERule {
    param(
        [Parameter(Mandatory)][string]$Sid,
        [Parameter(Mandatory)][Security.AccessControl.FileSystemRights]$Rights,
        [Security.AccessControl.InheritanceFlags]$Inherit = 'ContainerInherit, ObjectInherit',
        [Security.AccessControl.PropagationFlags]$Propagate = 'None'
    )
    $id = New-Object Security.Principal.SecurityIdentifier $Sid
    New-Object Security.AccessControl.FileSystemAccessRule ($id, $Rights, $Inherit, $Propagate, 'Allow')
}

# Replace a path's DACL with exactly these rules (inheritance from the parent removed).
function Set-FEExactAcl {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][object[]]$Rules)
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer) { $acl = New-Object Security.AccessControl.DirectorySecurity }
    else { $acl = New-Object Security.AccessControl.FileSecurity }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier $script:AdminsSid))
    foreach ($r in $Rules) {
        if (-not $item.PSIsContainer) {
            $r = New-Object Security.AccessControl.FileSystemAccessRule ($r.IdentityReference, $r.FileSystemRights, 'None', 'None', 'Allow')
        }
        $acl.AddAccessRule($r)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-FEDataRules {
    @(
        (New-FERule $script:SystemSid 'FullControl'),
        (New-FERule $script:AdminsSid 'FullControl')
    )
}

<#
  Queue: users may only create new files. They can't list the folder, read or change other
  people's files. OWNER RIGHTS (inherited to files only, with a harmless right) removes the
  owner's implicit WRITE_DAC/READ_CONTROL, so a user can't loosen their own file's ACL later.
#>
function Get-FEQueueRules {
    (Get-FEDataRules) + @(
        (New-FERule $script:UsersSid 'CreateFiles' 'None' 'None'),
        (New-FERule $script:OwnerRightsSid 'ReadAttributes' 'ObjectInherit' 'InheritOnly')
    )
}

function Get-FEFileOwnerSid {
    param([Parameter(Mandatory)][string]$Path)
    (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
}

# ---------------------------------------------------------------- Administrators group (by SID)

function Get-FEAdminGroup {
    $name = (New-Object Security.Principal.SecurityIdentifier $script:AdminsSid).Translate([Security.Principal.NTAccount]).Value
    $short = $name.Split('\')[-1]       # "Administrators", "Administratoren", ...
    [ADSI]("WinNT://$env:COMPUTERNAME/$short,group")
}

# ADSI instead of Get-LocalGroupMember: the cmdlet throws on orphaned or Azure AD members.
# Emits SIDs to the pipeline; callers wrap the call in @() to always get an array.
function Get-FEAdminMemberSids {
    $g = Get-FEAdminGroup
    $out = New-Object Collections.Generic.List[string]
    foreach ($m in @($g.Invoke('Members'))) {
        try {
            $bytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
            $out.Add((New-Object Security.Principal.SecurityIdentifier ($bytes, 0)).Value)
        } catch { }
    }
    $out.ToArray()
}

function Test-FEIsAdmin {
    param([Parameter(Mandatory)][string]$Sid)
    @(Get-FEAdminMemberSids) -contains $Sid
}

function Add-FEAdmin {
    param([Parameter(Mandatory)][string]$Sid)
    if (Test-FEIsAdmin $Sid) { return }
    (Get-FEAdminGroup).Add("WinNT://$Sid")
}

function Remove-FEAdmin {
    param([Parameter(Mandatory)][string]$Sid)
    if (-not (Test-FEIsAdmin $Sid)) { return }
    (Get-FEAdminGroup).Remove("WinNT://$Sid")
}

function ConvertTo-FEAccountName {
    param([Parameter(Mandatory)][string]$Sid)
    try { (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value }
    catch { $Sid }
}

function ConvertTo-FESid {
    param([Parameter(Mandatory)][string]$Account)
    try { (New-Object Security.Principal.NTAccount $Account).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch { $null }
}

# ---------------------------------------------------------------- passkey verification (end to end)

<#
  Every approval carries the WebAuthn assertion made by an approver's passkey (Face ID / Touch ID).
  The agent checks it here against the passkeys pinned in config.json at install, so neither the
  server nor anyone holding its database can grant admin: they'd need the passkey itself.
#>
$script:EcSource = @"
using System;
using System.Security.Cryptography;
namespace FamilyElevate {
  public static class EcVerify {
    // P-256 / SHA-256. x, y: public key coordinates (32 bytes). der: ASN.1 DER signature (as WebAuthn sends it).
    public static bool VerifyP256(byte[] x, byte[] y, byte[] data, byte[] der) {
      if (x == null || y == null || x.Length != 32 || y.Length != 32 || data == null) return false;
      byte[] sig = DerToP1363(der);
      if (sig == null) return false;
      byte[] blob = new byte[72];
      BitConverter.GetBytes(0x31534345).CopyTo(blob, 0);   // BCRYPT_ECDSA_PUBLIC_P256_MAGIC
      BitConverter.GetBytes(32).CopyTo(blob, 4);
      Buffer.BlockCopy(x, 0, blob, 8, 32);
      Buffer.BlockCopy(y, 0, blob, 40, 32);
      try {
        using (CngKey key = CngKey.Import(blob, CngKeyBlobFormat.EccPublicBlob))
        using (ECDsaCng ec = new ECDsaCng(key)) {
          ec.HashAlgorithm = CngAlgorithm.Sha256;
          return ec.VerifyData(data, sig);
        }
      } catch (CryptographicException) {
        return false;   // not a point on the curve, etc.
      }
    }

    static byte[] DerToP1363(byte[] d) {
      if (d == null || d.Length < 8 || d.Length > 72) return null;
      int i = 0;
      if (d[i++] != 0x30) return null;
      int len = d[i++];
      if (len >= 0x80 || len != d.Length - 2) return null;
      byte[] r = ReadInt(d, ref i);
      byte[] s = ReadInt(d, ref i);
      if (r == null || s == null || i != d.Length) return null;
      byte[] o = new byte[64];
      Buffer.BlockCopy(r, 0, o, 32 - r.Length, r.Length);
      Buffer.BlockCopy(s, 0, o, 64 - s.Length, s.Length);
      return o;
    }

    static byte[] ReadInt(byte[] d, ref int i) {
      if (i + 2 > d.Length || d[i++] != 0x02) return null;
      int n = d[i++];
      if (n == 0 || n >= 0x80 || i + n > d.Length) return null;
      int start = i;
      i += n;
      while (n > 1 && d[start] == 0) { start++; n--; }
      if (n > 32) return null;
      byte[] v = new byte[n];
      Buffer.BlockCopy(d, start, v, 0, n);
      return v;
    }
  }
}
"@

function Initialize-FEEc {
    if (-not ('FamilyElevate.EcVerify' -as [type])) {
        Add-Type -TypeDefinition $script:EcSource -Language CSharp -ReferencedAssemblies System.Core
    }
}

function ConvertFrom-FEBase64Url {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    if ($Text -cnotmatch '^[A-Za-z0-9_-]*$') { throw 'Invalid base64url' }
    $b = $Text.Replace('-', '+').Replace('_', '/')
    switch ($b.Length % 4) { 2 { $b += '==' } 3 { $b += '=' } 1 { throw 'Invalid base64url' } }
    , [Convert]::FromBase64String($b)
}

function ConvertTo-FEBase64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

# Keep in step with approvalChallenge() in server/src/webauthn.ts.
function Get-FEApprovalChallenge {
    param(
        [Parameter(Mandatory)][string]$RequestId,
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)][string]$AgentNonce,
        [Parameter(Mandatory)][string]$Decision,
        [Parameter(Mandatory)][long]$Minutes,
        [Parameter(Mandatory)][string]$Nonce
    )
    $text = "family-elevate/approve/v2|$RequestId|$DeviceId|$AgentNonce|$Decision|$Minutes|$Nonce"
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ConvertTo-FEBase64Url $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
}

function New-FEAgentNonce {
    $b = New-Object byte[] 16
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    ConvertTo-FEHex $b
}

<#
  Parse and check a passkey bundle from `elevate export-passkeys` ("FEPK1." + base64url JSON).
  Returns { rp_id, origin, keys = @({ id, label, x, y }) }.
#>
function ConvertFrom-FEPasskeyBundle {
    param([Parameter(Mandatory)][string]$Bundle)
    $Bundle = $Bundle.Trim()
    if (-not $Bundle.StartsWith('FEPK1.')) { throw 'Passkey bundle should start with FEPK1. (from: elevate export-passkeys)' }
    try { $json = [Text.Encoding]::UTF8.GetString((ConvertFrom-FEBase64Url $Bundle.Substring(6))); $b = $json | ConvertFrom-Json }
    catch { throw 'Passkey bundle is damaged (copy the whole line again)' }
    foreach ($k in 'rp_id', 'origin', 'keys') { if ($b.PSObject.Properties.Name -notcontains $k) { throw "Passkey bundle missing $k" } }
    $origin = $null
    if (-not [Uri]::TryCreate([string]$b.origin, 'Absolute', [ref]$origin)) { throw 'Passkey bundle origin is not a URL' }
    if ([string]$b.rp_id -notmatch '^[A-Za-z0-9.-]+$') { throw 'Passkey bundle rp_id is invalid' }
    $keys = @($b.keys)
    if ($keys.Count -lt 1) { throw 'Passkey bundle has no keys' }
    $out = foreach ($k in $keys) {
        if ([string]$k.id -cnotmatch '^[A-Za-z0-9_-]{16,}$') { throw 'Passkey bundle has a bad key id' }
        if ((ConvertFrom-FEBase64Url ([string]$k.x)).Length -ne 32 -or (ConvertFrom-FEBase64Url ([string]$k.y)).Length -ne 32) { throw "Passkey $($k.label) is not a P-256 key" }
        [pscustomobject]@{ id = [string]$k.id; label = [string]$k.label; x = [string]$k.x; y = [string]$k.y }
    }
    [pscustomobject]@{ rp_id = [string]$b.rp_id; origin = [string]$b.origin; keys = @($out) }
}

# Same as bundleFingerprint() in server/src/passkeyBundle.ts, to compare a PC with the server.
function Get-FEPasskeyFingerprint {
    param([Parameter(Mandatory)]$Passkeys)
    [string[]]$ids = @($Passkeys.keys | ForEach-Object { "$($_.id):$($_.x):$($_.y)" })
    [Array]::Sort($ids, [StringComparer]::Ordinal)
    $text = "$($Passkeys.rp_id)|$($Passkeys.origin)|$($ids -join ',')"
    (Get-FESha256Hex ([Text.Encoding]::UTF8.GetBytes($text))).Substring(0, 16)
}

function Test-FEHasProp { param($Object, [string]$Name) $null -ne $Object -and $Object.PSObject.Properties.Name -contains $Name }

<#
  Check a decision's passkey assertion. The challenge is rebuilt from this PC's own record of the
  request (request id, device id, the agent nonce it chose) plus the decision, minutes and nonce,
  so the passkey must have signed exactly this approval. $Counters: hashtable credential id ->
  last sign count (iCloud passkeys always report 0; a non-zero count must increase).
  Returns { Ok, Reason, CredentialId, SignCount, Label }.
#>
function Test-FEAssertion {
    param(
        [Parameter(Mandatory)]$Decision,
        [Parameter(Mandatory)][string]$RequestId,
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)][AllowEmptyString()][string]$AgentNonce,
        [AllowNull()]$Passkeys,
        [hashtable]$Counters = @{}
    )
    $fail = { param($r) [pscustomobject]@{ Ok = $false; Reason = $r; CredentialId = $null; SignCount = 0; Label = $null } }
    if ($null -eq $Passkeys -or @($Passkeys.keys).Count -eq 0) { return & $fail 'no_pinned_passkeys' }
    if ($AgentNonce -notmatch '^[0-9a-f]{32}$') { return & $fail 'no_agent_nonce' }
    if (-not (Test-FEHasProp $Decision 'assertion') -or $null -eq $Decision.assertion) { return & $fail 'no_assertion' }
    $a = $Decision.assertion
    foreach ($k in 'credential_id', 'authenticator_data', 'client_data_json', 'signature') {
        if (-not (Test-FEHasProp $a $k) -or -not ($a.$k -is [string])) { return & $fail "missing_$k" }
    }
    $key = @($Passkeys.keys | Where-Object { $_.id -ceq $a.credential_id }) | Select-Object -First 1
    if ($null -eq $key) { return & $fail 'unknown_passkey' }

    try {
        $cdjBytes = ConvertFrom-FEBase64Url $a.client_data_json
        $adBytes = ConvertFrom-FEBase64Url $a.authenticator_data
        $sigBytes = ConvertFrom-FEBase64Url $a.signature
        $cdj = [Text.Encoding]::UTF8.GetString($cdjBytes) | ConvertFrom-Json
    } catch { return & $fail 'malformed_assertion' }

    if (-not (Test-FEHasProp $cdj 'type') -or $cdj.type -cne 'webauthn.get') { return & $fail 'bad_type' }
    $expected = Get-FEApprovalChallenge -RequestId $RequestId -DeviceId $DeviceId -AgentNonce $AgentNonce `
        -Decision ([string]$Decision.decision) -Minutes ([long]$Decision.minutes) -Nonce ([string]$Decision.nonce)
    if (-not (Test-FEHasProp $cdj 'challenge') -or $cdj.challenge -cne $expected) { return & $fail 'challenge_mismatch' }
    if (-not (Test-FEHasProp $cdj 'origin') -or $cdj.origin -cne $Passkeys.origin) { return & $fail 'bad_origin' }
    if ((Test-FEHasProp $cdj 'crossOrigin') -and $cdj.crossOrigin -eq $true) { return & $fail 'bad_origin' }

    if ($adBytes.Length -lt 37) { return & $fail 'bad_authenticator_data' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $rpHash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$Passkeys.rp_id))
        $cdjHash = $sha.ComputeHash($cdjBytes)
    } finally { $sha.Dispose() }
    for ($i = 0; $i -lt 32; $i++) { if ($adBytes[$i] -ne $rpHash[$i]) { return & $fail 'bad_rp' } }
    $flags = $adBytes[32]
    if (($flags -band 0x01) -eq 0) { return & $fail 'no_user_presence' }
    if (($flags -band 0x04) -eq 0) { return & $fail 'no_user_verification' }
    $count = ([long]$adBytes[33] -shl 24) + ([long]$adBytes[34] -shl 16) + ([long]$adBytes[35] -shl 8) + [long]$adBytes[36]
    $prev = 0
    if ($Counters.ContainsKey($a.credential_id)) { $prev = [long]$Counters[$a.credential_id] }
    if (($count -gt 0 -or $prev -gt 0) -and $count -le $prev) { return & $fail 'counter_not_increasing' }

    $signed = New-Object byte[] ($adBytes.Length + 32)
    [Array]::Copy($adBytes, 0, $signed, 0, $adBytes.Length)
    [Array]::Copy($cdjHash, 0, $signed, $adBytes.Length, 32)
    Initialize-FEEc
    $ok = [FamilyElevate.EcVerify]::VerifyP256((ConvertFrom-FEBase64Url $key.x), (ConvertFrom-FEBase64Url $key.y), $signed, $sigBytes)
    if (-not $ok) { return & $fail 'bad_passkey_signature' }
    [pscustomobject]@{ Ok = $true; Reason = $null; CredentialId = $a.credential_id; SignCount = $count; Label = $key.label }
}

# ---------------------------------------------------------------- after a grant: elevated programs, change report

# Token owner + elevation of another process (the agent runs as SYSTEM, so it can query any).
$script:TokenSource = @"
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
namespace FamilyElevate {
  public static class TokenInfo {
    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    const uint TOKEN_QUERY = 0x0008;
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, int len, out int ret);

    // { owner SID, "1" if elevated else "0", elevation type (1 default, 2 full, 3 limited),
    //   Windows session id, logon session LUID as hex }, or null if the process can't be queried.
    public static string[] Query(int pid) {
      IntPtr p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
      if (p == IntPtr.Zero) return null;
      IntPtr t = IntPtr.Zero;
      try {
        if (!OpenProcessToken(p, TOKEN_QUERY, out t)) return null;
        int len;
        GetTokenInformation(t, 1 /* TokenUser */, IntPtr.Zero, 0, out len);
        if (len <= 0) return null;
        string sid;
        IntPtr buf = Marshal.AllocHGlobal(len);
        try {
          if (!GetTokenInformation(t, 1, buf, len, out len)) return null;
          sid = new SecurityIdentifier(Marshal.ReadIntPtr(buf)).Value;
        } finally { Marshal.FreeHGlobal(buf); }
        IntPtr e = Marshal.AllocHGlobal(64);
        try {
          if (!GetTokenInformation(t, 20 /* TokenElevation */, e, 4, out len)) return null;
          string elevated = Marshal.ReadInt32(e) != 0 ? "1" : "0";
          if (!GetTokenInformation(t, 18 /* TokenElevationType */, e, 4, out len)) return null;
          string type = Marshal.ReadInt32(e).ToString();
          if (!GetTokenInformation(t, 12 /* TokenSessionId */, e, 4, out len)) return null;
          string session = Marshal.ReadInt32(e).ToString();
          // TOKEN_STATISTICS: TokenId (LUID), then AuthenticationId (LUID) = the logon session.
          if (!GetTokenInformation(t, 10 /* TokenStatistics */, e, 64, out len)) return null;
          string logon = Marshal.ReadInt64(e, 8).ToString("x");
          return new string[] { sid, elevated, type, session, logon };
        } finally { Marshal.FreeHGlobal(e); }
      } finally {
        if (t != IntPtr.Zero) CloseHandle(t);
        CloseHandle(p);
      }
    }
  }
}
"@

function Initialize-FEToken {
    if (-not ('FamilyElevate.TokenInfo' -as [type])) { Add-Type -TypeDefinition $script:TokenSource -Language CSharp }
}

function Get-FEProcessToken {
    param([Parameter(Mandatory)][int]$ProcessId)
    Initialize-FEToken
    $q = [FamilyElevate.TokenInfo]::Query($ProcessId)
    if ($null -eq $q) { return $null }
    [pscustomobject]@{ Sid = $q[0]; Elevated = ($q[1] -eq '1'); ElevationType = [int]$q[2]; SessionId = [int]$q[3]; LogonId = $q[4] }
}

# Processes running as this user with an elevated (administrator) token.
function Get-FEElevatedProcesses {
    param([Parameter(Mandatory)][string]$Sid)
    Initialize-FEToken
    foreach ($p in [Diagnostics.Process]::GetProcesses()) {
        if ($p.Id -le 4) { continue }
        $q = [FamilyElevate.TokenInfo]::Query($p.Id)
        if ($null -ne $q -and $q[0] -eq $Sid -and $q[1] -eq '1') {
            [pscustomobject]@{ Id = $p.Id; Name = $p.ProcessName }
        }
    }
}

<#
  Windows fixes a sign-in's group membership when it signs in. A sign-in made while the user was
  an administrator gets a split token: its programs run limited (elevation type 3), but it holds a
  linked admin token, so UAC lets it elevate with a click and no password - even after it has been
  removed from Administrators - until that sign-in ends. Removal can't take that back; signing out
  does. Returns one entry per such logon session still open for this user.
#>
function Get-FEAdminCapableSessions {
    param([Parameter(Mandatory)][string]$Sid)
    Initialize-FEToken
    $found = @{}
    foreach ($p in [Diagnostics.Process]::GetProcesses()) {
        if ($p.Id -le 4) { continue }
        $q = [FamilyElevate.TokenInfo]::Query($p.Id)
        if ($null -eq $q -or $q[0] -ne $Sid -or $q[2] -ne '3') { continue }
        if (-not $found.ContainsKey($q[4])) { $found[$q[4]] = [pscustomobject]@{ LogonId = $q[4]; SessionId = [int]$q[3]; Names = New-Object Collections.Generic.List[string]; Count = 0 } }
        $e = $found[$q[4]]
        $e.Count++
        if (-not $e.Names.Contains($p.ProcessName)) { $e.Names.Add($p.ProcessName) }
    }
    @($found.Values | Sort-Object SessionId, LogonId)
}

<#
  Removing someone from Administrators doesn't touch programs they already started "as
  administrator": those keep their admin token. Close them. A few passes, because an elevated
  program can start elevated children while we work. Returns descriptions of what was closed.
#>
function Stop-FEElevatedProcesses {
    param([Parameter(Mandatory)][string]$Sid)
    $closed = New-Object Collections.Generic.List[string]
    for ($pass = 0; $pass -lt 3; $pass++) {
        $found = @(Get-FEElevatedProcesses -Sid $Sid)
        if ($found.Count -eq 0) { break }
        foreach ($p in $found) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop; $closed.Add("$($p.Name) (pid $($p.Id))") }
            catch { if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { $closed.Add("$($p.Name) (pid $($p.Id)) NOT closed") } }
        }
        Start-Sleep -Milliseconds 300
    }
    $closed.ToArray()
}

function Get-FEShortHash { param([string]$Text) (Get-FESha256Hex ([Text.Encoding]::UTF8.GetBytes($Text))).Substring(0, 16) }

<#
  What an administrator could have changed to keep access or hide: members of Administrators,
  local accounts (and whether they're enabled), scheduled tasks, services and drivers, and the
  agent's own files. Keys are "kind|id"; values carry a display name and a fingerprint.
#>
function Get-FESnapshot {
    $s = @{}
    foreach ($sid in @(Get-FEAdminMemberSids)) {
        $s["admin|$sid"] = @{ n = (ConvertTo-FEAccountName $sid); f = '' }
    }
    foreach ($u in @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction SilentlyContinue)) {
        $s["user|$($u.SID)"] = @{ n = [string]$u.Name; f = $(if ($u.Disabled) { 'disabled' } else { 'enabled' }) }
    }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        # Actions come in kinds (program, COM handler, ...) with different properties: use them all.
        $acts = (@($t.Actions) | ForEach-Object { (@($_.CimInstanceProperties) | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ',' }) -join ';'
        $name = "$($t.TaskPath)$($t.TaskName)"
        $s["task|$name"] = @{ n = $name; f = (Get-FEShortHash "$acts|$($t.Principal.UserId)|$($t.Principal.RunLevel)|$($t.Settings.Enabled)") }
    }
    foreach ($k in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
        $type = $k.GetValue('Type')
        if ($null -eq $type) { continue }               # not a service entry
        if (([int]$type -band 0x80) -ne 0) { continue } # per-user service instance: new name every logon
        $s["service|$($k.PSChildName)"] = @{ n = $k.PSChildName; f = (Get-FEShortHash "$($k.GetValue('ImagePath'))|$($k.GetValue('Start'))|$($k.GetValue('ObjectName'))") }
    }
    $inst = (Get-FEPaths).Install
    if (Test-Path -LiteralPath $inst) {
        foreach ($file in @(Get-ChildItem -LiteralPath $inst -File -Recurse -Force -ErrorAction SilentlyContinue)) {
            $rel = $file.FullName.Substring($inst.Length).TrimStart('\')
            $s["agentfile|$rel"] = @{ n = $rel; f = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.Substring(0, 16) }
        }
    }
    $s
}

function ConvertTo-FEHashtable {
    param($Object)
    if ($Object -is [hashtable]) { return $Object }
    $h = @{}
    foreach ($p in $Object.PSObject.Properties) { $h[$p.Name] = $p.Value }
    $h
}

# Differences between two snapshots: { kind, change (added|removed|changed), name }.
function Compare-FESnapshot {
    param([Parameter(Mandatory)]$Before, [Parameter(Mandatory)]$After)
    $b = ConvertTo-FEHashtable $Before
    $a = ConvertTo-FEHashtable $After
    $order = @{ admin = 0; user = 1; agentfile = 2; service = 3; task = 4 }
    $out = New-Object Collections.Generic.List[object]
    foreach ($k in $a.Keys) {
        $kind = $k.Split('|')[0]
        if (-not $b.ContainsKey($k)) { $out.Add([pscustomobject]@{ kind = $kind; change = 'added'; name = [string]$a[$k].n }) }
        elseif ([string]$b[$k].f -ne [string]$a[$k].f) { $out.Add([pscustomobject]@{ kind = $kind; change = 'changed'; name = [string]$a[$k].n }) }
    }
    foreach ($k in $b.Keys) {
        if (-not $a.ContainsKey($k)) { $out.Add([pscustomobject]@{ kind = $k.Split('|')[0]; change = 'removed'; name = [string]$b[$k].n }) }
    }
    $out | Sort-Object @{ e = { $order[$_.kind] } }, change, name
}

function Save-FEBaseline {
    param([Parameter(Mandatory)][string]$RequestId, [string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'))
    $dir = (Get-FEPaths -DataRoot $DataRoot).Baselines
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Write-FEJsonAtomic -Path (Join-Path $dir "$RequestId.json") -Object (Get-FESnapshot)
}

function Limit-FEText { param([string]$Text, [int]$Max) if ($Text.Length -le $Max) { $Text } else { $Text.Substring(0, $Max - 3) + '...' } }

<#
  The report sent to the server when a grant ends: what changed since the baseline taken just
  before admin was added, and which elevated programs were closed. Deletes the baseline.
#>
function New-FEGrantReport {
    param(
        [Parameter(Mandatory)][string]$RequestId,
        [Parameter(Mandatory)][ValidateSet('removed', 'not_granted', 'one_action')][string]$Outcome,
        [string]$Detail = '',
        [string[]]$Closed = @(),
        [object[]]$Lingering = @(),
        [string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate')
    )
    $changes = @(); $baseline = 'missing'
    if ($Outcome -eq 'removed') {
        $file = Join-Path (Get-FEPaths -DataRoot $DataRoot).Baselines "$RequestId.json"
        if (Test-Path -LiteralPath $file) {
            try {
                $changes = @(Compare-FESnapshot -Before (Read-FEJson $file) -After (Get-FESnapshot))
                $baseline = 'ok'
            } catch { $baseline = 'error' }
            Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        }
    } else {
        $baseline = 'ok'
    }
    [ordered]@{
        outcome          = $Outcome
        detail           = (Limit-FEText $Detail 200)
        baseline         = $baseline
        closed_processes = @($Closed | Select-Object -First 30 | ForEach-Object { Limit-FEText $_ 200 })
        changes          = @($changes | Select-Object -First 50 | ForEach-Object { [ordered]@{ kind = $_.kind; change = $_.change; name = (Limit-FEText $_.name 200) } })
        changes_total    = $changes.Count
        admin_capable_sessions = @($Lingering | Where-Object { $_ } | Select-Object -First 10 | ForEach-Object {
            [ordered]@{ session_id = [int]$_.SessionId; process_count = [int]$_.Count
                        processes = @($_.Names | Select-Object -First 5 | ForEach-Object { Limit-FEText $_ 100 }) } })
    }
}

# ---------------------------------------------------------------- logging

$script:LogPath = $null

function Initialize-FELog {
    param([Parameter(Mandatory)][string]$LogDir, [string]$Name = 'agent.log')
    if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
    $script:LogPath = Join-Path $LogDir $Name
}

<#
  Event IDs: 1000 start/stop, 1001 request submitted, 1002 approved + added, 1003 removed,
  1004 denied, 1005 expired, 1006 request rejected locally, 1007 elevated programs closed,
  1008 changes made during a grant, 1009 sign-in can still elevate after removal, 1010 UAC account password changed,
  1011 agent updated,
  1100 warning, 1200 error,
  1300 security (bad signature, replay, spoofed owner).
#>
function Write-FELog {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Information', 'Warning', 'Error')][string]$Level = 'Information',
        [int]$EventId = 0
    )
    $line = '{0} [{1}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level.Substring(0, 4).ToUpper(), $Message
    if ($script:LogPath) {
        try {
            $f = Get-Item -LiteralPath $script:LogPath -ErrorAction SilentlyContinue
            if ($f -and $f.Length -gt 1MB) {
                for ($i = 4; $i -ge 1; $i--) {
                    $src = "$($script:LogPath).$i"
                    if (Test-Path -LiteralPath $src) { Move-Item -LiteralPath $src -Destination "$($script:LogPath).$($i + 1)" -Force }
                }
                Move-Item -LiteralPath $script:LogPath -Destination "$($script:LogPath).1" -Force
            }
            [IO.File]::AppendAllText($script:LogPath, $line + "`r`n", (New-Object Text.UTF8Encoding $false))
        } catch { }
    }
    if ($EventId -gt 0) {
        try { Write-EventLog -LogName Application -Source $script:EventSource -EventId $EventId -EntryType $Level -Message $Message -ErrorAction Stop }
        catch { }
    }
}

# ---------------------------------------------------------------- UAC prompt tile (credential provider)

$script:CpClsid = '{9A504CC6-B067-4022-AEB4-FB4A87E06798}'
$script:CpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$script:CpClsid"
$script:CpClassKey = "HKLM:\SOFTWARE\Classes\CLSID\$script:CpClsid"

function Register-FECredentialProvider {
    <# Shows the "Request admin approval" tile on the UAC prompt. The DLL itself refuses the sign-in and lock screens. #>
    param([Parameter(Mandatory)][string]$DllPath)
    New-Item -Path $script:CpClassKey -Force | Out-Null
    Set-ItemProperty -Path $script:CpClassKey -Name '(default)' -Value 'FamilyElevateCP'
    $inproc = Join-Path $script:CpClassKey 'InprocServer32'
    New-Item -Path $inproc -Force | Out-Null
    Set-ItemProperty -Path $inproc -Name '(default)' -Value $DllPath
    Set-ItemProperty -Path $inproc -Name 'ThreadingModel' -Value 'Apartment'
    New-Item -Path $script:CpKey -Force | Out-Null
    Set-ItemProperty -Path $script:CpKey -Name '(default)' -Value 'FamilyElevateCP'
}

function Unregister-FECredentialProvider {
    foreach ($k in $script:CpKey, $script:CpClassKey) {
        if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Recurse -Force }
    }
}

function Get-FECredentialProviderDll {
    <# The registered DLL path, or $null when the tile isn't registered. #>
    if (-not (Test-Path -LiteralPath $script:CpKey)) { return $null }
    $inproc = Join-Path $script:CpClassKey 'InprocServer32'
    try { (Get-ItemProperty -LiteralPath $inproc -ErrorAction Stop).'(default)' } catch { $null }
}

# The UAC prompt tile finishes an approved prompt as a dedicated local administrator,
# FamilyElevateAdmin, that only Family Elevate uses. It is hidden from the sign-in screen and its
# password is 40 random characters that nobody ever sees or types. The name and password are kept
# with DPAPI (machine scope) in a file only SYSTEM and Administrators can read; the tile (SYSTEM,
# inside the UAC prompt) decrypts it only after the agent has verified a passkey approval for
# that prompt. The agent sets a new password shortly after every use, when a timed grant ends
# (the family member was an administrator and could have read the file) and once a day, so a
# copied password stops working soon after.
$script:UacEntropy = [Text.Encoding]::UTF8.GetBytes('FamilyElevate UAC account v1')
$script:UacAccountName = 'FamilyElevateAdmin'
$script:UacAccountMark = 'Family Elevate UAC prompt account (managed)'
$script:HiddenUsersKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'

function New-FERandomPassword {
    <# 40 characters from a CSPRNG, with every character class so any complexity policy is met. #>
    param([int]$Length = 40)
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+-.:=?@^_~')
    $all = -join $sets
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $buf = New-Object byte[] 4
        # Unbiased integer in [0, n): rejection sampling over 32 random bits.
        $next = {
            param([int]$n)
            $limit = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$n)
            do { $rng.GetBytes($buf); $v = [BitConverter]::ToUInt32($buf, 0) } while ($v -ge $limit)
            [int]($v % [uint32]$n)
        }
        $chars = New-Object Collections.Generic.List[char]
        foreach ($set in $sets) { $chars.Add($set[(& $next $set.Length)]) }
        while ($chars.Count -lt $Length) { $chars.Add($all[(& $next $all.Length)]) }
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $j = & $next ($i + 1)
            $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t
        }
        -join $chars
    } finally { $rng.Dispose() }
}

function Save-FEUacSecret {
    <# Encrypts "COMPUTER`nuser`npassword" for the tile and replaces the account file atomically. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Plain, [Parameter(Mandatory)][string]$DataRoot)
    Add-Type -AssemblyName System.Security
    $bytes = [Text.Encoding]::Unicode.GetBytes("$env:COMPUTERNAME`n$Name`n$Plain")
    try {
        $blob = [Security.Cryptography.ProtectedData]::Protect($bytes, $script:UacEntropy, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
    $path = (Get-FEPaths -DataRoot $DataRoot).UacAccount
    $tmp = "$path.tmp"
    # Locked down before any bytes go in.
    [IO.File]::WriteAllBytes($tmp, [byte[]]@())
    Set-FEExactAcl -Path $tmp -Rules (Get-FEDataRules)
    [IO.File]::WriteAllBytes($tmp, $blob)
    Move-Item -LiteralPath $tmp -Destination $path -Force
    Set-FEExactAcl -Path $path -Rules (Get-FEDataRules)
}

function Get-FEUacUser {
    <# The dedicated account, or $null. Throws if an account of that name exists that we didn't make. #>
    $u = Get-LocalUser -Name $script:UacAccountName -ErrorAction SilentlyContinue
    if ($u -and $u.Description -ne $script:UacAccountMark) {
        throw "A local account called $($script:UacAccountName) already exists and wasn't made by Family Elevate; rename or remove it first"
    }
    $u
}

function Update-FEUacPassword {
    <# Gives the dedicated account a new random password and stores it for the tile. #>
    param([string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'))
    $u = Get-FEUacUser
    if (-not $u) { throw "The $($script:UacAccountName) account doesn't exist (run set-uac-account.ps1)" }
    $plain = New-FERandomPassword
    try {
        ([adsi]"WinNT://./$($script:UacAccountName),user").SetPassword($plain)
        Save-FEUacSecret -Name $script:UacAccountName -Plain $plain -DataRoot $DataRoot
    } finally { $plain = $null }
}

function Initialize-FEUacAccount {
    <#
      Creates (or repairs) FamilyElevateAdmin: a local administrator hidden from the sign-in
      screen, with a random password stored for the tile. Returns COMPUTER\FamilyElevateAdmin.
    #>
    param([string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'))
    $name = $script:UacAccountName
    $u = Get-FEUacUser
    if (-not $u) {
        $tmp = ConvertTo-SecureString (New-FERandomPassword) -AsPlainText -Force
        $u = New-LocalUser -Name $name -Password $tmp -Description $script:UacAccountMark -FullName 'Family Elevate' `
            -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires
    }
    if (-not $u.Enabled) { Enable-LocalUser -Name $name }
    Set-LocalUser -Name $name -PasswordNeverExpires $true -UserMayChangePassword $false -AccountNeverExpires
    if (-not (Test-FEIsAdmin $u.SID.Value)) { Add-FEAdmin $u.SID.Value }
    # Not on the sign-in screen or in the UAC prompt's account list.
    if (-not (Test-Path -LiteralPath $script:HiddenUsersKey)) { New-Item -Path $script:HiddenUsersKey -Force | Out-Null }
    New-ItemProperty -LiteralPath $script:HiddenUsersKey -Name $name -Value 0 -PropertyType DWord -Force | Out-Null
    Update-FEUacPassword -DataRoot $DataRoot
    "$env:COMPUTERNAME\$name"
}

function Remove-FEUacAccount {
    <# Deletes the stored password, the dedicated account, its profile and the sign-in screen entry. #>
    param([string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'))
    $path = (Get-FEPaths -DataRoot $DataRoot).UacAccount
    Remove-Item -LiteralPath $path, "$path.tmp" -Force -ErrorAction SilentlyContinue
    $u = $null
    try { $u = Get-FEUacUser } catch { return }   # not ours: leave it alone
    if ($u) {
        $sid = $u.SID.Value
        Remove-LocalUser -Name $script:UacAccountName
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue |
            Where-Object { -not $_.Loaded } | Remove-CimInstance -ErrorAction SilentlyContinue
    }
    Remove-ItemProperty -LiteralPath $script:HiddenUsersKey -Name $script:UacAccountName -ErrorAction SilentlyContinue
}

function Get-FEUacAccountName {
    <# The stored account's name, or $null when none is stored (or it can't be read). #>
    param([string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'))
    $path = (Get-FEPaths -DataRoot $DataRoot).UacAccount
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        Add-Type -AssemblyName System.Security
        $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path), $script:UacEntropy, [Security.Cryptography.DataProtectionScope]::LocalMachine)
        $parts = [Text.Encoding]::Unicode.GetString($bytes).Split("`n")
        [Array]::Clear($bytes, 0, $bytes.Length)
        if ($parts.Count -ge 3) { "$($parts[0])\$($parts[1])" } else { $null }
    } catch { $null }
}

function Copy-FELockedFile {
    <# Copies over a DLL that may be loaded right now (a UAC prompt is open): a loaded file can be renamed, not overwritten. #>
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)
    try { Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop; return }
    catch { if (-not (Test-Path -LiteralPath $Destination)) { throw } }
    $old = '{0}.{1}.old' -f $Destination, [guid]::NewGuid().ToString('N')
    Move-Item -LiteralPath $Destination -Destination $old -Force
    Copy-Item -LiteralPath $Source -Destination $Destination -Force
}

# ---------------------------------------------------------------- unattended mode

# HKLM\SOFTWARE\FamilyElevate, DWORD UnattendedMode = 1: the tile sends its request as soon as a
# UAC prompt opens. ConsentPromptBehaviorAdmin = 1 makes Windows show administrators that same
# prompt (credentials, on the secure desktop) instead of Yes/No; the old value is put back later.
$script:FeKey = 'HKLM:\SOFTWARE\FamilyElevate'
$script:UacPolicyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

function Get-FERegValue {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

function Test-FEUnattended {
    param([string]$FeKey = $script:FeKey)
    (Get-FERegValue $FeKey 'UnattendedMode') -eq 1
}

function Enable-FEUnattended {
    param([string]$FeKey = $script:FeKey, [string]$PolicyKey = $script:UacPolicyKey)
    if (-not (Test-Path -LiteralPath $FeKey)) { New-Item -Path $FeKey -Force | Out-Null }
    if (-not (Test-FEUnattended -FeKey $FeKey)) {
        $prev = Get-FERegValue $PolicyKey 'ConsentPromptBehaviorAdmin'
        if ($null -eq $prev) { $prev = 5 }   # the Windows default
        Set-ItemProperty -LiteralPath $FeKey -Name PreviousAdminPrompt -Value ([int]$prev) -Type DWord
    }
    Set-ItemProperty -LiteralPath $FeKey -Name UnattendedMode -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $PolicyKey -Name ConsentPromptBehaviorAdmin -Value 1 -Type DWord
}

function Disable-FEUnattended {
    <# Does nothing when it's off. Leaves the Windows setting alone if someone has changed it since. #>
    param([string]$FeKey = $script:FeKey, [string]$PolicyKey = $script:UacPolicyKey)
    if (-not (Test-FEUnattended -FeKey $FeKey)) { return }
    $prev = Get-FERegValue $FeKey 'PreviousAdminPrompt'
    if ($null -ne $prev -and (Get-FERegValue $PolicyKey 'ConsentPromptBehaviorAdmin') -eq 1) {
        Set-ItemProperty -LiteralPath $PolicyKey -Name ConsentPromptBehaviorAdmin -Value ([int]$prev) -Type DWord
    }
    Remove-ItemProperty -LiteralPath $FeKey -Name UnattendedMode, PreviousAdminPrompt -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------- agent updates

<#
  A release's agent files are listed in agent-manifest.json (version, SHA-256 of each file), signed
  in CI with a key the server never has. The public half, update-key.json, is pinned at install and
  only a signed update can change it. So the server passes updates on but can't make one.
#>
function ConvertTo-FEVersion {
    param([AllowNull()][string]$Text)
    if ($Text -notmatch '^\d{1,5}\.\d{1,5}\.\d{1,5}$') { return $null }
    [version]$Text
}

function Get-FEAgentVersion {
    <# The installed release, or 0.0.0 for a build that isn't a signed release. #>
    param([string]$InstallDir = (Get-FEPaths).Install)
    try { $v = [string](Read-FEJson (Join-Path $InstallDir 'agent-manifest.json')).version } catch { $v = '' }
    if (ConvertTo-FEVersion $v) { $v } else { '0.0.0' }
}

function Get-FEUpdateKey {
    param([string]$InstallDir = (Get-FEPaths).Install)
    try { $k = Read-FEJson (Join-Path $InstallDir 'update-key.json') } catch { return $null }
    if ((Test-FEHasProp $k 'x') -and (Test-FEHasProp $k 'y') -and $k.x -and $k.y) { $k } else { $null }
}

function Test-FEUpdate {
    <#
      Checks an offered update: signature by the pinned key, then a newer version (never the same
      or an older one), then the file list. Returns { Ok, Reason, Version, Files, ManifestBytes }.
    #>
    param([Parameter(Mandatory)]$Update, [AllowNull()]$Key, [Parameter(Mandatory)][string]$Current)
    $fail = { param($r) [pscustomobject]@{ Ok = $false; Reason = $r; Version = $null; Files = @(); ManifestBytes = $null } }
    if ($null -eq $Key) { return & $fail 'no_update_key' }
    try {
        $bytes = [Convert]::FromBase64String([string]$Update.manifest)
        Initialize-FEEc
        $ok = [FamilyElevate.EcVerify]::VerifyP256((ConvertFrom-FEBase64Url ([string]$Key.x)), (ConvertFrom-FEBase64Url ([string]$Key.y)),
            $bytes, (ConvertFrom-FEBase64Url ([string]$Update.signature)))
    } catch { return & $fail 'malformed' }
    if (-not $ok) { return & $fail 'bad_signature' }
    try { $m = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json; $files = @($m.files); $new = ConvertTo-FEVersion ([string]$m.version) }
    catch { return & $fail 'malformed' }
    if ($null -eq $new) { return & $fail 'malformed' }
    if ($new -le (ConvertTo-FEVersion $Current)) { return & $fail 'not_newer' }
    foreach ($f in $files) {
        if ([string]$f.name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or [string]$f.sha256 -cnotmatch '^[0-9a-f]{64}$') { return & $fail 'malformed' }
    }
    foreach ($n in 'Agent.ps1', 'FamilyElevate.Common.psm1', 'update-key.json') {
        if (@($files | ForEach-Object { $_.name }) -cnotcontains $n) { return & $fail 'incomplete' }
    }
    [pscustomobject]@{ Ok = $true; Reason = $null; Version = [string]$m.version; Files = $files; ManifestBytes = $bytes }
}

function Install-FEUpdate {
    <#
      Puts a downloaded update in place. Everything is staged and checked first (SHA-256 against
      the signed list, scripts must parse); if copying fails half-way the old files are put back.
      $Fetch: script block, file name -> bytes. New files get the install folder's permissions.
    #>
    param(
        [Parameter(Mandatory)]$Checked,          # from Test-FEUpdate
        [Parameter(Mandatory)][string]$Signature,
        [Parameter(Mandatory)][scriptblock]$Fetch,
        [Parameter(Mandatory)][string]$StageDir,  # inside the data folder: SYSTEM and Administrators only
        [Parameter(Mandatory)][string]$InstallDir
    )
    if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force }
    $new = Join-Path $StageDir 'new'; $old = Join-Path $StageDir 'old'
    New-Item -ItemType Directory -Path $new, $old -Force | Out-Null
    try {
        foreach ($f in $Checked.Files) {
            if ($f.name -eq 'install.ps1') { continue }   # not kept on the PC
            $bytes = [byte[]](& $Fetch $f.name)
            if ((Get-FESha256Hex $bytes) -cne $f.sha256) { throw "$($f.name) doesn't match the signed list" }
            $p = Join-Path $new $f.name
            [IO.File]::WriteAllBytes($p, $bytes)
            if ($f.name -match '\.psm?1$') {
                $errs = $null
                [void][Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$errs)
                if (@($errs).Count) { throw "$($f.name) doesn't parse: $(@($errs)[0].Message)" }
            }
        }
        # The manifest goes last: until then the PC still counts as the old version.
        [IO.File]::WriteAllBytes((Join-Path $new 'agent-manifest.sig'), [Text.Encoding]::ASCII.GetBytes($Signature))
        [IO.File]::WriteAllBytes((Join-Path $new 'agent-manifest.json'), $Checked.ManifestBytes)
        $names = @(Get-ChildItem -LiteralPath $new -File | ForEach-Object { $_.Name } | Where-Object { $_ -ne 'agent-manifest.json' }) + 'agent-manifest.json'

        $added = @()
        foreach ($n in $names) {
            $cur = Join-Path $InstallDir $n
            if (Test-Path -LiteralPath $cur) { Copy-Item -LiteralPath $cur -Destination $old } else { $added += $n }
        }
        try {
            $copied = @()
            foreach ($n in $names) { Copy-FELockedFile -Source (Join-Path $new $n) -Destination (Join-Path $InstallDir $n); $copied += $n }
        } catch {
            # Each on its own, so one stubborn file doesn't keep the rest from going back.
            $why = $_
            foreach ($n in $names) {
                $dst = Join-Path $InstallDir $n
                try {
                    if ($added -contains $n) { Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue }
                    elseif ($copied -contains $n -or -not (Test-Path -LiteralPath $dst)) { Copy-FELockedFile -Source (Join-Path $old $n) -Destination $dst }
                } catch { Write-FELog "Could not put back ${n}: $($_.Exception.Message)" -Level Error -EventId 1200 }
            }
            throw $why
        }
    } finally { Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Export-ModuleMember -Function *-FE* -Variable AdminsSid, UsersSid, SystemSid
