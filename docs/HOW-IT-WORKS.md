# How Family Elevate works


## Windows agent

- Runs as SYSTEM from the task **FamilyElevate Agent**: an at-startup trigger starts a long-running
  loop, and a 1-minute repeating trigger acts as a watchdog (ignored while the loop runs,
  restarts it if it died). On every start it first removes anyone whose time is up.
- Accounts that were administrators at install time are protected: never added or removed.
- Data: `C:\ProgramData\FamilyElevate` (config + secret readable by SYSTEM/Administrators only;
  `queue\` lets users create files but not list or read them; `status\` files readable by their user).
- Logs: `C:\ProgramData\FamilyElevate\logs\agent.log` and Event Viewer, Application, source `FamilyElevate`
  (1001 submitted, 1002 approved, 1003 removed, 1004 denied, 1005 expired, 1007 elevated programs closed,
  1008 changes during a grant, 1009 a sign-in can still elevate after removal, 1300 security).
- Uninstall: `& "C:\Program Files\FamilyElevate\uninstall.ps1"` removes any temporary admin first.

### Check-in and updates

About once an hour (and at start) the agent posts its version to `/api/checkin`. If the server runs
a different signed release, the answer has that release's `agent-manifest.json` (version and SHA-256
of every agent file) and its signature. The agent:

1. checks the ECDSA P-256 signature against `update-key.json`, pinned at install. The private key is
   a GitHub Actions secret the server never has, so **a compromised server can't push code to a
   PC**; it can only hold updates back. A bad signature is logged as event 1300;
2. accepts only a higher version, so an old release with a known hole can't be put back;
3. waits until no request or grant is in progress, downloads the files into a SYSTEM-only folder,
   and checks every hash and that every script parses;
4. copies them in (putting the old ones back if that fails), logs event 1011 and exits. The task's
   1-minute watchdog starts the new version.

Updates replace files only. A release that changes the scheduled task, the folders' permissions or
the tile's registration still needs the installer.

### When a grant ends

Removing someone from Administrators doesn't affect programs they already started "as
administrator", and an administrator can change anything. So at the end of every grant the agent:

1. **Closes elevated programs** the user still has open (their standard programs are left alone).
2. **Compares the PC with a snapshot taken just before admin was added**: members of
   Administrators, local accounts (and enabled/disabled), scheduled tasks, services and drivers,
   and the agent's own files. Differences go to the PC's log (event 1008) and to the server.
3. **Looks for sign-ins that can still elevate.** Windows fixes a sign-in's groups when it signs
   in. If the user signed in (or out and back in) while they were an administrator, that sign-in
   keeps a hidden admin token: UAC still lets it elevate with a click, no password, after removal,
   until it signs out. Removal can't take that back, so the agent finds these sign-ins (their
   programs run with a split "limited" token), logs event 1009, tells the user in the window and a
   notification to sign out now, and includes them in the report. Signing in again after a grant
   ended is what fixes it; a restart does too.
4. **Reports to the server**, retrying until it gets through. The server records it in the audit
   log, marks the Discord message "Admin removed", and posts a separate alert if anything changed,
   programs had to be closed, or a sign-in can still elevate (that alert says which session, so you
   can ask them to sign out or sign them out remotely).

If an approved grant hasn't reported back 10 minutes after it should have ended, the server posts
a "No check-in" alert: the PC may just be off, or the agent was stopped. This catches an agent
silenced during a grant, which nothing on the PC itself can be trusted to report.

These checks can't stop a determined administrator; they make sure you find out. Short grants
for things you recognise remain the real safeguard. The installer warns if UAC is off (then every
program is elevated, and closing them at expiry closes everything the user has open).

### What the family member sees

- **Start Menu → Request Admin Access** opens a small window (no console flash; it's started
  through `RequestAdmin.vbs`). They type why (10–500 characters) and pick 15, 30 or 60 minutes.
  You can still approve a shorter time on the approval page.
- The window then shows the request's progress: sending → waiting for approval → approved / denied /
  expired. Reopening it later shows the request that's still going rather than a new form.
- Once approved, it explains in plain words: right-click the program → **Run as administrator** →
  type **your own** password. It deliberately does **not** suggest signing out and back in: a session
  started during the grant keeps an admin-capable sign-in after the grant ends, until the user signs
  out again.
- **Notifications** come from `Notifier.ps1`, which runs as the user (started by the window, and at
  every sign-in from the all-users Startup folder). It shows one notification each for: approved
  (with the Run as administrator steps), 5 minutes left (stays on screen until dismissed), ended
  (and how many admin programs were closed), denied, expired, and failures. It exits as soon as
  nothing is in progress, so normally nothing stays running. After a restart mid-grant, the
  "ended" notification appears at the next sign-in.
- **On the admin prompt itself**: when a program asks for administrator rights, the UAC prompt
  has a **Request admin approval** choice next to the administrator accounts (under **More
  choices** if it isn't shown). They may type a reason (optional) and press Submit: no duration,
  no password. The prompt says it's waiting; once approved on the phone it continues by itself
  and that one program starts as administrator, running as the hidden FamilyElevateAdmin account (as if
  an administrator had typed their password). Nobody is added to Administrators. Denied or expired: the prompt says
  so. The approval page and Discord show these as **One action**, with no duration to pick.
- Users can't list the queue or status folders, so each user's requests are remembered in
  `%LOCALAPPDATA%\FamilyElevate\requests.json`. The agent deletes status files after 3 days.

`windows/tests/write-request.ps1` still drops a request file by hand, for testing.

### The UAC prompt tile (`windows/credprov`)

A credential provider DLL in `C:\Program Files\FamilyElevate\FamilyElevateCP.dll`, registered
under `HKLM\...\Authentication\Credential Providers\{9A504CC6-B067-4022-AEB4-FB4A87E06798}`.

- It only works inside the UAC prompt (`consent.exe`, the CPUS_CREDUI scenario). On the sign-in,
  lock and change-password screens, and in other programs' password prompts, it declines to load,
  so it can't affect signing in.
- It writes a one-action (`once`) queue file *impersonating the signed-in user*, so the agent's
  usual owner check applies unchanged, and follows the status file.
- After the agent has verified the passkey approval it marks the request `approved_once`; only
  then does the tile read the stored account (`C:\ProgramData\FamilyElevate\uac-account.bin`,
  DPAPI machine scope, readable only by SYSTEM and Administrators) and hand it to Windows for that
  one prompt. The family member never sees or types it. The agent reports `one_action` to the
  server.
- That account is **FamilyElevateAdmin**, made by the installer: a local administrator hidden from
  the sign-in screen (`Winlogon\SpecialAccounts\UserList`), password never expires, users can't
  change it. Its password is 40 random characters. Anyone who is an administrator can decrypt
  the file (the DPAPI key belongs to the PC, not a person), and that includes the family member
  during a timed grant and the program an approval starts. So the agent gives it a new password
  2 minutes after each one-action approval, right after every timed grant ends, and once a day
  (event 1010): a copied password stops working soon after. No one's own password is stored.
- **Unattended mode** (`UnattendedMode` = 1 under `HKLM\SOFTWARE\FamilyElevate`, set by
  `unattended-mode.ps1`): the tile makes itself the default and submits once when the prompt opens.
  The script also sets the Windows policy `ConsentPromptBehaviorAdmin` to 1 so administrators get a
  credential prompt, and puts the old value back when turned off or uninstalled. The agent then
  accepts one-action requests from administrators. A new prompt cancels the request of one that was
  closed.
- Turn it off on one PC without reinstalling: `HKLM\SOFTWARE\FamilyElevate`, DWORD
  `DisableUacTile` = 1. Remove it: re-run the installer with `-NoUacTile`, or uninstall.
- The DLL is **not code-signed**. Windows loads it on normal PCs; with Smart App Control on
  (Windows 11 clean installs) Windows may block it, and then the tile simply doesn't appear —
  the Start Menu shortcut still works.
- CI builds it with MSVC (`windows/credprov/build.ps1`), tests it with `fecptest.exe` (a stand-in
  for the UAC prompt that only works while `CpTestMode` = 1, set by the test), and the image job
  ships it to PCs through the install code flow.

## Discord

Set `DISCORD_WEBHOOK_URL` (Channel settings → Integrations → Webhooks → Copy URL). Each request
posts one message whose content and embed title link to `/r/<id>`; the same message is edited
when the request is approved, denied or expires. Discord can't approve anything: the link only
opens the page, which needs a passkey. Mentions are disabled and request text is escaped.
Failed webhook calls are retried once and recorded as `notify.failed` in the audit log; the
webhook URL is never logged.

## ntfy

Set `NTFY_URL`, optionally `NTFY_TOPIC` (default `elevate`) and `NTFY_TOKEN` (sent as a Bearer
token, never logged); see [DEPLOY.md](../deploy/DEPLOY.md#ntfy-notifications). Discord, ntfy,
both or neither may be configured. A new request is published at priority 5 with a click URL and
one `view` action, both opening `/r/<id>`. There is no `http` action: like Discord, ntfy can't
approve anything. ntfy can't edit a message, so the outcome is published with the same
`sequence_id` (`r-<id>`), which replaces the notification on clients that support updates;
removal alerts use `r-<id>-check`. Request text is sent as plain text (no markdown) with control
and bidi-override characters removed and lengths capped.

## Security design

### Device request signing

Headers `X-Device-Id`, `X-Timestamp` (unix seconds), `X-Signature`:

```
key            = hex-decode(device secret)          # 32 bytes
string_to_sign = METHOD "\n" PATH "\n" TIMESTAMP "\n" hex(sha256(body))
X-Signature    = lowercase hex(HMAC-SHA256(key, string_to_sign))
```

`PATH` includes any query string. Empty body hashes as `sha256("")`. Skew over 5 min is rejected.

### Signed decision (returned by `GET /api/requests/:id` once decided)

```
v1|request_id|device_id|decision|minutes|nonce|decided_at
```

HMAC-SHA256 with the device secret, lowercase hex.

### Approval binding (checked end to end by each PC)

The WebAuthn challenge for a decision is

```
base64url(sha256("family-elevate/approve/v2|request_id|device_id|agent_nonce|decision|minutes|nonce"))
```

`agent_nonce` is 16 random bytes the PC's agent picks when it asks. The server checks the
assertion (single-use challenge, 2-minute TTL, user verification required), stores it, and
returns it to the PC with the decision. **The agent then checks it again itself**: it rebuilds
the challenge from its own record of the request, and verifies the passkey signature against the
public keys pinned in its config at install (`elevate export-passkeys`), plus RP id, origin and the
UV flag. So nobody holding the server or its database can grant admin: a forged, replayed or
altered approval fails on the PC. The HMAC-signed decision above is still checked too.

What the server could still do if compromised: deny or delay requests, and show a misleading
approval page for a request a family member really made. It can't invent one.

### Accounts, enrollment and sign-in rules

- Fresh install: `/enroll` takes a one-time token for the first admin's passkey, either
  `ENROLL_TOKEN` (env, at least 32 characters, works once ever) or `elevate enroll-token`
  (30 minutes, one use). Once any passkey exists, tokens are refused.
- Signing in with a passkey (user verification required) opens a 5-minute session. The session
  token lives only in the page's memory and goes in the request body, never a cookie, so another
  site can't use it; only its hash is stored. Removing the passkey that opened a session, or
  disabling its user, ends it.
- TOTP is only for a user's first sign-in: a setup code (RFC 6238, valid 24 hours) opens a
  10-minute session that can do one thing, register that user's passkey, after which the secret
  is deleted. Codes can't be reused; five wrong codes lock it for 15 minutes; unknown usernames
  get the same answer as wrong codes. TOTP never approves, so each PC's own passkey-signature
  check is unchanged.
- Approvals: the server offers, and accepts, only passkeys of active users allowed for that PC
  (admins, or approvers assigned to it). Each PC pins only those keys too, so even a server that
  ignored assignments couldn't get an approval past the PC.
- Every user, passkey, PC and setting change is audited and announced on Discord. There's always
  an active admin. Recovery without any passkey needs shell access to the server
  (`elevate reset-user`).
- `/enroll` is only reachable from the home network and VPN (Traefik allowlist). Only ES256
  platform passkeys are accepted, because that is what each PC verifies.

Device POSTs are also replay-protected: a signature the server already accepted is refused.

