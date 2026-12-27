# Family Elevate: admin guide

Day-to-day running of Family Elevate once the server is up ([deploy/DEPLOY.md](../deploy/DEPLOY.md)).
Admin commands run on the server as `docker exec elevate elevate <command>`, shortened to
`elevate <command>` below; run it with no command for the list. `elevate.example.com` stands for
your own host name.

## Everyday tasks

### Add a family PC

No copy of the repository is needed on the PC. On the account page
(`https://elevate.example.com/enroll`, at home or on the VPN), sign in as an admin, open
**Family PCs → Add a PC**, name it and tick who can approve for it. The page gives a one-time
**install code** (one use, valid 24 hours) in two forms:

- **Download installer**: a small `.cmd` file. Copy it to the PC (a remote-support tool's file transfer works)
  and double-click it; it asks for administrator rights. Delete it afterwards.
- **Manual setup**: a command to paste into Windows PowerShell (Admin) on the PC:
  ```powershell
  & ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing 'https://elevate.example.com/agent/setup.ps1'))) -ServerUrl 'https://elevate.example.com' -Code 'XXXXX-XXXXX-XXXXX-XXXXX'
  ```

Either way the PC downloads `setup.ps1` (public, no secrets), trades the code at `/agent/claim`
for a new device secret, its passkey bundle and the agent files (each SHA-256 checked), and runs
`install.ps1`. The secret goes only to the PC; nobody sees it. A used, expired or replaced code
is refused, and every install posts to Discord. **New install code** on a PC reinstalls or
upgrades it (the PC gets a new secret).

From the server instead: `elevate add-device "Mum's laptop"`, then `elevate install-code <device-id>`
prints the same command. The old way still works: copy the `windows\` folder across and run
`install.ps1 -ServerUrl ... -DeviceId ... -DeviceSecret ... -Passkeys ...` with the secret from
`add-device` and the bundle from `elevate export-passkeys <device-id>`.

- The installer prints the passkey fingerprint: it must match the page (or `export-passkeys`).
- It records the PC's current administrators as **protected** (never added or removed), registers
  the agent, adds **Request Admin Access** to the Start Menu for everyone, adds the
  **Request admin approval** tile to the UAC prompt (skip it with `install.ps1 -NoUacTile`), and
  runs a self-test against the server.
- For the tile it creates **FamilyElevateAdmin**, a local administrator only Family Elevate uses.
  It's hidden from the sign-in screen and has a random 40-character password that nobody knows or
  types; the agent changes it after each use, when a timed grant ends and daily. Your own admin
  account is never stored. If the tile stops working, repair it with
  `C:\Program Files\FamilyElevate\set-uac-account.ps1` as an administrator; `-Remove` takes the
  tile and the account away.
- Family members should use **standard** accounts. Anyone who is already an administrator can't
  request (and doesn't need to), except from the UAC prompt in [unattended mode](#unattended-mode).
- Don't paste the secret anywhere else; it lives only in `C:\ProgramData\FamilyElevate\config.json`
  (SYSTEM + Administrators). If it leaks, revoke the device and add it again.

Re-running the installer (or `install.ps1`) upgrades the files and keeps state, the protected-admin list (unless
`-ResetProtectedAdmins`) and the pinned passkeys (unless `-Passkeys` is given).

### Unattended mode

For a PC where every admin prompt should come to your phone without anyone pressing Submit. On the
PC, as an administrator:

```powershell
& "C:\Program Files\FamilyElevate\unattended-mode.ps1" -On     # -Off to undo; neither shows the state
```

- The UAC prompt picks **Request admin approval** and sends the request as soon as it opens. You
  still approve each one with your passkey. The prompt has to stay open until you do.
- **Administrators** get this prompt too, instead of Yes/No, and Windows stops elevating its own
  settings silently. An approved program runs as FamilyElevateAdmin, so anything it installs "for
  this user only" lands in that account. Typing your own administrator password in the prompt
  still works, e.g. when the server is down.
- The request says who asked and "Sent automatically (unattended mode)", not which program: Windows
  doesn't tell the tile. If you didn't expect it, deny it.
- The limit of 10 requests an hour per PC still applies.
- Family PCs on the account page shows which PCs have it on.

### Remove a PC

On the account page: Family PCs → **Revoke**. Or on the server:

```bash
elevate list-devices
elevate revoke-device dev_...         # the server refuses that PC from now on
```

Then on the PC, as an administrator: `& "C:\Program Files\FamilyElevate\uninstall.ps1"`. It
removes anyone's temporary admin first (closing their elevated programs and reporting it), then
the task, shortcuts and folders. `-KeepLogs` keeps `C:\ProgramData\FamilyElevate\logs`.

### Users, roles and passkeys (account page)

Everything happens on `https://elevate.example.com/enroll`, reachable only at home or on the VPN.
Sign in with your passkey; the page stays signed in for 5 minutes.

- **Pending requests** at the top lists the requests you're allowed to decide (refreshed every
  15 seconds). **Review and decide** opens the same approval page the Discord message links to.

- **Roles.** The first user is the **admin**: approves for every PC and manages users, passkeys,
  PCs and settings. **Approvers** approve only for the PCs the admin ticks for them, and manage
  their own passkeys. Discord and the audit log show who approved each request.
- **Add a user.** Users → Add a user: name, username, role and PCs. The page shows a setup QR code
  once (valid 24 hours). They scan it into an authenticator app (Apple Passwords, Google
  Authenticator, Bitwarden...), open the page, choose **First time?**, enter their username and
  the 6-digit code, and create their passkey. The code then stops working: from then on it's
  passkey only. TOTP can never approve anything.
- **Change or remove a user.** Edit (name, role, status, PCs), **Reset sign-in** (a new setup code,
  optionally removing their passkeys, e.g. after a lost phone) or Delete. There is always at least
  one active admin, and you can't remove your own last passkey.
- **Invite only** (Settings, on by default). Off: anyone at home or on the VPN can request an
  account; it stays *pending*, with no PCs and no approvals, until you set it to Active.
- **Your passkeys.** One Apple Passwords passkey covers every device on your Apple Account, so you
  don't add one per device. Add another only for a different password manager or a security key.
  When adding, pick where to save it when the browser asks; a password manager's extension may
  jump in first, so turn it off for that step if you want Apple Passwords.
- **Update the PCs.** Each PC only trusts the passkeys pinned on it: its approvers' and every
  admin's. After changing who can approve for a PC (users, roles, PCs, passkeys), copy that PC's
  bundle from **Family PCs** and run on it:
  ```powershell
  & "C:\Program Files\FamilyElevate\update-passkeys.ps1" -Passkeys FEPK1...
  ```
  Check the fingerprint matches the page.

Every change posts a 👤 message to Discord. One you didn't make means someone got past the
home/VPN-only page and a passkey: undo it and check the audit log.

### See what happened

- **Server audit log** (every request, decision, failed passkey check, bad device signature,
  report and alert; append-only):
  ```bash
  elevate audit              # newest 50 (times in UTC)
  elevate audit 200
  elevate audit --request <id>   # the id is the last part of the /r/<id> link
  ```
- **On the PC**: Event Viewer → Windows Logs → Application, source `FamilyElevate`, or
  `C:\ProgramData\FamilyElevate\logs\agent.log`. Event IDs are listed under
  [Windows agent](HOW-IT-WORKS.md#windows-agent).
- **Discord**: each request's message is updated in place (Approved / Denied / Expired, then
  "Admin removed"). Separate ⚠️ messages flag anything to look at after a grant.

### Update

- **Server**: `docker compose pull && docker compose up -d` in the stack folder. Images are
  published for every release (`ghcr.io/pandaboy6621/family-elevate-server:<version>`) and
  `:latest` follows `main`. Database migrations run on start. Update the server before the PCs
  when both change.
- **PCs** update themselves. Each one checks in about once an hour; when the server runs a newer
  signed release, the PC checks the signature, installs it (never during a request or a grant) and
  restarts the agent within a minute. Family PCs shows each PC's version and last check-in.
  This needs the one-time setup below, and only covers release images (`v*` tags), not `:latest`
  builds of `main`.
- **By hand** (PCs from before 1.2.0, once, or a replaced update key): on the account page, **New
  install code** for the PC, then run the installer again on it. It upgrades the files and keeps
  state and settings (the PC gets a new device secret).

#### Set up automatic updates (once)

From a copy of the repository, signed in to `gh`:

```bash
node server/scripts/update-key.mjs | gh secret set UPDATE_SIGNING_KEY
git add windows/update-key.json && git commit -m "Add the agent update key"
```

The private key goes straight into the GitHub secret; PCs pin the public half when they're
installed. Then tag a release, update the server and reinstall each PC one last time. Anyone who
can change that secret or push a release tag can run code on every PC, so protect the GitHub account.

## Recovery

### Lost or stolen iPhone (or Mac)

A passkey still needs Face ID / Touch ID or the device passcode, and only opens approval pages
for requests a family member really made. If the device is gone for good, or the passcode may be
known:

- **Someone else's device:** on the account page, Users → **Reset sign-in** for them and choose to
  remove their passkeys. Give them the new setup code, then update their PCs' bundles.
- **Your own, with another way in** (a second admin, or a Bitwarden passkey): sign in with that,
  remove the lost passkey, add a replacement and update every PC.
- **Your own, no other way in:** on the server,
  ```bash
  elevate reset-user admin --remove-passkeys    # prints a setup code (key + otpauth URI), 24 h
  ```
  add it to an authenticator app, then **First time?** on the account page and create a passkey.

Then delete the old `elevate.example.com` passkey from the Passwords app so it doesn't sync back,
and update every PC (`update-passkeys.ps1`). Until you do, PCs refuse the new passkey and would
still accept the old one, which the server no longer does.

### Lost or stolen family PC

`elevate revoke-device dev_...`. The PC's secret is useless after that. Nothing on the PC can
grant admin without the server and your passkey.

### Someone is still an administrator

Admin is normally removed at the end of the grant, or when the agent next starts if the PC was
off. If it hasn't happened:

1. Restart the PC: the agent removes expired grants first thing on start.
2. Check the agent: `Get-ScheduledTask 'FamilyElevate Agent'` should be Running; the 1-minute
   watchdog restarts it. Look at `agent.log` for errors.
3. By hand, as an administrator:
   `Remove-LocalGroupMember -SID S-1-5-32-544 -Member <user>`, or run `uninstall.ps1`.

If Discord said "please sign out" / "can still approve admin prompts until they sign out", it's
not group membership: ask them to sign out (or sign them out over RustDesk). See
[When a grant ends](HOW-IT-WORKS.md#when-a-grant-ends).

### A PC can't reach the server, or every request fails

- The window says why. "Couldn't reach the approval server": check `https://elevate.example.com/healthz`
  and the PC's internet. "isn't authorised with the approval server": the device was revoked, or the
  PC's clock is more than 5 minutes off (fix the time sync).
- "Your request wasn't picked up": the agent isn't running; restart the PC or see above.
- Nobody is ever elevated by a failure. A server outage only means requests can't be made.

### Server data lost (the `data/` volume)

Back it up (it's small). Without it, every device secret and passkey is gone:

1. Start the stack with a new `ENROLL_TOKEN` in `.env`, enroll your passkey again ([DEPLOY.md](../deploy/DEPLOY.md#register-your-passkey-from-home)).
2. For each PC: `elevate add-device`, then re-run `install.ps1` with the new `-DeviceId`,
   `-DeviceSecret` **and** `-Passkeys` (the old pinned key no longer exists).

