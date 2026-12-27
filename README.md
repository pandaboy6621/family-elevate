<div align="center">

# 🛡️ Family Elevate

**Temporary admin rights for family Windows PCs, approved from your phone with Face ID.**

Your family uses standard accounts. When they need to install something, they ask from the PC,
you approve with a passkey, and Windows does the rest, then takes the rights back by itself.

[![Build](https://github.com/pandaboy6621/family-elevate/actions/workflows/build.yml/badge.svg)](https://github.com/pandaboy6621/family-elevate/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/pandaboy6621/family-elevate)](https://github.com/pandaboy6621/family-elevate/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Windows 10/11](https://img.shields.io/badge/PCs-Windows%2010%20%7C%2011-0078D6?logo=windows)
![Passkeys](https://img.shields.io/badge/approval-passkeys%20(WebAuthn)-6E40C9)

</div>

<table>
<tr>
<td width="50%"><img src="docs/images/approve-once.png" alt="Approval page for a one-action request from the UAC prompt"></td>
<td width="50%"><img src="docs/images/approve-duration.png" alt="Approval page for a timed admin request"></td>
</tr>
<tr>
<td align="center"><sub>Right from the UAC prompt: approve <b>one program</b></sub></td>
<td align="center"><sub>From the Start Menu: approve admin for <b>15–60 minutes</b></sub></td>
</tr>
</table>

## Why

Giving family members admin accounts invites malware and "helpful" toolbars. Giving them standard
accounts means they call you every time something needs installing, and you end up reading out
your password or remoting in. Family Elevate sits in between: they ask, you get a notification,
you tap **Approve** and confirm with Face ID or Touch ID, wherever you are.

## Features

- **Ask right where it's needed.** A **Request admin approval** option on the Windows UAC prompt
  itself: press Submit (a reason is optional), wait, and the program starts once you approve.
  No password typed by anyone. Or use **Start Menu → Request Admin Access** for a timed grant.
- **Approve with a passkey.** Face ID / Touch ID on your iPhone or Mac (WebAuthn, ES256 platform
  passkeys). A Discord message or an [ntfy](https://ntfy.sh) push brings you the link; neither can ever
  approve anything.
- **The PC checks your signature itself.** Every PC pins your passkeys' public keys at install and
  verifies each approval's passkey signature, bound to that exact request, PC and duration. Even a
  compromised server can't grant admin.
- **Rights go away on their own.** Timed grants end on schedule, even across restarts: elevated
  programs are closed, the PC is compared with a snapshot taken before the grant (new admins,
  accounts, services, scheduled tasks), and anything unusual is reported to you.
- **One-action approvals.** From the UAC prompt, an approval finishes just that prompt as a hidden
  admin account only Family Elevate uses. Its random password is encrypted, readable only by
  SYSTEM, and changed after every use. Nobody joins Administrators, and your own password is
  never stored.
- **Unattended mode.** Optionally, every UAC prompt on a PC sends its request by itself, for
  administrators too. You approve from wherever you are.
- **PCs update themselves.** The agent checks in hourly and installs new releases, but only ones
  signed with a key the server doesn't have.
- **Simple setup.** Add a PC on the web page, download a one-time installer, run it. No repository
  copy, no secrets to paste. Several approvers, each limited to the PCs you choose.
- **Small and self-hosted.** One Docker image (Node.js + SQLite, amd64 and arm64) plus Caddy for
  automatic HTTPS, set up by one script; or bring your own reverse proxy.
  The PCs only make outbound HTTPS calls; nothing listens on them.

## How it works

```mermaid
sequenceDiagram
    autonumber
    actor Mum as Family member (standard user)
    participant PC as PC agent (SYSTEM)
    participant S as elevate-server
    participant D as Discord
    actor You as You (iPhone / Mac)

    Mum->>PC: Request admin approval (UAC prompt or Start Menu)
    PC->>S: Signed request (HMAC device key + fresh nonce)
    S->>D: "Mum's laptop wants admin"
    D-->>You: Notification with the approval link
    You->>S: Approve + Face ID (passkey assertion bound to this request)
    PC->>S: Poll
    S-->>PC: Signed decision + your passkey assertion
    PC->>PC: Verify the assertion against the passkeys pinned at install
    PC-->>Mum: Program starts as admin (or admin for N minutes)
    PC->>S: Report when it's over (changes, closed programs)
```

More detail: [How it works](docs/HOW-IT-WORKS.md) (agent, end of a grant, the UAC tile, the
security design and wire formats).

## Quick start

**1. Run the server** on any Linux box with Docker (amd64 or arm64), with a host name pointing at
it and ports 80/443 forwarded ([full guide](deploy/DEPLOY.md)):

```bash
curl -fsSL https://github.com/pandaboy6621/family-elevate/releases/latest/download/family-elevate-server.tar.gz | tar -xz
cd family-elevate-server && ./setup.sh
```

`setup.sh` asks for your host name and Discord webhook, then starts the server behind Caddy with
automatic HTTPS (or behind your existing Traefik). To get iPhone/Android push through your own
ntfy server instead of (or as well as) Discord, see [ntfy notifications](deploy/DEPLOY.md#ntfy-notifications).

**2. Register your passkey** at `https://<your host>/enroll` from home, with the enroll token.

**3. Add a PC:** on the account page, **Family PCs → Add a PC**, download the installer, copy it to
the PC and run it as an administrator. It installs the agent, adds the Start Menu shortcut and the
UAC option, and creates the hidden account that finishes approved UAC prompts. No questions.

That's it: the next time something needs admin on that PC, you get a notification.

## Documentation

| | |
|---|---|
| [deploy/DEPLOY.md](deploy/DEPLOY.md) | Server setup: DNS, reverse proxy, first passkey, first PC checklist |
| [docs/GUIDE.md](docs/GUIDE.md) | Everyday use: add/remove PCs, users and roles, audit log, updates, recovery |
| [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) | Windows agent, the UAC tile, what users see, security design |

## Security at a glance

- Requests are HMAC-signed per PC, timestamped and replay-protected; requests expire after 10
  minutes and grants are capped at 60 minutes.
- Approvals need a passkey with user verification. The PC rebuilds the WebAuthn challenge from
  its own record and checks the signature against keys pinned at install, so changing an
  approval's request, PC, decision or duration makes it fail.
- The account page is reachable only from your home network or VPN; sessions live in page memory
  (no cookies) for 5 minutes. New users bootstrap with a one-time TOTP code that can only
  register a passkey.
- The UAC tile only loads inside the UAC prompt (never on the sign-in or lock screen), and reads
  its account only after a verified approval for the request it sent. That account's random
  password changes after each use, after every timed grant and daily, so one copied during a
  grant soon stops working.
- Everything is audited on the server and in the Windows event log, and announced on Discord and/or ntfy.

Limitations worth knowing: the UAC tile DLL isn't code-signed, so Windows Smart App Control may
block it (the Start Menu flow still works); and an administrator, even a temporary one, can
undo anything. Family Elevate makes sure you find out, and keeps grants short.

## Project layout

```
server/            elevate-server: Node 22, TypeScript, Fastify, SQLite, @simplewebauthn
windows/           PowerShell 5.1 agent, installer, Start Menu window, notifier
windows/credprov/  the UAC prompt tile: a C++ credential provider DLL (built in CI with MSVC)
deploy/            the server bundle: compose files (Caddy or Traefik), setup.sh, the deploy guide
docs/              guide, how it works, screenshots
```

## Development

```bash
cd server
npm install
npm test        # vitest: API, WebAuthn with a software authenticator, Discord, ntfy, reports
npm run dev
```

CI runs the server tests on Linux, then on a Windows runner builds the UAC tile and runs a full
install → request → approve (through the real approval page with a software passkey) → expiry →
restart → forged approval → UAC tile → uninstall test as a standard user, then builds the image.
A separate job runs the server bundle's `setup.sh` and checks it through Caddy. Tagging `v*`
publishes a release with the server bundle, the agent, the DLL and a versioned multi-arch image.

## License

[MIT](LICENSE)
