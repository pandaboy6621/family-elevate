# Deploying the server

The server is one small Docker image (`ghcr.io/pandaboy6621/family-elevate-server`, amd64 and
arm64, so a Raspberry Pi or NAS works) with a SQLite database. You need:

- an always-on Linux box with Docker and the Compose plugin;
- a host name you control, e.g. `elevate.example.com`. Passkeys are bound to it, so pick it once;
- a Discord channel webhook and/or an [ntfy](https://ntfy.sh) topic (optional but recommended:
  it's how you hear about requests). See [ntfy notifications](#ntfy-notifications).

## Option A: the server bundle (recommended)

Each [release](https://github.com/pandaboy6621/family-elevate/releases/latest) has a
`family-elevate-server.tar.gz`: this folder, pinned to that version. It runs the
server with [Caddy](https://caddyserver.com/) in front, which gets a Let's Encrypt certificate
by itself.

1. Point the host name's DNS (A/AAAA record) at the machine, and forward ports **80** and **443**
   to it. If you use Cloudflare, choose **DNS only**.
2. On the machine:

   ```bash
   curl -fsSL https://github.com/pandaboy6621/family-elevate/releases/latest/download/family-elevate-server.tar.gz | tar -xz
   cd family-elevate-server
   ./setup.sh
   ```

   It asks for the host name and the Discord webhook, writes `.env` with a one-time enroll
   token, prepares `data/` and starts the stack. If you already run Traefik, answer **y** and it
   uses `compose.traefik.yaml` instead (edit its entrypoint/middleware names first).
3. Check from outside (a phone on mobile data):
   - `https://elevate.example.com/healthz` → `{"ok":true}`
   - `https://elevate.example.com/enroll` → **403**: the account page only answers from your
     home network (`HOME_NETWORKS` in `.env`; add your VPN's range if you use one).

## Option B: your own compose

Use [`compose.yaml`](compose.yaml) + [`Caddyfile`](Caddyfile), or
[`compose.traefik.yaml`](compose.traefik.yaml) for an existing Traefik, with a `.env` made from
[`.env.example`](.env.example). Any other reverse proxy works if it keeps the same two rules:

| Path | Who may reach it | Why |
|---|---|---|
| everything except `/enroll` | the internet | family PCs call the API, and you open approval links (`/r/<id>`) from your phone anywhere |
| `/enroll` (account page) | home network and VPN only | managing users, passkeys and PCs; nobody outside should even see the sign-in |

Set `RP_ID` (host name) and `ORIGIN` (`https://` + host name) on the container, `TRUST_PROXY` to
the proxy's address range, and mount a volume at `/data` writable by uid 1000.

## Register your passkey (from home)

1. Copy the token: `sed -n 's/^ENROLL_TOKEN=//p' .env` (or `docker exec elevate elevate enroll-token`
   for a fresh one, valid 30 minutes).
2. On your iPhone or Mac, open `https://elevate.example.com/enroll` in Safari, paste the token,
   name the passkey and save it to **Apple Passwords** (it then syncs to all your Apple devices).
   If a password-manager extension jumps in, turn it off for this step.
3. Remove `ENROLL_TOKEN` from `.env` and `docker compose up -d` (it can't be reused anyway).
4. You're the first user, `admin`. Sign in on the account page, rename yourself (Users → Edit),
   and add approvers and PCs there ([admin guide](../docs/GUIDE.md)).

## Try the phone side

```bash
docker exec elevate elevate add-device "Test"        # note the id and secret
```

From a clone of this repository, in `server/`:

```bash
export ELEVATE_URL=https://elevate.example.com DEVICE_ID=dev_... DEVICE_SECRET=...
node scripts/test-request.mjs "Testing Discord + Face ID"
```

Tap the Discord notification → Approve → Face ID. The script prints `signature VALID` and the
Discord message turns into ✅ Approved. If Face ID doesn't appear inside Discord's in-app browser,
use "Open in Safari". Then `docker exec elevate elevate revoke-device dev_...`.

## First Windows PC

On the account page: **Family PCs → Add a PC**, then run the downloaded installer on the PC as
an administrator ([details](../docs/GUIDE.md#add-a-family-pc)). Signed in as the family member's
**standard** account, check:

- [ ] Start Menu → Request Admin Access opens; Send stays greyed out under 10 characters.
- [ ] The Discord notification arrives → Approve with Face ID → the window and a notification say approved.
- [ ] Right-click an installer → Run as administrator → their own password works.
- [ ] The 5-minute warning appears (pick 5–10 minutes on the approval page).
- [ ] At the end: "Admin access ended", elevated programs closed, Discord shows "Admin removed".
- [ ] On a UAC prompt: **Request admin approval** → Submit → approve → the program starts.
- [ ] Deny one, and ignore one for 10 minutes → the user stays standard, with a notification each.
- [ ] Event Viewer (Application, source `FamilyElevate`) shows every step.

## Admin CLI

```bash
docker exec elevate elevate list-devices | add-device <name> | revoke-device <id> | install-code <id>
docker exec elevate elevate list-users | reset-user <username> [--remove-passkeys]
docker exec elevate elevate list-passkeys | remove-passkey <id> | enroll-token
docker exec elevate elevate export-passkeys [device-id]   # bundle for install.ps1 / update-passkeys.ps1
docker exec elevate elevate audit [count] | audit --request <id>
```

## Updating

In the bundle folder: set `ELEVATE_TAG` in `.env` to the new version (or `latest`), then
`docker compose pull && docker compose up -d`. Migrations run on start; back up `data/` first.

## Notes

- `TRUST_PROXY` must be the proxy's Docker network (CIDR), so only the proxy may set
  `X-Forwarded-*`. It only affects which IP the audit log records.
- Back up `data/` (SQLite + WAL). Losing it means adding every PC and passkey again.
- The container runs read-only, as uid 1000, with all capabilities dropped.

## ntfy notifications

Instead of Discord, or as well as it, the server can publish to an [ntfy](https://ntfy.sh)
topic (for example your own ntfy server). Add to `.env` and restart:

```ini
NTFY_URL=https://ntfy.example.com    # server address only, https (http only for localhost)
NTFY_TOPIC=elevate                   # optional, default "elevate"
NTFY_TOKEN=tk_...                    # access token with write access to the topic
```

On a server with `auth-default-access: deny-all`, create a publisher token for it, e.g.
`ntfy token add --label=elevate elevate-bot` and `ntfy access elevate-bot elevate write-only`.
The token is a secret: it is never logged or written to the audit log.

What you get:

- **New request:** urgent priority (5), title like "Mum's laptop wants admin for 30 min", with the
  user, duration and reason. Tapping it (or the **Approve / Deny** button, under a long-press on
  iOS) opens the approval page, where Face ID / Touch ID is still required. There is deliberately
  no approve/deny button that acts directly: a notification can never approve anything.
- **Outcome** (approved, denied, expired): default priority, published with the same sequence ID
  (`r-<request id>`) so clients that support ntfy notification updates replace the pending
  notification instead of adding another. A clean removal report refreshes it at low priority.
- **After the grant:** removal not reported in time, changes during the grant, or a sign-in that
  can still approve admin prompts: high priority (4) under its own sequence ID, replaced when a
  late report arrives.
- **Accounts changed** (passkeys, users, PCs, settings): high priority (4).

If both `DISCORD_WEBHOOK_URL` and `NTFY_URL` are set, both get every notification. A failed
publish is retried once and then recorded as `notify.failed` (channel `ntfy`) in the audit log.
