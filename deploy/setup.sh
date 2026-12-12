#!/bin/sh
# Family Elevate: first-time setup for the server bundle. Run it in this folder:
#   ./setup.sh
# It writes .env (host name, optional Discord webhook, a one-time enroll token), prepares data/,
# and starts the stack. Running it again keeps an existing .env.
set -eu
cd "$(dirname "$0")"

say() { printf '%s\n' "$*"; }
ask() { printf '%s' "$1" >&2; read -r REPLY; printf '%s' "$REPLY"; }

command -v docker >/dev/null 2>&1 || { say "Docker is required: https://docs.docker.com/engine/install/"; exit 1; }
docker compose version >/dev/null 2>&1 || { say "The Docker Compose plugin is required (docker compose)."; exit 1; }

if [ -f .env ]; then
  say "Keeping the existing .env (delete it to start over)."
else
  say "Family Elevate setup"
  say ""
  say "1. The public host name for this server, e.g. elevate.example.com."
  say "   Its DNS must point here. Passkeys are bound to it, so choose it once."
  domain=$(ask "   Host name: ")
  case "$domain" in
    ""|*" "*|*/*|*:*|*"|"*) say "That doesn't look like a host name."; exit 1 ;;
  esac
  say ""
  say "2. Discord webhook URL for notifications (Channel settings > Integrations > Webhooks)."
  say "   Optional: press Enter to skip and add DISCORD_WEBHOOK_URL to .env later."
  stty -echo 2>/dev/null || true
  webhook=$(ask "   Webhook URL (hidden): ")
  stty echo 2>/dev/null || true
  say ""
  token=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
  umask 077
  sed -e "s|^DOMAIN=.*|DOMAIN=$domain|" \
      -e "s|^ENROLL_TOKEN=.*|ENROLL_TOKEN=$token|" \
      .env.example > .env
  if [ -n "$webhook" ]; then
    # Written with printf, not sed, so the URL never appears in a command line.
    grep -v '^DISCORD_WEBHOOK_URL=' .env > .env.tmp && mv .env.tmp .env
    printf 'DISCORD_WEBHOOK_URL=%s\n' "$webhook" >> .env
  fi
  chmod 600 .env
  say "Wrote .env"
fi

# The server runs as uid 1000 and keeps its SQLite database in data/.
mkdir -p data
if [ "$(stat -c %u data 2>/dev/null || stat -f %u data)" != "1000" ]; then
  if [ "$(id -u)" = "0" ]; then chown 1000:1000 data
  else
    say "data/ must be writable by uid 1000; running: sudo chown 1000:1000 data"
    sudo chown 1000:1000 data
  fi
fi

compose_file=compose.yaml
answer=$(ask "Do you already run Traefik on this machine? [y/N] ")
case "$answer" in y|Y|yes) compose_file=compose.traefik.yaml ;; esac

docker compose -f "$compose_file" up -d --pull missing

domain=$(sed -n 's/^DOMAIN=//p' .env)
say ""
say "Started. Check https://$domain/healthz shows {\"ok\":true} (the certificate can take a minute)."
say ""
say "Next, from a device on your home network (iPhone or Mac, in Safari):"
say "  open https://$domain/enroll and register your passkey with the enroll token:"
say "    sed -n 's/^ENROLL_TOKEN=//p' .env"
say "  then delete the ENROLL_TOKEN line from .env and run: docker compose -f $compose_file up -d"
say ""
say "Admin commands: docker exec elevate elevate"
