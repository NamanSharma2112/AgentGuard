#!/usr/bin/env bash
# Installs AgentGuard Cloud on one fresh Ubuntu server (Oracle Cloud Always
# Free, Arm or x86). Run as root from the repository checkout, or let
# deploy/oracle/cloud-init.yaml run it. Safe to run again: it keeps .env.
set -euo pipefail
cd "$(dirname "$0")/../.."
log() { echo "[agentguard] $*"; }

if ! command -v docker >/dev/null; then
  log "installing Docker"
  curl -fsSL https://get.docker.com | sh
fi

# Oracle's Ubuntu images reject inbound traffic other than SSH in iptables.
for port in 80 443; do
  iptables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null ||
    iptables -I INPUT 5 -p tcp -m state --state NEW --dport "$port" -j ACCEPT
done
command -v netfilter-persistent >/dev/null && netfilter-persistent save || true

if [ ! -f .env ]; then
  ip=$(curl -fsS https://api.ipify.org)
  host=${AG_HOST:-$(echo "$ip" | tr . -).sslip.io}
  log "creating .env for https://$host"
  umask 077
  cat > .env <<ENV
AGENTGUARD_ENV=production
AG_HOST=$host
PUBLIC_URL=https://$host
POSTGRES_PASSWORD=$(openssl rand -hex 24)
AUTO_MIGRATE=true
TRUST_PROXY_HEADERS=true
ENCRYPTION_KEY=$(openssl rand -base64 32)
BILLING_PROVIDER=none
EMAIL_PROVIDER=none
WORKER_CONCURRENCY=2
ENV
fi
mkdir -p secrets

compose() { docker compose -f docker-compose.yml -f deploy/oracle/docker-compose.prod.yml "$@"; }

log "building and starting (the first build takes several minutes)"
compose up -d --build postgres api worker web caddy

if ! grep -q '^GITHUB_APP_ID=' .env; then
  log "waiting for the GitHub App: open https://$(grep ^AG_HOST= .env | cut -d= -f2)/github-app-setup"
  compose --profile setup up -d setup
  until [ -f secrets/github-app.env ]; do sleep 5; done
  cat secrets/github-app.env >> .env
  rm secrets/github-app.env
  compose --profile setup rm -sf setup
  compose up -d --force-recreate api worker
fi
log "done: https://$(grep ^AG_HOST= .env | cut -d= -f2)"
