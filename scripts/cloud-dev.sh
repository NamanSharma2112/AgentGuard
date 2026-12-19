#!/usr/bin/env bash
# Starts AgentGuard Cloud for local development against the mock GitHub:
# the API on :8080, the worker, and the mock GitHub on :8090. Start the
# web app separately (cd cloud/web && npm run dev) and open
# http://localhost:3000.
#
# It needs PostgreSQL (docker compose up -d postgres, or a local server)
# and creates .dev/ with a throwaway App key and environment file on the
# first run. Nothing it creates is a real credential.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p .dev
if [ ! -f .dev/github-app.pem ]; then
  openssl genrsa -out .dev/github-app.pem 2048 2>/dev/null
fi
if [ ! -f .dev/cloud.env ]; then
  cat > .dev/cloud.env <<ENV
AGENTGUARD_ENV=development
DATABASE_URL=${DATABASE_URL:-postgres://agentguard:agentguard@localhost:5432/agentguard?sslmode=disable}
ENCRYPTION_KEY=$(openssl rand -base64 32)
PUBLIC_URL=http://localhost:3000
AUTO_MIGRATE=true
AGENTGUARD_DEV_LOGIN=true
BILLING_PROVIDER=mock
EMAIL_PROVIDER=log
GITHUB_APP_ID=12345
GITHUB_APP_SLUG=agentguard-dev
GITHUB_CLIENT_ID=Iv1.mockclientid
GITHUB_CLIENT_SECRET=mock-client-secret
GITHUB_WEBHOOK_SECRET=$(openssl rand -hex 20)
GITHUB_APP_PRIVATE_KEY_FILE=$PWD/.dev/github-app.pem
GITHUB_WEB_URL=http://localhost:8090
GITHUB_API_URL=http://localhost:8090
AGENTGUARD_SETUP_URL=http://localhost:3000/api/v1/github/setup
AGENTGUARD_WEBHOOK_URL=http://localhost:8080/api/v1/webhooks/github
ENV
fi
set -a; . ./.dev/cloud.env; set +a

go build -o .dev/bin/ ./cmd/agentguard-cloud-api ./cmd/agentguard-cloud-worker ./cmd/agentguard-cloud-mockgithub

trap 'kill 0' EXIT
.dev/bin/agentguard-cloud-mockgithub &
.dev/bin/agentguard-cloud-api &
sleep 2
.dev/bin/agentguard-cloud-worker &
wait
