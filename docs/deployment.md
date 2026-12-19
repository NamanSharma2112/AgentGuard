# Deploying AgentGuard Cloud

This describes what a deployment needs. It doesn't prescribe a platform, and
nothing in this repository deploys anything for you.

## Services

| Service | Image | Notes |
|---------|-------|-------|
| API | `cloud/Dockerfile`, `--build-arg CMD=agentguard-cloud-api` | Stateless; run 2+ behind a load balancer. Health: `/healthz`, readiness: `/readyz`. |
| Worker | `cloud/Dockerfile`, `--build-arg CMD=agentguard-cloud-worker` | Stateless; scale for throughput. Needs a writable temp dir (`SCAN_WORK_DIR`). |
| Web | `cloud/web/Dockerfile`, `--build-arg API_URL=http://<api-internal-host>:8080` | `API_URL` is fixed at build time. |
| PostgreSQL | managed PostgreSQL 13+ | Enable backups and TLS (`sslmode=require` or `verify-full`). |

The images run as non-root on distroless (Go) and slim Node (web) bases.
`docker-compose.yml` is for local evaluation only.

## Required configuration

See `.env.example` for every variable. For production:

- `AGENTGUARD_ENV=production`
- `PUBLIC_URL=https://…` (HTTPS is required; cookies are then `Secure`)
- `DATABASE_URL` with TLS
- `TRUST_PROXY_HEADERS=true` (see Network)
- `ENCRYPTION_KEY`: 32 random bytes, base64, from a secret manager
- The GitHub App settings ([github-app-setup.md](github-app-setup.md))
- `BILLING_PROVIDER=none` until a real provider is integrated
  ([billing-configuration.md](billing-configuration.md))
- `EMAIL_PROVIDER=none` until a provider is implemented

The API validates all of this at startup and exits with a list of problems.
Production refuses `AGENTGUARD_DEV_LOGIN`, `BILLING_PROVIDER=mock`,
`EMAIL_PROVIDER=log` and `http://` URLs.

## Migrations

Either set `AUTO_MIGRATE=true` on the API (migrations run under an advisory
lock, so several replicas can start together) or run
`agentguard-cloud-api migrate` as a release step. Migrations are forward-only.

## Network

- Expose only the web service (and the API's `/api/v1/webhooks/*` if the API
  has its own origin). Terminate TLS at your load balancer.
- The worker and API need outbound HTTPS to GitHub (`api.github.com`,
  `codeload.github.com` for tarballs) only.
- The rate limiter is per process. With several API replicas, add rate
  limiting at the load balancer too.
- Set `TRUST_PROXY_HEADERS=true` when the API is reached only through the
  dashboard's `/api` proxy or a load balancer that sets `X-Forwarded-For`.
  Otherwise every request appears to come from the proxy, and rate limits and
  audit IPs apply to the proxy rather than to people. Leave it off if clients
  can reach the API directly, since they could then forge the header.

## Operating

- Logs are JSON on stdout. Access tokens, secrets, cookies and authorization
  headers are redacted; request logs contain paths, not query strings.
- Back up PostgreSQL. It holds everything, including the job queue.
- Rotating `ENCRYPTION_KEY` signs everyone out and invalidates pending OAuth
  and installation flows; nothing else depends on it.
- Rotating the GitHub App key: generate a new key on GitHub, deploy it, then
  delete the old one.
- Set `RETENTION_DAYS` if you want old scans deleted beyond the plan's
  history window.

## Before going live

- [ ] HTTPS everywhere, `AGENTGUARD_ENV=production`
- [ ] Secrets from a secret manager, not files in the image
- [ ] Database backups tested
- [ ] GitHub App permissions are read-only contents and metadata
- [ ] Billing provider is `none`, or a real provider you've integrated and tested
- [ ] Terms, privacy policy and data-processing terms reviewed by you
