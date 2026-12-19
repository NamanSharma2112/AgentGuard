# Free demo deployment on Vercel

Two Vercel projects from this repository, plus a Postgres database:

| Project | Root directory | Preset | Environment |
|---------|----------------|--------|-------------|
| `agentguard-api` | `./` | Other | `AGENTGUARD_ENV=production`, `PUBLIC_URL=<dashboard URL>`, a Postgres database attached (Storage > Neon sets `DATABASE_URL`) |
| `agentguard-web` | `cloud/web` | Next.js | `API_URL=<agentguard-api URL>` |

- `api/index.go` serves the API (`vercel.json` routes `/api/v1/*`, `/healthz`, `/readyz` to it).
- The encryption key is generated on first start and kept in the
  `serverless_settings` table, so the database holds everything.
- Open `<dashboard URL>/api/setup` once to create the GitHub App; its
  credentials are stored in the same table.
- `api/worker.go` runs queued scans. Vercel Hobby cron runs daily, so
  `.github/workflows/cloud-worker.yml` calls it every 5 minutes once the
  repository variable `AGENTGUARD_WORKER_URL` is set to
  `<agentguard-api URL>/api/worker`. Set `CRON_SECRET` in both places to
  restrict who can call it.

Limits: Vercel Hobby is for non-commercial use, and scans wait for the next
worker run. Use `deploy/oracle` or paid plans before charging customers.
