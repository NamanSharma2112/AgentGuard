# Local development

You can run all of AgentGuard Cloud locally without a GitHub App or a
payment provider, using the **mock GitHub** and **mock billing**. Both are
development-only: the API refuses mock billing, the log email provider and
development sign-in when `AGENTGUARD_ENV=production`, and the dashboard
labels each of them.

## Requirements

- Go 1.24
- Node.js 20.9+ and npm
- PostgreSQL 13+ (for example `docker compose up -d postgres`)
- `openssl`

## Start

```sh
docker compose up -d postgres          # or use your own PostgreSQL
./scripts/cloud-dev.sh                 # mock GitHub :8090, API :8080, worker
cd cloud/web && npm ci && npm run dev  # dashboard on http://localhost:3000
```

The first run of `scripts/cloud-dev.sh` creates `.dev/` (git-ignored) with a
throwaway App key and `.dev/cloud.env`. None of it is a real credential.

Open http://localhost:3000 → **Sign in** → **Continue with GitHub**. The mock
GitHub lets you pick a user:

| Mock user | Can install |
|-----------|-------------|
| `octo-admin` | `acme-corp` (installation 9001, six fixture repositories) |
| `octo-dev` | `acme-corp` |
| `outsider` | `other-co` (installation 9002) |

The fixture repositories are built from `examples/` and `testdata/`, so scans
produce the same findings the CLI reports for those folders.

Useful extras:

- Simulate a push: `curl -X POST 'localhost:8090/_mock/push?repo=acme-corp/agent-platform'`
- Development sign-in without OAuth: the dashed box on the sign-in page.
- Mock checkout: **Billing → Switch to Team**; the simulated checkout page
  sends a signed webhook back to the API.

## Tests

```sh
# Go, including the Cloud integration tests (they need a database):
createdb agentguard_test
export AGENTGUARD_TEST_DATABASE_URL='postgres://agentguard:agentguard@localhost:5432/agentguard_test?sslmode=disable'
go test ./...

# Dashboard
cd cloud/web
npm run lint && npm run typecheck && npm test && npm run build
```

Without `AGENTGUARD_TEST_DATABASE_URL` the database tests are skipped; each
test that runs gets its own schema. The end-to-end tests in
`internal/cloud/api/e2e_test.go` drive the real API, worker and mock GitHub:
sign-in, organization, installation, scan, findings, triage, failure and
retry.

## Reset

```sh
dropdb agentguard && createdb agentguard   # migrations re-apply on start
rm -rf .dev                                 # new throwaway keys
```
