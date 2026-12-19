# Third-party software

AgentGuard's own code is licensed under the [Apache License 2.0](../LICENSE).

## Go modules compiled into AgentGuard

| Module | Version | License | Used for |
|--------|---------|---------|----------|
| [go.yaml.in/yaml/v3](https://github.com/yaml/go-yaml) | v3.0.6 | MIT and Apache-2.0 (see its LICENSE and NOTICE) | Parsing configuration files |

Everything else in the CLI is the Go standard library (BSD-3-Clause).

## Go modules used only by AgentGuard Cloud

These are compiled into the Cloud API and worker, not into the CLI.

| Module | Version | License | Used for |
|--------|---------|---------|----------|
| [github.com/jackc/pgx/v5](https://github.com/jackc/pgx) | v5.8.0 | MIT | PostgreSQL driver |
| [github.com/jackc/puddle/v2](https://github.com/jackc/puddle) | v2.2.2 | MIT | Connection pool (pgx dependency) |
| [github.com/jackc/pgpassfile](https://github.com/jackc/pgpassfile) | v1.0.0 | MIT | pgx dependency |
| [github.com/jackc/pgservicefile](https://github.com/jackc/pgservicefile) | v0.0.0-20240606120523 | MIT | pgx dependency |
| [golang.org/x/sync](https://pkg.go.dev/golang.org/x/sync) | v0.17.0 | BSD-3-Clause | pgx dependency |
| [golang.org/x/text](https://pkg.go.dev/golang.org/x/text) | v0.29.0 | BSD-3-Clause | pgx dependency |

## The AgentGuard Cloud dashboard (`cloud/web`)

Runtime packages; exact versions are pinned in `cloud/web/package-lock.json`.

| Package | Version | License |
|---------|---------|---------|
| [next](https://github.com/vercel/next.js) | 16.5.3 | MIT |
| [react](https://github.com/facebook/react), react-dom | 19.3.1 | MIT |
| [lucide-react](https://github.com/lucide-icons/lucide) | 1.94.0 | ISC |
| [class-variance-authority](https://github.com/joe-bell/cva) | 0.7.1 | Apache-2.0 |
| [clsx](https://github.com/lukeed/clsx) | 2.1.1 | MIT |
| [tailwind-merge](https://github.com/dcastil/tailwind-merge) | 3.7.3 | MIT |
| [@fontsource-variable/inter](https://fontsource.org/fonts/inter) | 5.3.2 | SIL OFL 1.1 (font) |
| [@fontsource-variable/jetbrains-mono](https://fontsource.org/fonts/jetbrains-mono) | 5.3.1 | SIL OFL 1.1 (font) |

Build and test tools (not shipped): Tailwind CSS 4 (MIT), TypeScript (Apache-2.0),
ESLint and eslint-config-next (MIT), Vitest (MIT), Testing Library (MIT),
jsdom (MIT). The GitHub mark in the dashboard is used to label GitHub sign-in,
per GitHub's logo guidelines.

## Container images (AgentGuard Cloud)

`golang:1.24-bookworm` and `node:22-bookworm-slim` (build), and
`gcr.io/distroless/static-debian12` and `node:22-bookworm-slim` (runtime).
`docker-compose.yml` also uses `postgres:16-alpine`.

## Actions used by the AgentGuard GitHub Action

These run in your workflow when you use the Action. They are pinned to full
commit IDs in `action.yml`.

| Action | Version | License | Used for |
|--------|---------|---------|----------|
| [actions/setup-go](https://github.com/actions/setup-go) | v7.1.0 | MIT | Installing Go to build AgentGuard |
| [github/codeql-action/upload-sarif](https://github.com/github/codeql-action) | v4.39.7 | MIT | Uploading SARIF when `upload-sarif` is `true` |

## Used only by this repository's CI

| Software | License | Used for |
|----------|---------|----------|
| [actions/checkout](https://github.com/actions/checkout) v7.0.1 | MIT | Checking out the repository |
| [jsonschema](https://pypi.org/project/jsonschema/) 4.26.0 (Python) | MIT | Validating SARIF output in CI |
| [SARIF 2.1.0 JSON schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) | OASIS | Downloaded in CI to validate SARIF output; not redistributed |
