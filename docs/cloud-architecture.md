# AgentGuard Cloud architecture

AgentGuard Cloud runs the open-source AgentGuard scanner continuously against
GitHub repositories and keeps a shared history of its findings. It lives in
this repository next to the CLI and the GitHub Action and reuses their
scanner and rules unchanged.

```
 browser ──► web (Next.js, :3000) ──/api proxy──► api (Go, :8080) ──► PostgreSQL
                                                     ▲   │                ▲
 GitHub ──webhooks──────────────────────────────────┘   │ scan_jobs      │
   ▲                                                     ▼                │
   └──── App token, tarball (read-only) ◄──────── worker (Go) ────────────┘
```

## Components

| Part | Code | Role |
|------|------|------|
| API | `cmd/agentguard-cloud-api`, `internal/cloud/api` | REST API under `/api/v1`, GitHub sign-in, GitHub App setup and webhooks, billing webhooks. Applies migrations when `AUTO_MIGRATE=true`. |
| Worker | `cmd/agentguard-cloud-worker`, `internal/cloud/scans` | Runs scan jobs, schedules daily and weekly scans, delivers notifications, applies retention. Run as many as you like. |
| Web | `cloud/web` | Next.js dashboard. Talks only to its own origin; `/api` is rewritten to the API so the session cookie is first-party. |
| Database | `migrations/` | PostgreSQL 13+. All state, including the job queue. |
| Mock GitHub | `cmd/agentguard-cloud-mockgithub` | Development only: a fake GitHub serving fixture repositories. |

The CLI (`cmd/agentguard`) never imports `internal/cloud`; its tests forbid
network packages in the CLI binary.

## Reusing the scanner

The worker calls `scanner.Scan` with the same options type the CLI uses.
Built-in rules come from `internal/rules`; custom rules are parsed by
`internal/config` (the CLI's `.agentguard.yml` format), so the two can't
drift. A Cloud scan of a commit reports exactly what `agentguard scan` reports
for the same files with the same policy; `TestEndToEnd` checks this.

## A scan, step by step

1. A scan is requested: **manual** (dashboard/API), **push** (GitHub `push`
   webhook to the default branch) or **schedule** (the policy's daily or
   weekly schedule). Entitlements are checked: monitored repositories,
   monthly scans, and the `automatic_scans` feature for push and schedule.
   At most one scan per repository is active; a partial unique index enforces
   it.
2. A row in `scan_jobs` is created in the same transaction.
3. A worker claims the job with `SELECT … FOR UPDATE SKIP LOCKED` and a
   random lease token, and extends the lease while it works.
4. It mints a short-lived installation token (read-only contents and
   metadata), resolves the branch head, and streams the tarball for that
   exact commit. Downloads are size-limited and redirects are restricted.
5. `internal/cloud/archive` extracts **only agent configuration files**
   (the same discovery rules as the CLI) into a fresh temporary directory
   through `os.Root`. Absolute paths, `..`, NUL and backslashes are refused;
   symlinks are recreated only when the CLI would report them, never
   followed; entry counts, total size and total decompressed bytes are capped.
   Nothing in the repository is executed or installed.
6. The scanner runs with the effective policy (organization policy merged
   with any repository override). The temporary directory is removed.
7. Results are written only if the lease is still held: findings are
   de-duplicated by fingerprint, new ones are recorded, missing ones are
   resolved, resolved ones that return are reintroduced.
8. Failures that can be retried (network, GitHub 5xx, rate limits) are
   retried up to 3 attempts with exponential backoff (30 s, 60 s), honouring
   GitHub's `Retry-After`. Others fail immediately with a readable message.

## Findings and fingerprints

A fingerprint is SHA-256 of repository, rule ID, file path, normalized
evidence, normalized detail and the occurrence index of that combination in
the file. Line numbers are excluded, so editing other parts of a file does
not create duplicates. Status is `open`, `resolved`, `dismissed` or
`accepted_risk`; every change is a `finding_events` row and, for people, an
audit entry. Only a redacted, length-limited excerpt (`evidence`) is stored;
file contents are not.

## Tenancy and authorization

Every tenant table carries `org_id`, child rows reference parents with
composite `(org_id, id)` foreign keys, and every store query filters by
`org_id`. Non-members get 404, members without the permission get 403. Roles
are `owner` > `admin` > `member` > `viewer`; see `internal/cloud/authz`.
`TestTenantIsolation` exercises every organization route across tenants.

## Plans and entitlements

Plans (`plans` table) define limits and features; `internal/cloud/billing`
checks them in one place (`Entitlements`). A billing provider only changes
the organization's subscription row, through signed, idempotent webhooks.

## Notifications and audit

Events go to `notification_outbox` in the same transaction as the change; the
worker turns them into in-app notifications and, when configured, email.
`audit_logs` is append-only: a trigger rejects updates and deletes.

## Not included

- Pull-request scanning: use the [GitHub Action](github-action.md), which
  already comments on and annotates pull requests.
- A production email provider: only `none` and `log` exist; the interface is
  `notifications.EmailProvider`.
- A live payment provider: see [billing-configuration.md](billing-configuration.md).
- The rate limiter is per process (in memory); put a shared limiter in front
  when running several API replicas.
