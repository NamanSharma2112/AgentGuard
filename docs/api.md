# AgentGuard Cloud API

The contract is [`cloud/openapi.yaml`](../cloud/openapi.yaml) (OpenAPI 3.1).
`TestOpenAPIMatchesRoutes` fails if a route is added without documenting it,
or documented without existing.

## Basics

- Base path: `/api/v1`. JSON in and out; unknown request fields are rejected.
- **Authentication**: the `ag_session` cookie set by GitHub sign-in. The API
  is designed for the dashboard; there are no API keys yet.
- **CSRF**: every POST, PUT, PATCH and DELETE needs `X-CSRF-Token` (from
  `GET /auth/session`) and, from browsers, an `Origin` matching `PUBLIC_URL`.
- **Errors**: `{"error": {"code": "...", "message": "...", "details": {...}}}`.

| Status | Meaning |
|--------|---------|
| 401 | Not signed in |
| 402 | `plan_limit` or `plan_feature`: the plan doesn't allow it |
| 403 | Your role can't do this (or CSRF failed) |
| 404 | Not found, or not in an organization you belong to |
| 409 | Conflict, e.g. an installation linked elsewhere |
| 422 | `validation_failed`, with `details.field` |
| 429 | Rate limited |
| 503 | GitHub or billing isn't configured |

- **Lists** take `limit` (1–100) and `offset` and return
  `{"items", "total", "limit", "offset"}`. Filters that accept several values
  take them comma-separated, e.g. `?severity=critical,high`.

## Examples

```sh
# Who am I, and my CSRF token (cookie from a browser session)
curl -b cookies.txt localhost:3000/api/v1/auth/session

# Open critical and high findings in one repository
curl -b cookies.txt 'localhost:3000/api/v1/orgs/acme/findings?status=open&severity=critical,high&repository_id=<uuid>'

# Dismiss a finding (member or above, subject to the policy)
curl -b cookies.txt -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"status":"dismissed","reason":"Fixture used in training docs"}' \
  localhost:3000/api/v1/orgs/acme/findings/<uuid>/status

# Scan a repository now
curl -b cookies.txt -H "X-CSRF-Token: $CSRF" -X POST \
  localhost:3000/api/v1/orgs/acme/repositories/<uuid>/scans
```

## Webhooks

- `POST /api/v1/webhooks/github`: GitHub App events, verified with
  `X-Hub-Signature-256`, de-duplicated by `X-GitHub-Delivery`.
- `POST /api/v1/webhooks/billing/{provider}`: the configured billing
  provider's events, verified by the provider implementation and idempotent.
