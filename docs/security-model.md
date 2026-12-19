# AgentGuard Cloud security model

This covers the hosted service. For the scanner itself see
[security.md](security.md).

## What AgentGuard Cloud does and doesn't claim

AgentGuard is a static scanner: it reports patterns that are likely risky in
files AI agents read. A clean scan doesn't prove a repository is safe, and a
finding isn't proof of an attack.

## Assets

- GitHub App private key and client secret
- Session tokens and the users' GitHub tokens
- Repository contents (only agent configuration files are read)
- Findings and their excerpts, policies, audit history
- Billing state

## Trust boundaries and controls

**Repository content is untrusted.** The worker downloads a tarball for an
exact commit and extracts only agent configuration files through `os.Root`
into a new temporary directory, which it deletes afterwards. It refuses
absolute paths, `..`, NUL bytes and backslashes, never follows symlinks,
caps the archive size, entry count, extracted bytes and per-file size, and
bounds the total bytes decompressed. Nothing from a repository is run:
no scripts, hooks, package installs, or MCP servers. Only redacted,
length-limited excerpts are stored.

**Browsers.** Sessions are random 256-bit tokens in an `HttpOnly`,
`SameSite=Lax` cookie (`Secure` over HTTPS); only their SHA-256 is stored.
Every state-changing request needs a CSRF token (HMAC of the session ID) in
`X-CSRF-Token` and a matching `Origin`. The dashboard sets a strict CSP and
`frame-ancestors 'none'`. No GitHub token reaches browser JavaScript.

**GitHub.** Sign-in uses OAuth with PKCE and a sealed, expiring `state`
bound to a nonce cookie. Installation claims are verified against the user's
own GitHub access, with sealed state bound to the user and organization.
Installation tokens are read-only and cached in memory only. Webhooks are
HMAC-verified in constant time and de-duplicated by delivery ID.

**Tenants.** Organization data is scoped by `org_id` in every query and by
composite foreign keys in the schema. Non-members get 404; roles are checked
on the server for every route (`internal/cloud/authz`). Tests cover cross-
tenant access on every organization route, role restrictions and CSRF.

**Billing.** Plan changes come only from signed provider webhooks, recorded
idempotently. The mock provider can't be enabled in production.

**Audit.** Security-relevant actions are written to an append-only table,
enforced by a database trigger.

**Abuse.** Per-IP rate limits on the API; request body size limits; strict
JSON decoding (unknown fields rejected); timeouts on all outbound calls.

**Secrets in logs.** The logger redacts keys that look like tokens, secrets,
passwords, cookies and authorization headers; request logs omit query
strings; the database URL is never logged.

## Known limitations

- The rate limiter is per process.
- There is no per-user two-factor requirement beyond what GitHub enforces.
- Excerpts are redacted for known secret formats; unusual secrets in agent
  files may still appear in an excerpt. Remove secrets from agent files.
- Deleting an organization doesn't uninstall the GitHub App; uninstall it on
  GitHub to revoke access completely.

## Reporting a vulnerability

Follow [security.md](security.md).
