# Setting up the GitHub App

AgentGuard Cloud uses one GitHub App for both sign-in and repository access.
Nothing works until it's configured; the dashboard says so instead of
pretending.

## 1. Create the App

GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App**
(or the same under an organization).

| Setting | Value |
|---------|-------|
| Homepage URL | your `PUBLIC_URL`, e.g. `https://agentguard.example.com` |
| Callback URL | `PUBLIC_URL` + `/api/v1/auth/github/callback` |
| Request user authorization (OAuth) during installation | off |
| Expire user authorization tokens | on |
| Setup URL | `PUBLIC_URL` + `/api/v1/github/setup` |
| Redirect on update | on |
| Webhook URL | `PUBLIC_URL` + `/api/v1/webhooks/github` |
| Webhook secret | a random string of 32+ characters (`openssl rand -hex 32`) |

If the API is served on a different origin than the dashboard, use
`API_PUBLIC_URL` for the callback, setup and webhook URLs.

### Permissions

Repository permissions, **read-only**:

- **Contents: Read** – to download the default branch.
- **Metadata: Read** – required by GitHub.

Account permissions: none. AgentGuard does not need email, write access,
checks, or pull requests.

### Events

Subscribe to **Push**, **Repository** and (automatically included)
**Installation** and **Installation repositories**.

## 2. Keys and secrets

On the App's page:

1. Note the **App ID**, **Client ID** and the App's URL name (the slug in
   `github.com/apps/<slug>`).
2. **Generate a client secret.**
3. **Generate a private key** and store the `.pem` file where only the API
   and worker can read it (a secret manager or a mounted file).

Never commit these, paste them into issues or chats, or put them in the web
app's environment. The browser never sees any GitHub token.

## 3. Configure AgentGuard

```
GITHUB_APP_ID=123456
GITHUB_APP_SLUG=your-app-slug
GITHUB_CLIENT_ID=Iv23...
GITHUB_CLIENT_SECRET=...            # from your secret manager
GITHUB_WEBHOOK_SECRET=...           # the same value as on GitHub
GITHUB_APP_PRIVATE_KEY_FILE=/run/secrets/github-app.pem
```

All six are required together; a partial configuration stops the API at
startup with a list of what's missing. For GitHub Enterprise Server also set
`GITHUB_WEB_URL` and `GITHUB_API_URL`.

## 4. Connect repositories

Sign in, create an organization, open **Repositories → Connect GitHub** and
install the App on the account or organization whose repositories you want
scanned. GitHub returns to the setup URL; AgentGuard checks with your own
GitHub sign-in that you can access that installation before linking it, so
nobody can claim someone else's installation by guessing its ID. An
installation can belong to only one AgentGuard organization.

Then turn on **monitoring** for repositories; only monitored repositories
are scanned and counted against your plan.

## How tokens are handled

- **User tokens** from sign-in are encrypted with `ENCRYPTION_KEY` (AES-GCM,
  bound to the session) and used only to check installation access.
- **Installation tokens** are minted on demand from the App key, kept in
  memory only, requested with read-only permissions, and never logged.
- Webhooks are verified with HMAC-SHA256 in constant time and de-duplicated
  by delivery ID.
