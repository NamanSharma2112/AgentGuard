# Free demo deployment without a card (Render + Neon + Vercel)

| Part | Host | Free plan limits |
|------|------|------------------|
| API + worker | Render free web service (`render.yaml`) | 512 MB; sleeps after 15 min idle, ~1 min to wake |
| PostgreSQL | Neon free | 0.5 GB storage |
| Dashboard | Vercel Hobby (`cloud/web`) | non-commercial use only |

Good for a demo. Not for paying customers: the backend sleeps, and Vercel
Hobby forbids commercial use. Move to `deploy/oracle` (or paid plans) to launch.

1. **Neon**: create a project, copy the connection string (it ends in
   `sslmode=require`).
2. **Render**: New > Blueprint, pick this repository. Set `DATABASE_URL` to
   the Neon string and `PUBLIC_URL` to the Vercel URL from step 3 (you can
   fill it in after). Note the service URL, `https://agentguard-api-….onrender.com`.
3. **Vercel**: import the repository, root directory `cloud/web`, and set
   `API_URL` to the Render service URL. Deploy. The dashboard proxies `/api`
   to Render, so `PUBLIC_URL` is the Vercel URL.
4. **GitHub App**: follow [docs/github-app-setup.md](../../docs/github-app-setup.md)
   with `PUBLIC_URL` as the base. In Render add the six `GITHUB_*` variables;
   upload the private key as a Secret File `github-app.pem` and set
   `GITHUB_APP_PRIVATE_KEY_FILE=/etc/secrets/github-app.pem`.
