# One-server deployment (Oracle Cloud Always Free)

Runs PostgreSQL, the API, the worker, the dashboard and Caddy (automatic
HTTPS) with Docker Compose on one Ubuntu VM. It suits a launch or a small
team; see [docs/deployment.md](../../docs/deployment.md) for what a larger
deployment needs. Payments stay off (`BILLING_PROVIDER=none`).

1. In Oracle Cloud create a VM: Ubuntu 24.04, shape VM.Standard.A1.Flex
   (up to 4 OCPU / 24 GB is Always Free), a public IPv4 address, and paste
   [cloud-init.yaml](cloud-init.yaml) under Advanced options > Management.
2. In the VM's subnet security list, allow TCP 80 and 443 from 0.0.0.0/0.
3. Wait about 10 minutes (`/var/log/agentguard-install.log`). The site is
   `https://<public-ip-with-dashes>.sslip.io`, or set `AG_HOST` to your own
   domain before installing.
4. Open `https://<host>/github-app-setup` and press **Create GitHub App**.
   The credentials are saved on the server, and the API restarts with them.
5. Sign in with GitHub and connect repositories.

Update: `cd /opt/agentguard && git pull && docker compose -f docker-compose.yml
-f deploy/oracle/docker-compose.prod.yml up -d --build`.

Back up the `pgdata` volume (for example `docker compose exec postgres
pg_dump -U agentguard agentguard`); it holds everything.
