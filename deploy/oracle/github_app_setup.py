"""One-time helper that creates the AgentGuard GitHub App with GitHub's
manifest flow and saves its credentials on this server.

Open https://AG_HOST/github-app-setup, press the button, confirm on GitHub.
GitHub returns a one-time code, which this helper exchanges for the App's
ID, client secret, webhook secret and private key. They are written to
/secrets (github-app.pem and github-app.env) and never shown in the page.
"""

import html
import json
import os
import secrets
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ["AG_HOST"]
BASE = f"https://{HOST}"
SECRETS_DIR = "/secrets"
STATE = secrets.token_urlsafe(24)
DONE = os.path.join(SECRETS_DIR, "github-app.env")


def manifest() -> dict:
    return {
        "name": f"AgentGuard {secrets.token_hex(3)}",
        "url": BASE,
        "hook_attributes": {"url": f"{BASE}/api/v1/webhooks/github", "active": True},
        "redirect_url": f"{BASE}/github-app-setup/callback",
        "callback_urls": [f"{BASE}/api/v1/auth/github/callback"],
        "setup_url": f"{BASE}/api/v1/github/setup",
        "setup_on_update": True,
        "request_oauth_on_install": False,
        "public": True,
        "default_permissions": {"contents": "read", "metadata": "read"},
        "default_events": ["push", "repository"],
    }


def page(body: str) -> bytes:
    return (
        "<!doctype html><meta charset=utf-8><title>AgentGuard setup</title>"
        "<body style='font-family:system-ui;max-width:40rem;margin:4rem auto'>"
        f"{body}</body>"
    ).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # keep codes out of the logs
        sys.stderr.write("%s %s\n" % (self.command, self.path.split("?")[0]))

    def send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if os.path.exists(DONE):
            return self.send(200, page("<h1>GitHub App already created</h1><p>Open <a href='/'>AgentGuard</a>.</p>"))
        if url.path in ("/github-app-setup", "/github-app-setup/"):
            m = html.escape(json.dumps(manifest()), quote=True)
            return self.send(200, page(
                "<h1>Create the AgentGuard GitHub App</h1>"
                "<p>This creates a GitHub App on your account for sign-in and read-only repository access.</p>"
                f"<form method=post action='https://github.com/settings/apps/new?state={STATE}'>"
                f"<input type=hidden name=manifest value=\"{m}\">"
                "<button style='font-size:1.1rem;padding:.6rem 1.2rem'>Create GitHub App</button></form>"
            ))
        if url.path == "/github-app-setup/callback":
            q = urllib.parse.parse_qs(url.query)
            if q.get("state", [""])[0] != STATE or not q.get("code"):
                return self.send(400, page("<h1>Invalid or expired request</h1><p><a href='/github-app-setup'>Start again</a>.</p>"))
            code = q["code"][0]
            req = urllib.request.Request(
                f"https://api.github.com/app-manifests/{urllib.parse.quote(code)}/conversions",
                method="POST",
                headers={"Accept": "application/vnd.github+json", "User-Agent": "agentguard-setup"},
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    app = json.load(resp)
            except Exception as exc:  # noqa: BLE001
                return self.send(502, page(f"<h1>GitHub refused the code</h1><p>{html.escape(str(exc))}</p>"))
            write_credentials(app)
            return self.send(200, page(
                f"<h1>GitHub App created: {html.escape(app['slug'])}</h1>"
                "<p>AgentGuard restarts with it in about a minute. Then open "
                "<a href='/'>AgentGuard</a> and sign in with GitHub.</p>"
            ))
        self.send(404, page("<h1>Not found</h1>"))


def write_credentials(app: dict) -> None:
    pem = os.path.join(SECRETS_DIR, "github-app.pem")
    fd = os.open(pem, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as f:
        f.write(app["pem"])
    os.chown(pem, 65532, 65532)  # the distroless nonroot user in api/worker
    lines = {
        "GITHUB_APP_ID": str(app["id"]),
        "GITHUB_APP_SLUG": app["slug"],
        "GITHUB_CLIENT_ID": app["client_id"],
        "GITHUB_CLIENT_SECRET": app["client_secret"],
        "GITHUB_WEBHOOK_SECRET": app["webhook_secret"],
        "GITHUB_APP_PRIVATE_KEY_FILE": "/run/agentguard/github-app.pem",
    }
    tmp = DONE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.writelines(f"{k}={v}\n" for k, v in lines.items())
    os.replace(tmp, DONE)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
