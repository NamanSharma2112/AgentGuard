package serverless

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/secretbox"
)

// Setup creates the GitHub App with GitHub's manifest flow and stores its
// credentials in the database, so nobody has to copy secrets by hand.
// It only works while no GitHub App is configured. Serve it at /api/setup.
func Setup(w http.ResponseWriter, r *http.Request) {
	a, err := load()
	if err != nil {
		unavailable(w, err)
		return
	}
	if a.cfg.GitHub.Configured {
		page(w, http.StatusOK, "<h1>AgentGuard is set up</h1><p>The GitHub App <b>"+
			html.EscapeString(a.cfg.GitHub.AppSlug)+"</b> is configured. <a href='/'>Open AgentGuard</a>.</p>")
		return
	}
	base := a.cfg.PublicURL
	ctx := r.Context()
	q := r.URL.Query()

	if code := q.Get("code"); code != "" {
		want, err := getSetting(ctx, a.pool, "SETUP_STATE")
		if err != nil || want == "" || q.Get("state") != want {
			page(w, http.StatusBadRequest, "<h1>This setup link has expired</h1><p><a href='/api/setup'>Start again</a>.</p>")
			return
		}
		app, err := convertManifest(ctx, code)
		if err != nil {
			a.log.Error("GitHub App manifest conversion", "error", err)
			page(w, http.StatusBadGateway, "<h1>GitHub did not accept the setup</h1><p>"+html.EscapeString(err.Error())+"</p>")
			return
		}
		if err := putSettings(ctx, a.pool, map[string]string{
			"GITHUB_APP_ID":          strconv.FormatInt(app.ID, 10),
			"GITHUB_APP_SLUG":        app.Slug,
			"GITHUB_CLIENT_ID":       app.ClientID,
			"GITHUB_CLIENT_SECRET":   app.ClientSecret,
			"GITHUB_WEBHOOK_SECRET":  app.WebhookSecret,
			"GITHUB_APP_PRIVATE_KEY": app.PEM,
			"SETUP_STATE":            "",
		}); err != nil {
			unavailable(w, err)
			return
		}
		a.log.Info("GitHub App created", "slug", app.Slug)
		reload()
		page(w, http.StatusOK, "<h1>GitHub App created</h1><p>AgentGuard now signs in with <b>"+
			html.EscapeString(app.Slug)+"</b>. <a href='/'>Open AgentGuard</a> and sign in with GitHub.</p>")
		return
	}

	state := secretbox.RandomToken(24)
	if err := putSettings(ctx, a.pool, map[string]string{"SETUP_STATE": state}); err != nil {
		unavailable(w, err)
		return
	}
	manifest, _ := json.Marshal(map[string]any{
		"name":                     "AgentGuard " + secretbox.RandomToken(3),
		"url":                      base,
		"hook_attributes":          map[string]any{"url": base + "/api/v1/webhooks/github", "active": true},
		"redirect_url":             base + "/api/setup",
		"callback_urls":            []string{base + "/api/v1/auth/github/callback"},
		"setup_url":                base + "/api/v1/github/setup",
		"setup_on_update":          true,
		"request_oauth_on_install": false,
		"public":                   true,
		"default_permissions":      map[string]string{"contents": "read", "metadata": "read"},
		"default_events":           []string{"push", "repository"},
	})
	page(w, http.StatusOK, fmt.Sprintf(`<h1>Set up AgentGuard</h1>
<p>Create the GitHub App that AgentGuard uses for sign-in and read-only repository access.
GitHub asks you to confirm; then you come back here.</p>
<form method="post" action="%s/settings/apps/new?state=%s">
<input type="hidden" name="manifest" value="%s">
<button style="font-size:1.1rem;padding:.6rem 1.2rem">Create GitHub App</button></form>`,
		html.EscapeString(a.cfg.GitHub.WebURL), url.QueryEscape(state), html.EscapeString(string(manifest))))
}

type manifestApp struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	WebhookSecret string `json:"webhook_secret"`
	PEM           string `json:"pem"`
}

func convertManifest(ctx context.Context, code string) (*manifestApp, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://api.github.com/app-manifests/"+url.PathEscape(code)+"/conversions", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var app manifestApp
	if err := json.NewDecoder(resp.Body).Decode(&app); err != nil {
		return nil, err
	}
	if app.ID == 0 || app.PEM == "" || app.ClientSecret == "" || len(app.WebhookSecret) < 16 {
		return nil, fmt.Errorf("GitHub's answer is missing credentials")
	}
	return &app, nil
}

func page(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><title>AgentGuard setup</title>`+
		`<body style="font-family:system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem">`+body+`</body>`)
}
