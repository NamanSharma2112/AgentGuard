package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/api"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/billing"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/cloudtest"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/config"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github/githubmock"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/notifications"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/scans"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

const (
	webhookSecret = "test-webhook-secret-0123456789"
	publicURL     = "http://web.test"
)

var (
	keyOnce sync.Once
	appKey  *rsa.PrivateKey
)

func testKey(t *testing.T) *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		appKey = k
	})
	return appKey
}

// harness runs the API against a real PostgreSQL schema and the fake
// GitHub, with a worker that the test drives step by step.
type harness struct {
	t      *testing.T
	cfg    *config.Config
	st     *store.Store
	gh     *githubmock.Server
	api    *httptest.Server
	worker *scans.Worker
	notify *notifications.Dispatcher
}

const (
	repoPlatform = int64(500001)
	repoDocs     = int64(500002)
	repoOther    = int64(600001)
)

func newHarness(t *testing.T) *harness {
	t.Helper()
	pool := cloudtest.DB(t)
	key := testKey(t)

	gh := githubmock.New("Iv1.test", "test-client-secret", &key.PublicKey)
	ghSrv := httptest.NewServer(gh)
	t.Cleanup(ghSrv.Close)

	platform, err := githubmock.LoadDir("../../../examples/sample-repo")
	if err != nil {
		t.Fatal(err)
	}
	docs, err := githubmock.LoadDir("../../../testdata/clean")
	if err != nil {
		t.Fatal(err)
	}
	gh.AddRepo(&githubmock.Repo{ID: repoPlatform, Owner: "acme-corp", Name: "agent-platform", DefaultBranch: "main", Private: true, Files: platform})
	gh.AddRepo(&githubmock.Repo{ID: repoDocs, Owner: "acme-corp", Name: "docs-site", DefaultBranch: "main", Files: docs})
	gh.AddRepo(&githubmock.Repo{ID: repoOther, Owner: "other-co", Name: "secret-project", DefaultBranch: "main", Private: true, Files: docs})
	gh.Installations[9001] = &githubmock.Installation{ID: 9001, AccountLogin: "acme-corp", AccountType: "Organization", RepoIDs: []int64{repoPlatform, repoDocs}}
	gh.Installations[9002] = &githubmock.Installation{ID: 9002, AccountLogin: "other-co", AccountType: "Organization", RepoIDs: []int64{repoOther}}
	gh.Users["octo-admin"] = &githubmock.User{ID: 101, Login: "octo-admin", Name: "Octo Admin", Installations: []int64{9001}}
	gh.Users["octo-dev"] = &githubmock.User{ID: 102, Login: "octo-dev", Name: "Octo Dev", Installations: []int64{9001}}
	gh.Users["outsider"] = &githubmock.User{ID: 103, Login: "outsider", Name: "Outsider", Installations: []int64{9002}}

	apiSrv := httptest.NewUnstartedServer(nil)
	apiURL := "http://" + apiSrv.Listener.Addr().String()

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	env := map[string]string{
		"AGENTGUARD_ENV":         "test",
		"DATABASE_URL":           "postgres://unused",
		"ENCRYPTION_KEY":         "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		"PUBLIC_URL":             publicURL,
		"API_PUBLIC_URL":         apiURL,
		"BILLING_PROVIDER":       "mock",
		"GITHUB_APP_ID":          "12345",
		"GITHUB_APP_SLUG":        "agentguard-test",
		"GITHUB_CLIENT_ID":       "Iv1.test",
		"GITHUB_CLIENT_SECRET":   "test-client-secret",
		"GITHUB_WEBHOOK_SECRET":  webhookSecret,
		"GITHUB_APP_PRIVATE_KEY": string(keyPEM),
		"GITHUB_WEB_URL":         ghSrv.URL,
		"GITHUB_API_URL":         ghSrv.URL,
		"SCAN_WORK_DIR":          t.TempDir(),
	}
	cfg, err := config.LoadFrom(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.New(pool)
	client := github.New(cfg.GitHub)
	srv, err := api.New(cfg, st, client, log)
	if err != nil {
		t.Fatal(err)
	}
	apiSrv.Config.Handler = srv.Handler()
	apiSrv.Start()
	t.Cleanup(apiSrv.Close)

	ent := &billing.Entitlements{Store: st}
	return &harness{
		t: t, cfg: cfg, st: st, gh: gh, api: apiSrv,
		worker: &scans.Worker{Store: st, GitHub: client, Service: &scans.Service{Store: st, Entitlements: ent}, Config: cfg.Worker, Log: log, ID: "test-worker"},
		notify: &notifications.Dispatcher{Store: st, Log: log, PublicURL: publicURL},
	}
}

// runJobs processes queued jobs until none is runnable.
func (h *harness) runJobs() int {
	h.t.Helper()
	n := 0
	for {
		worked, err := h.worker.RunOnce(context.Background())
		if err != nil {
			h.t.Fatalf("worker: %v", err)
		}
		if !worked {
			return n
		}
		n++
	}
}

// client is a browser session.
type client struct {
	h    *harness
	http *http.Client
	csrf string
	user map[string]any
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// signIn completes the GitHub authorization flow against the mock.
func (h *harness) signIn(login string) *client {
	h.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &client{h: h, http: &http.Client{Jar: jar, CheckRedirect: noRedirect, Timeout: 30 * time.Second}}
	loc := c.redirect(h.api.URL + "/api/v1/auth/github/login?return_to=/orgs")
	if !strings.HasPrefix(loc, h.cfg.GitHub.WebURL+"/login/oauth/authorize") {
		h.t.Fatalf("login redirected to %s", loc)
	}
	loc = c.redirect(loc + "&login=" + login)
	if !strings.HasPrefix(loc, h.api.URL+"/api/v1/auth/github/callback") {
		h.t.Fatalf("authorize redirected to %s", loc)
	}
	loc = c.redirect(loc)
	if loc != publicURL+"/orgs" {
		h.t.Fatalf("callback redirected to %s", loc)
	}
	status, body := c.do("GET", "/api/v1/auth/session", nil)
	if status != 200 {
		h.t.Fatalf("session: %d %v", status, body)
	}
	c.csrf = body["csrf_token"].(string)
	c.user = body["user"].(map[string]any)
	return c
}

func (c *client) userID() string { return c.user["id"].(string) }

func (c *client) redirect(u string) string {
	c.h.t.Helper()
	resp, err := c.http.Get(u)
	if err != nil {
		c.h.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		c.h.t.Fatalf("GET %s: want a redirect, got %d", u, resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// do sends an API request with the CSRF token and returns the status and
// decoded JSON object (nil for empty bodies).
func (c *client) do(method, path string, body any) (int, map[string]any) {
	return c.doWith(method, path, body, map[string]string{"X-CSRF-Token": c.csrf})
}

func (c *client) doWith(method, path string, body any, headers map[string]string) (int, map[string]any) {
	c.h.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.h.api.URL+path, r)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.h.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(data) > 0 {
		if err := json.Unmarshal(data, &out); err != nil {
			c.h.t.Fatalf("%s %s: invalid JSON %q", method, path, data)
		}
	}
	return resp.StatusCode, out
}

func (c *client) must(method, path string, body any, want int) map[string]any {
	c.h.t.Helper()
	status, out := c.do(method, path, body)
	if status != want {
		c.h.t.Fatalf("%s %s: status %d, want %d: %v", method, path, status, want, out)
	}
	return out
}

// connect creates an organization and links installation 9001 to it.
func (c *client) createOrg(slug string) {
	c.h.t.Helper()
	c.must("POST", "/api/v1/orgs", map[string]any{"name": strings.ToUpper(slug[:1]) + slug[1:], "slug": slug}, 201)
}

func (c *client) connect(slug string, installationID string) string {
	c.h.t.Helper()
	out := c.must("POST", "/api/v1/orgs/"+slug+"/github/install", nil, 200)
	u, _ := url.Parse(out["url"].(string))
	state := u.Query().Get("state")
	return c.redirect(c.h.api.URL + "/api/v1/github/setup?installation_id=" + installationID + "&setup_action=install&state=" + url.QueryEscape(state))
}

func items(m map[string]any) []map[string]any {
	raw, _ := m["items"].([]any)
	out := make([]map[string]any, len(raw))
	for i, v := range raw {
		out[i] = v.(map[string]any)
	}
	return out
}

func (c *client) repoID(slug, fullName string) string {
	c.h.t.Helper()
	for _, r := range items(c.must("GET", "/api/v1/orgs/"+slug+"/repositories", nil, 200)) {
		if r["full_name"] == fullName {
			return r["id"].(string)
		}
	}
	c.h.t.Fatalf("repository %s not listed", fullName)
	return ""
}

// upgrade moves an organization to a plan through the mock checkout,
// exercising the signed webhook path.
func (c *client) upgrade(slug, plan string) {
	c.h.t.Helper()
	out := c.must("POST", "/api/v1/orgs/"+slug+"/billing/checkout", map[string]any{"plan_id": plan}, 200)
	if out["live"] != false {
		c.h.t.Fatal("the mock provider must not claim to be live")
	}
	link, _ := url.Parse(out["url"].(string))
	resp, err := c.http.PostForm(c.h.api.URL+link.Path, link.Query())
	if err != nil {
		c.h.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		c.h.t.Fatalf("mock checkout: %d", resp.StatusCode)
	}
	got := c.must("GET", "/api/v1/orgs/"+slug+"/billing", nil, 200)
	if got["plan"].(map[string]any)["id"] != plan {
		c.h.t.Fatalf("plan after checkout = %v", got["plan"])
	}
}
