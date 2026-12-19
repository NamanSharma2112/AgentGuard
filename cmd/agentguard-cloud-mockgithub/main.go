// Command agentguard-cloud-mockgithub runs a fake GitHub for local
// development, so AgentGuard Cloud can be tried end to end without
// creating a real GitHub App. It serves this repository's own scanner
// fixtures as repositories of a fictional "acme-corp" account, so every
// finding it produces comes from a real scan of real fixture files.
//
// It is development tooling only. Production configuration refuses the
// plain-HTTP GitHub URLs it uses.
//
// Environment: GITHUB_APP_PRIVATE_KEY_FILE, GITHUB_CLIENT_ID,
// GITHUB_CLIENT_SECRET, GITHUB_WEBHOOK_SECRET (shared with the API),
// MOCK_GITHUB_ADDR (default 127.0.0.1:8090), MOCK_GITHUB_FIXTURES (the
// repository root, default "."), AGENTGUARD_WEBHOOK_URL (where simulated
// push events are sent).
package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github/githubmock"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/secretbox"
)

func main() {
	keyPEM, err := os.ReadFile(os.Getenv("GITHUB_APP_PRIVATE_KEY_FILE"))
	if err != nil {
		log.Fatalf("read GITHUB_APP_PRIVATE_KEY_FILE: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		log.Fatal("GITHUB_APP_PRIVATE_KEY_FILE is not PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key = k.(*rsa.PrivateKey)
	} else {
		log.Fatal("cannot parse the private key")
	}

	m := githubmock.New(os.Getenv("GITHUB_CLIENT_ID"), os.Getenv("GITHUB_CLIENT_SECRET"), &key.PublicKey)
	root := os.Getenv("MOCK_GITHUB_FIXTURES")
	if root == "" {
		root = "."
	}
	load := func(dirs ...string) map[string]string {
		files := map[string]string{"README.md": "# Fixture repository served by the AgentGuard mock GitHub\n"}
		for _, d := range dirs {
			f, err := githubmock.LoadDir(filepath.Join(root, d))
			if err != nil {
				log.Fatalf("load fixture %s: %v", d, err)
			}
			maps.Copy(files, f)
		}
		return files
	}
	repos := []*githubmock.Repo{
		{ID: 500001, Owner: "acme-corp", Name: "agent-platform", DefaultBranch: "main", Private: true, Files: load("examples/sample-repo")},
		{ID: 500002, Owner: "acme-corp", Name: "docs-site", DefaultBranch: "main", Files: load("testdata/clean")},
		{ID: 500003, Owner: "acme-corp", Name: "mcp-gateway", DefaultBranch: "main", Private: true, Files: load("testdata/suspicious/mcp")},
		{ID: 500004, Owner: "acme-corp", Name: "support-bot", DefaultBranch: "main", Private: true, Files: load("testdata/suspicious/hidden-unicode", "testdata/suspicious/html-comments")},
		{ID: 500005, Owner: "acme-corp", Name: "deploy-tools", DefaultBranch: "main", Private: true, Files: load("testdata/suspicious/exfiltration", "testdata/suspicious/encoded-payloads")},
		{ID: 500006, Owner: "acme-corp", Name: "prompt-library", DefaultBranch: "main", Files: load("testdata/suspicious/prompt-injection")},
		{ID: 600001, Owner: "other-co", Name: "secret-project", DefaultBranch: "main", Private: true, Files: load("testdata/clean")},
	}
	for _, r := range repos {
		m.AddRepo(r)
	}
	m.Installations[9001] = &githubmock.Installation{ID: 9001, AccountLogin: "acme-corp", AccountType: "Organization", RepoIDs: []int64{500001, 500002, 500003, 500004, 500005, 500006}}
	m.Installations[9002] = &githubmock.Installation{ID: 9002, AccountLogin: "other-co", AccountType: "Organization", RepoIDs: []int64{600001}}
	m.Users["octo-admin"] = &githubmock.User{ID: 101, Login: "octo-admin", Name: "Octo Admin", Installations: []int64{9001}}
	m.Users["octo-dev"] = &githubmock.User{ID: 102, Login: "octo-dev", Name: "Octo Developer", Installations: []int64{9001}}
	m.Users["outsider"] = &githubmock.User{ID: 103, Login: "outsider", Name: "Outside User", Installations: []int64{9002}}

	mux := http.NewServeMux()
	// Mock-only: install the App (GitHub shows a repository picker here).
	mux.HandleFunc("GET /apps/{slug}/installations/new", func(w http.ResponseWriter, r *http.Request) {
		setup := os.Getenv("AGENTGUARD_SETUP_URL")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>Mock GitHub: install App</title><body style="font:15px system-ui;max-width:520px;margin:60px auto">
<p style="background:#fff4d6;border:1px solid #e0b84a;padding:10px;border-radius:6px"><b>Mock GitHub (development only).</b></p>
<h2>Install the AgentGuard App</h2><p>Choose the account to install on:</p>
<p><a href="%[1]s?installation_id=9001&setup_action=install&state=%[2]s">acme-corp (6 repositories)</a></p>
<p><a href="%[1]s?installation_id=9002&setup_action=install&state=%[2]s">other-co (1 repository)</a></p></body>`,
			setup, template(r.URL.Query().Get("state")))
	})
	// Mock-only: simulate a push to a repository's default branch.
	mux.HandleFunc("POST /_mock/push", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("repo")
		for _, repo := range repos {
			if repo.FullName() != name {
				continue
			}
			inst := int64(9001)
			if repo.Owner == "other-co" {
				inst = 9002
			}
			body, _ := json.Marshal(map[string]any{
				"ref": "refs/heads/" + repo.DefaultBranch, "after": repo.Commit, "deleted": false,
				"repository":   map[string]any{"id": repo.ID, "name": repo.Name, "full_name": repo.FullName(), "default_branch": repo.DefaultBranch, "private": repo.Private},
				"installation": map[string]any{"id": inst},
			})
			req, _ := http.NewRequest(http.MethodPost, os.Getenv("AGENTGUARD_WEBHOOK_URL"), bytes.NewReader(body))
			req.Header.Set("X-GitHub-Event", "push")
			req.Header.Set("X-GitHub-Delivery", secretbox.RandomToken(12))
			req.Header.Set("X-Hub-Signature-256", github.SignatureHeader(os.Getenv("GITHUB_WEBHOOK_SECRET"), body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
			if err != nil {
				http.Error(w, err.Error(), 502)
				return
			}
			resp.Body.Close()
			fmt.Fprintf(w, "push delivered: HTTP %d\n", resp.StatusCode)
			return
		}
		http.Error(w, "unknown repo", 404)
	})
	mux.Handle("/", m)

	addr := os.Getenv("MOCK_GITHUB_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8090"
	}
	log.Printf("mock GitHub (development only) listening on %s", addr)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// template escapes the state for an HTML attribute and URL.
func template(s string) string {
	r := strings.NewReplacer("&", "%26", "\"", "%22", "<", "%3C", ">", "%3E", "'", "%27", " ", "%20")
	return r.Replace(s)
}
