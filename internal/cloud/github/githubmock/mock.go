// Package githubmock is a fake GitHub for tests and local development. It
// implements the small part of the GitHub web and REST APIs that
// AgentGuard Cloud uses, serves fixture directories as repositories, and
// verifies App JWTs with the App's public key.
//
// It is never used in production: configuration validation refuses plain
// HTTP GitHub URLs there, and the mock only listens where it is started.
package githubmock

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// User is a fake GitHub user.
type User struct {
	ID    int64
	Login string
	Name  string
	// Installations lists the installation IDs the user can access.
	Installations []int64
}

// Repo is a fake repository whose content comes from Files.
type Repo struct {
	ID            int64
	Owner         string
	Name          string
	DefaultBranch string
	Private       bool
	// Files maps slash paths to content. Symlinks are written as
	// "symlink:" + target.
	Files map[string]string
	// Commit changes whenever Files change.
	Commit string
}

// FullName returns owner/name.
func (r *Repo) FullName() string { return r.Owner + "/" + r.Name }

// Installation is a fake App installation.
type Installation struct {
	ID           int64
	AccountLogin string
	AccountType  string
	RepoIDs      []int64
}

// Server is the fake GitHub.
type Server struct {
	mu            sync.Mutex
	ClientID      string
	ClientSecret  string
	PublicKey     *rsa.PublicKey
	Users         map[string]*User // by login
	Repos         map[int64]*Repo
	Installations map[int64]*Installation

	codes  map[string]codeGrant
	tokens map[string]string // user token -> login
	inst   map[string]int64  // installation token -> installation ID

	// FailTarball makes the next N tarball downloads of a repo fail with
	// HTTP 500 (to test retries).
	FailTarball map[int64]int
	// Requests counts requests by path, for assertions.
	Requests map[string]int
}

type codeGrant struct {
	login     string
	challenge string
	redirect  string
}

// New returns an empty fake GitHub.
func New(clientID, clientSecret string, pub *rsa.PublicKey) *Server {
	return &Server{
		ClientID: clientID, ClientSecret: clientSecret, PublicKey: pub,
		Users: map[string]*User{}, Repos: map[int64]*Repo{}, Installations: map[int64]*Installation{},
		codes: map[string]codeGrant{}, tokens: map[string]string{}, inst: map[string]int64{},
		FailTarball: map[int64]int{}, Requests: map[string]int{},
	}
}

// AddRepo adds a repository with files, computing its commit.
func (s *Server) AddRepo(r *Repo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Commit = commitOf(r.Files)
	s.Repos[r.ID] = r
}

// SetFiles replaces a repository's files (a new commit).
func (s *Server) SetFiles(repoID int64, files map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.Repos[repoID]
	r.Files = files
	r.Commit = commitOf(files)
	return r.Commit
}

func commitOf(files map[string]string) string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha1.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s\x00%s\x00", k, files[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// LoadDir reads a fixture directory into a file map.
func LoadDir(dir string) (map[string]string, error) {
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			files[rel] = "symlink:" + t
		case d.Type().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files[rel] = string(b)
		}
		return nil
	})
	return files, err
}

func (s *Server) count(r *http.Request) {
	s.mu.Lock()
	s.Requests[r.Method+" "+r.URL.Path]++
	s.mu.Unlock()
}

// ServeHTTP implements the fake API.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.count(r)
	p := r.URL.Path
	switch {
	case p == "/login/oauth/authorize":
		s.authorize(w, r)
	case p == "/login/oauth/access_token" && r.Method == http.MethodPost:
		s.accessToken(w, r)
	case p == "/user":
		if login, ok := s.userFor(r); ok {
			s.mu.Lock()
			u := s.Users[login]
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"id": u.ID, "login": u.Login, "name": u.Name, "avatar_url": ""})
		} else {
			http.Error(w, `{"message":"Bad credentials"}`, 401)
		}
	case p == "/user/installations":
		login, ok := s.userFor(r)
		if !ok {
			http.Error(w, `{"message":"Bad credentials"}`, 401)
			return
		}
		s.mu.Lock()
		var out []map[string]any
		for _, id := range s.Users[login].Installations {
			if _, exists := s.Installations[id]; exists {
				out = append(out, map[string]any{"id": id})
			}
		}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"total_count": len(out), "installations": out})
	case strings.HasPrefix(p, "/app/installations/"):
		s.appInstallation(w, r)
	case p == "/installation/repositories":
		id, ok := s.installationFor(r)
		if !ok {
			http.Error(w, `{"message":"Bad credentials"}`, 401)
			return
		}
		s.mu.Lock()
		var out []map[string]any
		for _, rid := range s.Installations[id].RepoIDs {
			if repo, ok := s.Repos[rid]; ok {
				out = append(out, repoJSON(repo))
			}
		}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"total_count": len(out), "repositories": out})
	case strings.HasPrefix(p, "/repos/"):
		s.repos(w, r)
	default:
		http.Error(w, `{"message":"Not Found"}`, 404)
	}
}

func repoJSON(r *Repo) map[string]any {
	return map[string]any{"id": r.ID, "name": r.Name, "full_name": r.FullName(), "default_branch": r.DefaultBranch, "private": r.Private}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

var authorizePage = template.Must(template.New("a").Parse(`<!doctype html><html><head><meta charset="utf-8"><title>Mock GitHub sign-in</title>
<style>body{font:15px system-ui;max-width:480px;margin:60px auto}.warn{background:#fff4d6;border:1px solid #e0b84a;padding:10px;border-radius:6px}a{display:block;margin:8px 0}</style></head>
<body><p class="warn"><strong>Mock GitHub (development only).</strong> This is not github.com. Choose a test user to sign in as.</p>
{{range .}}<a href="{{.URL}}">Sign in as {{.Login}}</a>{{end}}</body></html>`))

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != s.ClientID || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "invalid authorization request", 400)
		return
	}
	redirect := q.Get("redirect_uri")
	if login := q.Get("login"); login != "" {
		s.mu.Lock()
		_, ok := s.Users[login]
		s.mu.Unlock()
		if !ok {
			http.Error(w, "unknown user", 404)
			return
		}
		code := randomHex(10)
		s.mu.Lock()
		s.codes[code] = codeGrant{login: login, challenge: q.Get("code_challenge"), redirect: redirect}
		s.mu.Unlock()
		u, _ := url.Parse(redirect)
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	s.mu.Lock()
	var logins []string
	for l := range s.Users {
		logins = append(logins, l)
	}
	s.mu.Unlock()
	sort.Strings(logins)
	type opt struct{ Login, URL string }
	var opts []opt
	for _, l := range logins {
		v := r.URL.Query()
		v.Set("login", l)
		opts = append(opts, opt{l, "/login/oauth/authorize?" + v.Encode()})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = authorizePage.Execute(w, opts)
}

func (s *Server) accessToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.mu.Lock()
	grant, ok := s.codes[r.Form.Get("code")]
	delete(s.codes, r.Form.Get("code"))
	s.mu.Unlock()
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	switch {
	case r.Form.Get("client_id") != s.ClientID || r.Form.Get("client_secret") != s.ClientSecret:
		writeJSON(w, 200, map[string]any{"error": "incorrect_client_credentials"})
	case !ok || grant.redirect != r.Form.Get("redirect_uri"):
		writeJSON(w, 200, map[string]any{"error": "bad_verification_code"})
	case base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge:
		writeJSON(w, 200, map[string]any{"error": "bad_verification_code"})
	default:
		tok := "ghu_mock" + randomHex(16)
		s.mu.Lock()
		s.tokens[tok] = grant.login
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"access_token": tok, "token_type": "bearer", "expires_in": 28800})
	}
}

func bearer(r *http.Request) string {
	a := r.Header.Get("Authorization")
	for _, p := range []string{"Bearer ", "token "} {
		if strings.HasPrefix(a, p) {
			return strings.TrimPrefix(a, p)
		}
	}
	return ""
}

func (s *Server) userFor(r *http.Request) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.tokens[bearer(r)]
	return l, ok
}

func (s *Server) installationFor(r *http.Request) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.inst[bearer(r)]
	return id, ok
}

// verifyJWT checks an App JWT's RS256 signature and expiry.
func (s *Server) verifyJWT(r *http.Request) bool {
	parts := strings.Split(bearer(r), ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(s.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	return json.Unmarshal(claims, &c) == nil && c.Exp > time.Now().Unix()
}

func (s *Server) appInstallation(w http.ResponseWriter, r *http.Request) {
	if !s.verifyJWT(r) {
		http.Error(w, `{"message":"A JSON web token could not be decoded"}`, 401)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/app/installations/")
	idText, tail, _ := strings.Cut(rest, "/")
	id, _ := strconv.ParseInt(idText, 10, 64)
	s.mu.Lock()
	inst, ok := s.Installations[id]
	s.mu.Unlock()
	if !ok {
		http.Error(w, `{"message":"Not Found"}`, 404)
		return
	}
	switch {
	case tail == "" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"id": inst.ID, "account": map[string]any{"login": inst.AccountLogin, "type": inst.AccountType, "id": inst.ID * 10},
			"repository_selection": "selected"})
	case tail == "access_tokens" && r.Method == http.MethodPost:
		tok := "ghs_mock" + randomHex(16)
		s.mu.Lock()
		s.inst[tok] = id
		s.mu.Unlock()
		writeJSON(w, 201, map[string]any{"token": tok, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	default:
		http.Error(w, `{"message":"Not Found"}`, 404)
	}
}

func (s *Server) repos(w http.ResponseWriter, r *http.Request) {
	id, ok := s.installationFor(r)
	if !ok {
		http.Error(w, `{"message":"Bad credentials"}`, 401)
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/repos/"), "/", 4)
	if len(parts) < 4 {
		http.Error(w, `{"message":"Not Found"}`, 404)
		return
	}
	s.mu.Lock()
	var repo *Repo
	for _, rid := range s.Installations[id].RepoIDs {
		if rp := s.Repos[rid]; rp != nil && rp.Owner == parts[0] && rp.Name == parts[1] {
			repo = rp
		}
	}
	s.mu.Unlock()
	if repo == nil {
		http.Error(w, `{"message":"Not Found"}`, 404)
		return
	}
	switch parts[2] {
	case "branches":
		if parts[3] != repo.DefaultBranch {
			http.Error(w, `{"message":"Branch not found"}`, 404)
			return
		}
		writeJSON(w, 200, map[string]any{"name": repo.DefaultBranch, "commit": map[string]any{"sha": repo.Commit}})
	case "tarball":
		s.mu.Lock()
		if s.FailTarball[repo.ID] > 0 {
			s.FailTarball[repo.ID]--
			s.mu.Unlock()
			http.Error(w, `{"message":"Server Error"}`, 500)
			return
		}
		files, commit := repo.Files, repo.Commit
		s.mu.Unlock()
		if parts[3] != commit {
			http.Error(w, `{"message":"Not Found"}`, 404)
			return
		}
		w.Header().Set("Content-Type", "application/x-gzip")
		_, _ = w.Write(Tarball(repo.Owner+"-"+repo.Name+"-"+commit[:7], files))
	default:
		http.Error(w, `{"message":"Not Found"}`, 404)
	}
}

// Tarball builds a GitHub-style gzipped tarball with a top directory.
func Tarball(top string, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: top + "/", Typeflag: tar.TypeDir, Mode: 0o755})
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := files[k]
		if target, ok := strings.CutPrefix(v, "symlink:"); ok {
			_ = tw.WriteHeader(&tar.Header{Name: top + "/" + k, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777})
			continue
		}
		_ = tw.WriteHeader(&tar.Header{Name: top + "/" + k, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(v))})
		_, _ = tw.Write([]byte(v))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
