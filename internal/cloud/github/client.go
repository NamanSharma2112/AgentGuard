// Package github talks to GitHub as a GitHub App: it signs App JWTs,
// mints short-lived installation tokens (kept in memory only, never
// stored), exchanges user authorization codes, lists repositories,
// downloads repository archives and verifies webhook signatures.
//
// Every URL is built from the configured base URL and path components
// that are validated or escaped here, so no caller-supplied text can
// redirect a request to another host (SSRF).
package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/config"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

// ErrNotConfigured is returned when the GitHub App credentials are absent.
var ErrNotConfigured = errors.New("the GitHub App is not configured; see docs/github-app-setup.md")

// ErrNotFound means GitHub answered 404: the repository, ref or
// installation is gone or the App lost access to it.
var ErrNotFound = errors.New("not found on GitHub, or the App no longer has access")

// RateLimitError means GitHub refused the request because a rate limit
// was reached. RetryAfter is when to try again.
type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("GitHub rate limit reached; retry in %s", e.RetryAfter.Round(time.Second))
}

// Client is a GitHub App client.
type Client struct {
	cfg  config.GitHubConfig
	http *http.Client
	now  func() time.Time

	mu     sync.Mutex
	tokens map[int64]cachedToken
}

type cachedToken struct {
	token   string
	expires time.Time
}

// New returns a client. It works even when the App is not configured;
// every call then returns ErrNotConfigured.
func New(cfg config.GitHubConfig) *Client {
	c := &Client{cfg: cfg, now: time.Now, tokens: map[int64]cachedToken{}}
	c.http = &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Archive downloads redirect to codeload. Allow a few
			// redirects, and only to the same scheme as the API.
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			api, _ := url.Parse(cfg.APIURL)
			if req.URL.Scheme != "https" && (api == nil || req.URL.Scheme != api.Scheme) {
				return errors.New("refusing a redirect to a non-HTTPS URL")
			}
			return nil
		},
	}
	return c
}

// Configured reports whether App credentials are present.
func (c *Client) Configured() bool { return c.cfg.Configured }

// AppSlug returns the App's URL name.
func (c *Client) AppSlug() string { return c.cfg.AppSlug }

// WebURL returns the GitHub web origin.
func (c *Client) WebURL() string { return c.cfg.WebURL }

// ClientID returns the App's OAuth client ID.
func (c *Client) ClientID() string { return c.cfg.ClientID }

// appJWT signs a JWT authenticating as the App (RS256, 9 minutes).
func (c *Client) appJWT() (string, error) {
	if !c.cfg.Configured {
		return "", ErrNotConfigured
	}
	now := c.now()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(), // allow for clock drift
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(c.cfg.AppID, 10),
	})
	signing := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.cfg.PrivateKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// InstallationToken returns a token for an installation, from the memory
// cache while it has more than five minutes left.
func (c *Client) InstallationToken(ctx context.Context, installationID int64) (string, error) {
	c.mu.Lock()
	if t, ok := c.tokens[installationID]; ok && c.now().Add(5*time.Minute).Before(t.expires) {
		c.mu.Unlock()
		return t.token, nil
	}
	c.mu.Unlock()

	jwt, err := c.appJWT()
	if err != nil {
		return "", err
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	// Request read-only contents and metadata explicitly, even if the App
	// were later granted more.
	body := `{"permissions":{"contents":"read","metadata":"read"}}`
	if err := c.do(ctx, http.MethodPost, fmt.Sprintf("/app/installations/%d/access_tokens", installationID), "Bearer "+jwt, strings.NewReader(body), &out); err != nil {
		return "", fmt.Errorf("installation token: %w", err)
	}
	c.mu.Lock()
	c.tokens[installationID] = cachedToken{out.Token, out.ExpiresAt}
	c.mu.Unlock()
	return out.Token, nil
}

// ForgetInstallation drops a cached token (after uninstall).
func (c *Client) ForgetInstallation(installationID int64) {
	c.mu.Lock()
	delete(c.tokens, installationID)
	c.mu.Unlock()
}

// AuthorizeURL returns the GitHub URL that asks the user to authorize
// the App (OAuth web flow with PKCE).
func (c *Client) AuthorizeURL(state, codeChallenge, redirectURI string) string {
	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("allow_signup", "true")
	return c.cfg.WebURL + "/login/oauth/authorize?" + q.Encode()
}

// InstallURL returns the GitHub URL that installs the App.
func (c *Client) InstallURL(state string) string {
	return c.cfg.WebURL + "/apps/" + url.PathEscape(c.cfg.AppSlug) + "/installations/new?state=" + url.QueryEscape(state)
}

// UserToken is a GitHub user access token.
type UserToken struct {
	Token   string
	Expires *time.Time
}

// ExchangeCode exchanges an authorization code for a user token.
func (c *Client) ExchangeCode(ctx context.Context, code, verifier, redirectURI string) (*UserToken, error) {
	if !c.cfg.Configured {
		return nil, ErrNotConfigured
	}
	form := url.Values{}
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", redirectURI)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.WebURL+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("exchange code: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("exchange code: unexpected response (HTTP %d)", resp.StatusCode)
	}
	if out.Error != "" || out.AccessToken == "" {
		// The error code (e.g. bad_verification_code) is safe to report;
		// the response never contains our secret.
		return nil, fmt.Errorf("GitHub refused the authorization code: %s", sanitizeCode(out.Error))
	}
	t := &UserToken{Token: out.AccessToken}
	if out.ExpiresIn > 0 {
		exp := c.now().Add(time.Duration(out.ExpiresIn) * time.Second)
		t.Expires = &exp
	}
	return t, nil
}

var codePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

func sanitizeCode(s string) string {
	if codePattern.MatchString(s) {
		return s
	}
	return "unknown_error"
}

// GitHubUser is the signed-in user's GitHub identity.
type GitHubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	AvatarURL string `json:"avatar_url"`
}

// CurrentUser returns the user a user token belongs to.
func (c *Client) CurrentUser(ctx context.Context, userToken string) (*GitHubUser, error) {
	var u GitHubUser
	if err := c.do(ctx, http.MethodGet, "/user", "Bearer "+userToken, nil, &u); err != nil {
		return nil, err
	}
	if u.ID == 0 || u.Login == "" {
		return nil, errors.New("GitHub returned an incomplete user profile")
	}
	return &u, nil
}

// UserCanAccessInstallation reports whether the user (by their token)
// can access an installation. This is what proves the person completing
// the setup flow controls the installation they claim.
func (c *Client) UserCanAccessInstallation(ctx context.Context, userToken string, installationID int64) (bool, error) {
	for page := 1; page <= 10; page++ {
		var out struct {
			Installations []struct {
				ID int64 `json:"id"`
			} `json:"installations"`
		}
		if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/user/installations?per_page=100&page=%d", page), "Bearer "+userToken, nil, &out); err != nil {
			return false, err
		}
		for _, i := range out.Installations {
			if i.ID == installationID {
				return true, nil
			}
		}
		if len(out.Installations) < 100 {
			return false, nil
		}
	}
	return false, nil
}

type installationJSON struct {
	ID      int64 `json:"id"`
	Account struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"account"`
	RepositorySelection string     `json:"repository_selection"`
	SuspendedAt         *time.Time `json:"suspended_at"`
}

func (i installationJSON) info() store.InstallationInfo {
	return store.InstallationInfo{
		InstallationID:      i.ID,
		AccountLogin:        i.Account.Login,
		AccountType:         i.Account.Type,
		AccountID:           i.Account.ID,
		RepositorySelection: i.RepositorySelection,
		Suspended:           i.SuspendedAt != nil,
	}
}

// GetInstallation returns an installation's details (as the App).
func (c *Client) GetInstallation(ctx context.Context, installationID int64) (*store.InstallationInfo, error) {
	jwt, err := c.appJWT()
	if err != nil {
		return nil, err
	}
	var out installationJSON
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/app/installations/%d", installationID), "Bearer "+jwt, nil, &out); err != nil {
		return nil, err
	}
	info := out.info()
	return &info, nil
}

type repoJSON struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

func (r repoJSON) info() store.RepoInfo {
	branch := r.DefaultBranch
	if branch == "" {
		branch = "main"
	}
	return store.RepoInfo{GitHubRepoID: r.ID, Name: r.Name, FullName: r.FullName, DefaultBranch: branch, Private: r.Private}
}

// maxRepositories bounds a repository listing.
const maxRepositories = 5000

// ListInstallationRepos lists the repositories an installation can access.
func (c *Client) ListInstallationRepos(ctx context.Context, installationID int64) ([]store.RepoInfo, error) {
	token, err := c.InstallationToken(ctx, installationID)
	if err != nil {
		return nil, err
	}
	var all []store.RepoInfo
	for page := 1; len(all) < maxRepositories; page++ {
		var out struct {
			Repositories []repoJSON `json:"repositories"`
		}
		if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page), "token "+token, nil, &out); err != nil {
			return nil, err
		}
		for _, r := range out.Repositories {
			if validFullName(r.FullName) {
				all = append(all, r.info())
			}
		}
		if len(out.Repositories) < 100 {
			break
		}
	}
	return all, nil
}

var fullNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)

func validFullName(s string) bool {
	return fullNamePattern.MatchString(s) && !strings.Contains(s, "..")
}

func repoPath(fullName string) (string, error) {
	if !validFullName(fullName) {
		return "", fmt.Errorf("invalid repository name %q", fullName)
	}
	owner, name, _ := strings.Cut(fullName, "/")
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name), nil
}

// BranchHead returns the commit SHA at the tip of a branch.
func (c *Client) BranchHead(ctx context.Context, installationID int64, fullName, branch string) (string, error) {
	token, err := c.InstallationToken(ctx, installationID)
	if err != nil {
		return "", err
	}
	p, err := repoPath(fullName)
	if err != nil {
		return "", err
	}
	var out struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := c.do(ctx, http.MethodGet, p+"/branches/"+url.PathEscape(branch), "token "+token, nil, &out); err != nil {
		return "", err
	}
	if !shaPattern.MatchString(out.Commit.SHA) {
		return "", errors.New("GitHub returned an invalid commit SHA")
	}
	return out.Commit.SHA, nil
}

var shaPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// ValidSHA reports whether s looks like a full commit SHA.
func ValidSHA(s string) bool { return shaPattern.MatchString(s) }

// ErrArchiveTooLarge is returned when an archive exceeds the size limit.
var ErrArchiveTooLarge = errors.New("the repository archive exceeds the size limit")

// DownloadTarball streams the gzipped tarball of a commit into w, failing
// with ErrArchiveTooLarge past maxBytes. Nothing from the archive is
// executed; the caller only extracts agent files from it.
func (c *Client) DownloadTarball(ctx context.Context, installationID int64, fullName, sha string, w io.Writer, maxBytes int64) error {
	if !ValidSHA(sha) {
		return errors.New("invalid commit SHA")
	}
	token, err := c.InstallationToken(ctx, installationID)
	if err != nil {
		return err
	}
	p, err := repoPath(fullName)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.APIURL+p+"/tarball/"+sha, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "AgentGuard-Cloud")
	client := *c.http
	client.Timeout = 0 // bounded by ctx; archives can be slow
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download archive: %w", err)
	}
	defer resp.Body.Close()
	if err := statusError(resp); err != nil {
		return err
	}
	if resp.ContentLength > maxBytes {
		return ErrArchiveTooLarge
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("download archive: %w", err)
	}
	if n > maxBytes {
		return ErrArchiveTooLarge
	}
	return nil
}

// do performs an API request and decodes a JSON response into out.
func (c *Client) do(ctx context.Context, method, path, auth string, body io.Reader, out any) error {
	if !c.cfg.Configured {
		return ErrNotConfigured
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.APIURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "AgentGuard-Cloud")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub API %s: %w", stripQuery(path), err)
	}
	defer resp.Body.Close()
	if err := statusError(resp); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("GitHub API %s: invalid response: %w", stripQuery(path), err)
	}
	return nil
}

func stripQuery(p string) string {
	p, _, _ = strings.Cut(p, "?")
	return p
}

// statusError converts an error status to an error. The body is never
// included: it could echo request details.
func statusError(resp *http.Response) error {
	if resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusForbidden && (resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "")) {
		wait := time.Minute
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			wait = time.Duration(s) * time.Second
		} else if reset, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			if d := time.Until(time.Unix(reset, 0)); d > 0 {
				wait = d + time.Second
			}
		}
		if wait > time.Hour {
			wait = time.Hour
		}
		return &RateLimitError{RetryAfter: wait}
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return ErrNotFound
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return errors.New("GitHub rejected the credentials (HTTP 401)")
	}
	return &StatusError{Code: resp.StatusCode}
}

// StatusError is an unexpected HTTP status from GitHub.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("GitHub returned HTTP %d", e.Code) }

// Retryable reports whether an error from this package is worth retrying.
func Retryable(err error) bool {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Code >= 500
	}
	var rl *RateLimitError
	if errors.As(err, &rl) {
		return true
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrNotConfigured) || errors.Is(err, ErrArchiveTooLarge) {
		return false
	}
	return true // network errors, timeouts
}
