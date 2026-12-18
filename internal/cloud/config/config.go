// Package config loads AgentGuard Cloud settings from environment
// variables and validates them before any service starts.
//
// Secrets are only ever read from the environment (or files a secret
// manager mounts and the deployment exports as variables); none has a
// default. Development-only switches (dev login, the mock billing
// provider, a non-GitHub API URL over plain HTTP) are refused when
// AGENTGUARD_ENV is production.
package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Environment names.
const (
	EnvDevelopment = "development"
	EnvTest        = "test"
	EnvProduction  = "production"
)

// Config is the validated configuration shared by the API and the worker.
type Config struct {
	Env         string
	DatabaseURL string
	// HTTPAddr is where the API listens, e.g. ":8080".
	HTTPAddr string
	// PublicURL is the browser-facing origin of the web app, e.g.
	// https://cloud.example.com. Redirects after sign-in and installation
	// go there; it is also the only origin allowed to send cookies.
	PublicURL string
	// APIPublicURL is the origin GitHub redirects back to. It is usually
	// the same as PublicURL, with the web app proxying /api to the API.
	APIPublicURL string
	LogLevel     string
	// TrustProxyHeaders makes the API take the client IP from
	// X-Forwarded-For (set it only behind a proxy that overwrites it).
	TrustProxyHeaders bool

	// EncryptionKey (32 bytes) encrypts stored GitHub user tokens and
	// signs short-lived state values.
	EncryptionKey []byte
	// SessionTTL is how long a session lasts without activity.
	SessionTTL time.Duration

	GitHub GitHubConfig

	// DevLogin enables POST /api/v1/auth/dev-login, which signs in as a
	// local test user without GitHub. Development only.
	DevLogin bool
	// BillingProvider is "none" (plans can only be changed by an operator)
	// or "mock" (development only: checkout completes immediately).
	BillingProvider      string
	BillingWebhookSecret string

	// EmailProvider is "none" or "log" (development: prints emails).
	EmailProvider string

	Worker WorkerConfig
}

// GitHubConfig configures the GitHub App.
type GitHubConfig struct {
	// Configured is false when the App credentials are absent. The API
	// then reports GitHub as not configured instead of pretending.
	Configured    bool
	AppID         int64
	AppSlug       string
	ClientID      string
	ClientSecret  string
	PrivateKey    *rsa.PrivateKey
	WebhookSecret string
	// WebURL and APIURL default to github.com. They can point at GitHub
	// Enterprise Server, or at the local mock GitHub in development.
	WebURL string
	APIURL string
}

// WorkerConfig bounds the resources a scan may use.
type WorkerConfig struct {
	Concurrency     int
	ScanTimeout     time.Duration
	LeaseDuration   time.Duration
	MaxArchiveBytes int64 // compressed download
	MaxExtractBytes int64 // total bytes written to disk
	MaxEntries      int   // tar entries examined
	MaxFileBytes    int64 // per agent file
	PollInterval    time.Duration
	WorkDir         string
	RetentionDays   int // scans and resolved findings older than this are deleted; 0 uses the plan's history_days
}

// Load reads the configuration from the environment.
func Load() (*Config, error) { return LoadFrom(os.Getenv) }

// LoadFrom reads the configuration using getenv, so tests can supply
// their own environment. Every problem is reported at once.
func LoadFrom(getenv func(string) string) (*Config, error) {
	l := loader{getenv: getenv}
	c := &Config{
		Env:                  l.str("AGENTGUARD_ENV", EnvDevelopment),
		DatabaseURL:          l.required("DATABASE_URL", "the PostgreSQL connection string, e.g. postgres://agentguard:agentguard@localhost:5432/agentguard?sslmode=disable"),
		HTTPAddr:             l.str("HTTP_ADDR", ":8080"),
		PublicURL:            strings.TrimRight(l.str("PUBLIC_URL", "http://localhost:3000"), "/"),
		LogLevel:             l.str("LOG_LEVEL", "info"),
		SessionTTL:           l.duration("SESSION_TTL", 7*24*time.Hour),
		DevLogin:             l.boolean("AGENTGUARD_DEV_LOGIN", false),
		TrustProxyHeaders:    l.boolean("TRUST_PROXY_HEADERS", false),
		BillingProvider:      l.str("BILLING_PROVIDER", "none"),
		BillingWebhookSecret: l.str("BILLING_WEBHOOK_SECRET", ""),
		EmailProvider:        l.str("EMAIL_PROVIDER", "none"),
	}
	c.APIPublicURL = strings.TrimRight(l.str("API_PUBLIC_URL", c.PublicURL), "/")

	switch c.Env {
	case EnvDevelopment, EnvTest, EnvProduction:
	default:
		l.fail("AGENTGUARD_ENV must be development, test or production, not %q", c.Env)
	}
	for _, u := range []struct{ name, value string }{{"PUBLIC_URL", c.PublicURL}, {"API_PUBLIC_URL", c.APIPublicURL}} {
		parsed, err := url.Parse(u.value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			l.fail("%s must be an absolute http(s) URL, not %q", u.name, u.value)
		} else if c.Env == EnvProduction && parsed.Scheme != "https" {
			l.fail("%s must use https in production", u.name)
		}
	}

	if key := l.required("ENCRYPTION_KEY", "32 random bytes, base64-encoded; generate one with: openssl rand -base64 32"); key != "" {
		decoded, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(decoded) != 32 {
			l.fail("ENCRYPTION_KEY must be 32 bytes, base64-encoded (openssl rand -base64 32)")
		}
		c.EncryptionKey = decoded
	}

	c.GitHub = l.github(c.Env)

	switch c.BillingProvider {
	case "none":
	case "mock":
		if c.Env == EnvProduction {
			l.fail("BILLING_PROVIDER=mock is for development and cannot be used in production")
		}
	default:
		l.fail("BILLING_PROVIDER must be none or mock; no live payment provider is integrated yet (see docs/billing-configuration.md)")
	}
	switch c.EmailProvider {
	case "none":
	case "log":
		if c.Env == EnvProduction {
			l.fail("EMAIL_PROVIDER=log is for development and cannot be used in production")
		}
	default:
		l.fail("EMAIL_PROVIDER must be none or log")
	}
	if c.DevLogin && c.Env == EnvProduction {
		l.fail("AGENTGUARD_DEV_LOGIN cannot be enabled in production")
	}
	if c.SessionTTL < time.Hour || c.SessionTTL > 30*24*time.Hour {
		l.fail("SESSION_TTL must be between 1h and 720h")
	}

	c.Worker = WorkerConfig{
		Concurrency:     l.integer("WORKER_CONCURRENCY", 2, 1, 32),
		ScanTimeout:     l.duration("SCAN_TIMEOUT", 2*time.Minute),
		LeaseDuration:   l.duration("SCAN_LEASE", 5*time.Minute),
		MaxArchiveBytes: int64(l.integer("SCAN_MAX_ARCHIVE_MB", 200, 1, 2048)) << 20,
		MaxExtractBytes: int64(l.integer("SCAN_MAX_EXTRACT_MB", 64, 1, 1024)) << 20,
		MaxEntries:      l.integer("SCAN_MAX_ENTRIES", 200000, 100, 2000000),
		MaxFileBytes:    int64(l.integer("SCAN_MAX_FILE_KB", 1024, 1, 16384)) << 10,
		PollInterval:    l.duration("WORKER_POLL_INTERVAL", 2*time.Second),
		WorkDir:         l.str("SCAN_WORK_DIR", os.TempDir()),
		RetentionDays:   l.integer("RETENTION_DAYS", 0, 0, 3650),
	}
	if c.Worker.LeaseDuration <= c.Worker.ScanTimeout {
		l.fail("SCAN_LEASE (%s) must be longer than SCAN_TIMEOUT (%s), or a slow scan could be run twice", c.Worker.LeaseDuration, c.Worker.ScanTimeout)
	}

	if err := l.err(); err != nil {
		return nil, err
	}
	return c, nil
}

// Production reports whether this is a production deployment.
func (c *Config) Production() bool { return c.Env == EnvProduction }

// SecureCookies reports whether cookies get the Secure attribute: always,
// except when the public URL is plain http on localhost in development.
func (c *Config) SecureCookies() bool { return strings.HasPrefix(c.PublicURL, "https://") }

func (l *loader) github(env string) GitHubConfig {
	g := GitHubConfig{
		AppSlug:       l.str("GITHUB_APP_SLUG", ""),
		ClientID:      l.str("GITHUB_CLIENT_ID", ""),
		ClientSecret:  l.str("GITHUB_CLIENT_SECRET", ""),
		WebhookSecret: l.str("GITHUB_WEBHOOK_SECRET", ""),
		WebURL:        strings.TrimRight(l.str("GITHUB_WEB_URL", "https://github.com"), "/"),
		APIURL:        strings.TrimRight(l.str("GITHUB_API_URL", "https://api.github.com"), "/"),
	}
	appID := l.str("GITHUB_APP_ID", "")
	key := l.str("GITHUB_APP_PRIVATE_KEY", "")
	if keyFile := l.str("GITHUB_APP_PRIVATE_KEY_FILE", ""); keyFile != "" && key == "" {
		data, err := os.ReadFile(keyFile)
		if err != nil {
			l.fail("GITHUB_APP_PRIVATE_KEY_FILE: %v", err)
		}
		key = string(data)
	}

	set := 0
	for _, v := range []string{appID, key, g.AppSlug, g.ClientID, g.ClientSecret, g.WebhookSecret} {
		if v != "" {
			set++
		}
	}
	if set == 0 {
		// Not configured. Sign-in and repository access are unavailable
		// and the API says so; nothing pretends to work.
		return g
	}
	if set < 6 {
		l.fail("the GitHub App is partly configured: set all of GITHUB_APP_ID, GITHUB_APP_SLUG, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, GITHUB_WEBHOOK_SECRET and GITHUB_APP_PRIVATE_KEY (or _FILE), or none of them (see docs/github-app-setup.md)")
		return g
	}
	id, err := strconv.ParseInt(appID, 10, 64)
	if err != nil || id <= 0 {
		l.fail("GITHUB_APP_ID must be the App's numeric ID")
	}
	g.AppID = id
	pk, err := parsePrivateKey(key)
	if err != nil {
		l.fail("GITHUB_APP_PRIVATE_KEY: %v", err)
	}
	g.PrivateKey = pk
	if len(g.WebhookSecret) < 16 {
		l.fail("GITHUB_WEBHOOK_SECRET must be at least 16 characters")
	}
	for _, u := range []struct{ name, value string }{{"GITHUB_WEB_URL", g.WebURL}, {"GITHUB_API_URL", g.APIURL}} {
		parsed, err := url.Parse(u.value)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
			l.fail("%s must be an absolute URL", u.name)
		} else if parsed.Scheme == "http" && env == EnvProduction {
			l.fail("%s must use https in production", u.name)
		}
	}
	g.Configured = true
	return g
}

// parsePrivateKey accepts a PEM key, with literal "\n" sequences allowed
// so the key fits in a single-line environment variable.
func parsePrivateKey(text string) (*rsa.PrivateKey, error) {
	text = strings.ReplaceAll(text, `\n`, "\n")
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("not a PEM-encoded private key")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("cannot parse the private key (want the RSA key GitHub generates)")
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the private key is not an RSA key")
	}
	return k, nil
}

type loader struct {
	getenv func(string) string
	errs   []string
}

func (l *loader) fail(format string, args ...any) {
	l.errs = append(l.errs, fmt.Sprintf(format, args...))
}

func (l *loader) err() error {
	if len(l.errs) == 0 {
		return nil
	}
	return fmt.Errorf("invalid configuration:\n  - %s", strings.Join(l.errs, "\n  - "))
}

func (l *loader) str(name, def string) string {
	if v := strings.TrimSpace(l.getenv(name)); v != "" {
		return v
	}
	return def
}

func (l *loader) required(name, hint string) string {
	v := strings.TrimSpace(l.getenv(name))
	if v == "" {
		l.fail("%s is required: %s", name, hint)
	}
	return v
}

func (l *loader) boolean(name string, def bool) bool {
	v := l.getenv(name)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.fail("%s must be true or false, not %q", name, v)
	}
	return b
}

func (l *loader) integer(name string, def, min, max int) int {
	v := l.getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		l.fail("%s must be an integer from %d to %d, not %q", name, min, max, v)
		return def
	}
	return n
}

func (l *loader) duration(name string, def time.Duration) time.Duration {
	v := l.getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		l.fail("%s must be a positive duration such as 90s or 2h, not %q", name, v)
		return def
	}
	return d
}
