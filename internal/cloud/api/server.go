// Package api is AgentGuard Cloud's HTTP API (/api/v1). Handlers parse
// and validate input, check authorization, and call the store and
// services; business rules live in those packages, not here.
package api

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/authz"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/billing"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/config"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/scans"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/secretbox"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

// Server holds the API's dependencies.
type Server struct {
	Cfg          *config.Config
	Store        *store.Store
	GitHub       *github.Client
	Box          *secretbox.Box
	Entitlements *billing.Entitlements
	Scans        *scans.Service
	Billing      billing.Provider // nil when no provider is configured
	Log          *slog.Logger

	limiter *rateLimiter
}

// New builds a server.
func New(cfg *config.Config, st *store.Store, gh *github.Client, log *slog.Logger) (*Server, error) {
	box, err := secretbox.New(cfg.EncryptionKey)
	if err != nil {
		return nil, err
	}
	ent := &billing.Entitlements{Store: st}
	s := &Server{
		Cfg: cfg, Store: st, GitHub: gh, Box: box, Entitlements: ent, Log: log,
		Scans:   &scans.Service{Store: st, Entitlements: ent},
		limiter: newRateLimiter(),
	}
	if cfg.BillingProvider == "mock" {
		secret := cfg.BillingWebhookSecret
		if secret == "" {
			secret = base64.RawURLEncoding.EncodeToString(secretbox.Derive(cfg.EncryptionKey, "mock-billing"))
		}
		s.Billing = &billing.MockProvider{Secret: secret, APIURL: cfg.APIPublicURL}
	}
	return s, nil
}

// Handler returns the HTTP handler with all middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	var h http.Handler = mux
	h = s.limit(h)
	h = securityHeaders(h)
	h = s.recoverer(h)
	h = s.logRequests(h)
	return h
}

// Error is the JSON error body: {"error": {"code", "message", "details"}}.
type Error struct {
	Status  int            `json:"-"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Message }

func errorf(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

var (
	errUnauthenticated = errorf(http.StatusUnauthorized, "unauthenticated", "Sign in to continue.")
	errNotFound        = errorf(http.StatusNotFound, "not_found", "Not found.")
	errForbidden       = errorf(http.StatusForbidden, "forbidden", "Your role in this organization does not allow this action.")
	errCSRF            = errorf(http.StatusForbidden, "csrf_failed", "The request is missing a valid CSRF token. Reload the page and try again.")
)

// writeJSON writes v as JSON. encoding/json escapes <, > and & so text
// from scanned files cannot form markup even if mis-rendered as HTML.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

// fail converts err to an API error response. Unexpected errors are
// logged with the request ID and reported generically: internal details
// and stack traces never reach the client.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var apiErr *Error
	var limitErr *billing.LimitError
	var featErr *billing.FeatureError
	switch {
	case errors.As(err, &apiErr):
	case errors.Is(err, store.ErrNotFound):
		apiErr = errNotFound
	case errors.Is(err, store.ErrConflict):
		apiErr = errorf(http.StatusConflict, "conflict", "That already exists.")
	case errors.As(err, &limitErr):
		apiErr = &Error{Status: http.StatusPaymentRequired, Code: "plan_limit", Message: sentence(limitErr.Error()),
			Details: map[string]any{"limit": limitErr.Limit, "max": limitErr.Max, "current": limitErr.Current, "plan": limitErr.PlanID}}
	case errors.As(err, &featErr):
		apiErr = &Error{Status: http.StatusPaymentRequired, Code: "plan_feature", Message: featErr.Error(),
			Details: map[string]any{"feature": featErr.Feature, "plan": featErr.PlanID}}
	case errors.Is(err, github.ErrNotConfigured):
		apiErr = errorf(http.StatusServiceUnavailable, "github_not_configured", "%s", err.Error())
	case errors.Is(err, billing.ErrNoProvider):
		apiErr = errorf(http.StatusServiceUnavailable, "billing_not_configured", "%s", err.Error())
	case errors.Is(err, scans.ErrNotScannable):
		apiErr = errorf(http.StatusConflict, "not_scannable", "%s", err.Error())
	default:
		s.Log.Error("request failed", "request_id", requestID(r), "method", r.Method, "path", r.URL.Path, "error", err)
		apiErr = errorf(http.StatusInternalServerError, "internal", "Something went wrong. Reference: %s", requestID(r))
	}
	writeJSON(w, apiErr.Status, map[string]any{"error": apiErr})
}

// decode reads a JSON body into v, rejecting unknown fields, trailing
// data and bodies over 1 MiB.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errorf(http.StatusBadRequest, "invalid_json", "Invalid request body: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	if dec.More() {
		return errorf(http.StatusBadRequest, "invalid_json", "Invalid request body: unexpected data after the JSON object")
	}
	return nil
}

func invalid(field, format string, args ...any) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Message: fmt.Sprintf(format, args...),
		Details: map[string]any{"field": field}}
}

// page parses limit and offset.
func page(r *http.Request) store.Page {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	return store.Page{Limit: limit, Offset: offset}
}

// list writes a paginated list.
func list[T any](w http.ResponseWriter, items []T, total int, p store.Page) {
	if p.Limit <= 0 || p.Limit > 100 {
		p.Limit = 50
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": p.Limit, "offset": max(p.Offset, 0)})
}

// csv splits a comma-separated query parameter, keeping only allowed values.
func csv(r *http.Request, name string, allowed ...string) ([]string, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return nil, nil
	}
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	var out []string
	for _, v := range strings.Split(raw, ",") {
		v = strings.TrimSpace(strings.ToLower(v))
		if !ok[v] {
			return nil, invalid(name, "%s: %q is not one of %s", name, v, strings.Join(allowed, ", "))
		}
		out = append(out, v)
	}
	return out, nil
}

// uuidLike checks an ID parameter so malformed IDs answer 404 instead of
// a database error.
func uuidLike(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

func pathID(r *http.Request, name string) (string, error) {
	id := r.PathValue(name)
	if !uuidLike(id) {
		return "", errNotFound
	}
	return strings.ToLower(id), nil
}

// ---- middleware ----

type ctxKey int

const (
	keyRequestID ctxKey = iota
	keyAuth
)

func requestID(r *http.Request) string {
	if v, ok := r.Context().Value(keyRequestID).(string); ok {
		return v
	}
	return ""
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := secretbox.RandomToken(9)
		w.Header().Set("X-Request-ID", id)
		r = r.WithContext(context.WithValue(r.Context(), keyRequestID, id))
		sw := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		next.ServeHTTP(sw, r)
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			return
		}
		// Only the path is logged: query strings can carry OAuth codes
		// and state values.
		s.Log.Info("request", "request_id", id, "method", r.Method, "path", r.URL.Path, "status", sw.status,
			"duration_ms", time.Since(start).Milliseconds())
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.Log.Error("panic", "request_id", requestID(r), "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				s.fail(w, r, errors.New("panic"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'unsafe-inline'")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustProxyHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			return strings.TrimSpace(first)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// rateLimiter is a per-key token bucket. It is in-memory, so limits are
// per API instance; put a shared limiter in front for multi-instance
// deployments (see docs/deployment.md).
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	last    time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: map[string]*bucket{}, last: time.Now()}
}

func (l *rateLimiter) allow(key string, perMinute float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.last) > 5*time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.at) > 5*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.last = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: perMinute, at: now}
		l.buckets[key] = b
	}
	b.tokens = min(perMinute, b.tokens+now.Sub(b.at).Minutes()*perMinute)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Server) limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		perMinute, key := 600.0, "ip:"+ip
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/auth/"), strings.HasPrefix(r.URL.Path, "/api/v1/github/setup"):
			perMinute, key = 30, "auth:"+ip
		case strings.HasPrefix(r.URL.Path, "/api/v1/webhooks/"):
			perMinute, key = 3000, "hook:"+ip
		}
		if !s.limiter.allow(key, perMinute) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": errorf(http.StatusTooManyRequests, "rate_limited", "Too many requests. Try again in a minute.")})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- authentication and organization context ----

const sessionCookie = "ag_session"

// Auth is the signed-in user and session for a request.
type Auth struct {
	User    *store.User
	Session *store.Session
}

func authFrom(r *http.Request) *Auth {
	a, _ := r.Context().Value(keyAuth).(*Auth)
	return a
}

func (s *Server) loadAuth(r *http.Request) (*Auth, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || len(c.Value) < 20 || len(c.Value) > 200 {
		return nil, errUnauthenticated
	}
	sess, err := s.Store.SessionByToken(r.Context(), secretbox.Hash(c.Value), s.Cfg.SessionTTL)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	u, err := s.Store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		return nil, err
	}
	return &Auth{User: u, Session: sess}, nil
}

// csrfToken derives the session's CSRF token; it is never stored.
func (s *Server) csrfToken(sessionID string) string {
	return base64.RawURLEncoding.EncodeToString(s.Box.MAC("csrf", []byte(sessionID)))
}

// checkCSRF protects state-changing requests: the X-CSRF-Token header
// must match the session's token, and a browser Origin header, when
// present, must be the web app's.
func (s *Server) checkCSRF(r *http.Request, a *Auth) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.Cfg.PublicURL && origin != s.Cfg.APIPublicURL {
		return errCSRF
	}
	got := r.Header.Get("X-CSRF-Token")
	if got == "" || !hmac.Equal([]byte(got), []byte(s.csrfToken(a.Session.ID))) {
		return errCSRF
	}
	return nil
}

type handlerFunc func(w http.ResponseWriter, r *http.Request) error

// user wraps a handler that needs a signed-in user.
func (s *Server) user(h func(w http.ResponseWriter, r *http.Request, a *Auth) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := s.loadAuth(r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if err := s.checkCSRF(r, a); err != nil {
			s.fail(w, r, err)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), keyAuth, a))
		if err := h(w, r, a); err != nil {
			s.fail(w, r, err)
		}
	}
}

// OrgCtx is a request in an organization the user belongs to.
type OrgCtx struct {
	*Auth
	Org  *store.Organization
	Role authz.Role
}

func (o *OrgCtx) actorID() *string { return &o.User.ID }

// audit appends an audit record for the acting user.
func (s *Server) audit(ctx context.Context, tx *store.Store, o *OrgCtx, action, resourceType, resourceID string, meta map[string]any) error {
	return tx.AppendAudit(ctx, o.Org.ID, o.actorID(), o.User.Login, action, resourceType, resourceID, meta)
}

// org wraps a handler scoped to the {org} path segment. Non-members get
// 404, exactly like a missing organization; members whose role does not
// allow action get 403.
func (s *Server) org(action authz.Action, h func(w http.ResponseWriter, r *http.Request, o *OrgCtx) error) http.HandlerFunc {
	return s.user(func(w http.ResponseWriter, r *http.Request, a *Auth) error {
		org, err := s.Store.OrganizationForMember(r.Context(), r.PathValue("org"), a.User.ID)
		if err != nil {
			return err
		}
		role, err := authz.ParseRole(org.Role)
		if err != nil {
			return err
		}
		if !authz.Allowed(role, action) {
			return errForbidden
		}
		return h(w, r, &OrgCtx{Auth: a, Org: org, Role: role})
	})
}

func (s *Server) public(h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			s.fail(w, r, err)
		}
	}
}

// sentence capitalizes a Go error string for display.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
