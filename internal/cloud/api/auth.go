package api

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/secretbox"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

const oauthCookie = "ag_oauth"

// oauthState is sealed into the state parameter. Its nonce is also kept
// in an HttpOnly cookie, so a state value is only accepted in the browser
// that started the sign-in (login CSRF protection).
type oauthState struct {
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	ReturnTo string `json:"r"`
}

func (s *Server) redirectURI() string { return s.Cfg.APIPublicURL + "/api/v1/auth/github/callback" }

// safeReturn accepts only same-site relative paths.
func safeReturn(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.ContainsAny(p, "\r\n") || len(p) > 300 {
		return "/orgs"
	}
	return p
}

// GET /api/v1/auth/github/login: start the GitHub authorization flow.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) error {
	if !s.GitHub.Configured() {
		http.Redirect(w, r, s.Cfg.PublicURL+"/login?error=github_not_configured", http.StatusFound)
		return nil
	}
	st := oauthState{
		Nonce:    secretbox.RandomToken(16),
		Verifier: secretbox.RandomToken(48),
		ReturnTo: safeReturn(r.URL.Query().Get("return_to")),
	}
	state, err := s.Box.SealToken("oauth", st, 10*time.Minute)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: oauthCookie, Value: st.Nonce, Path: "/api/v1/auth/github", MaxAge: 600,
		HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
	sum := sha256.Sum256([]byte(st.Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	http.Redirect(w, r, s.GitHub.AuthorizeURL(state, challenge, s.redirectURI()), http.StatusFound)
	return nil
}

// GET /api/v1/auth/github/callback: finish sign-in.
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) error {
	fail := func(code string) error {
		http.Redirect(w, r, s.Cfg.PublicURL+"/login?error="+url.QueryEscape(code), http.StatusFound)
		return nil
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		return fail("access_denied")
	}
	var st oauthState
	if err := s.Box.OpenToken("oauth", q.Get("state"), &st); err != nil {
		return fail("invalid_state")
	}
	c, err := r.Cookie(oauthCookie)
	if err != nil || c.Value != st.Nonce {
		return fail("invalid_state")
	}
	http.SetCookie(w, &http.Cookie{Name: oauthCookie, Value: "", Path: "/api/v1/auth/github", MaxAge: -1, HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode})

	code := q.Get("code")
	if code == "" || len(code) > 200 {
		return fail("missing_code")
	}
	tok, err := s.GitHub.ExchangeCode(r.Context(), code, st.Verifier, s.redirectURI())
	if err != nil {
		s.Log.Warn("github code exchange failed", "request_id", requestID(r), "error", err)
		return fail("exchange_failed")
	}
	gu, err := s.GitHub.CurrentUser(r.Context(), tok.Token)
	if err != nil {
		s.Log.Warn("github user lookup failed", "request_id", requestID(r), "error", err)
		return fail("github_error")
	}
	sess, err := s.signIn(w, r, gu.ID, gu.Login, gu.Name, gu.AvatarURL)
	if err != nil {
		return err
	}
	// Keep the user token, encrypted and bound to this session, only to
	// confirm installation access during the App setup flow.
	enc := s.Box.Seal([]byte(tok.Token), []byte("session:"+sess.ID))
	if err := s.Store.SetSessionGitHubToken(r.Context(), sess.ID, enc, tok.Expires); err != nil {
		return err
	}
	http.Redirect(w, r, s.Cfg.PublicURL+st.ReturnTo, http.StatusFound)
	return nil
}

// signIn creates the user (if new) and a session, sets the cookie and
// audits the sign-in in each of the user's organizations.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request, githubID int64, login, name, avatar string) (*store.Session, error) {
	ctx := r.Context()
	u, err := s.Store.UpsertUser(ctx, githubID, login, name, avatar)
	if err != nil {
		return nil, err
	}
	token := secretbox.RandomToken(32)
	sess, err := s.Store.CreateSession(ctx, secretbox.Hash(token), u.ID, time.Now().Add(s.Cfg.SessionTTL), r.UserAgent(), s.clientIP(r))
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", MaxAge: int(30 * 24 * time.Hour / time.Second),
		HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
	orgs, err := s.Store.ListOrganizationsForUser(ctx, u.ID)
	if err == nil {
		for _, o := range orgs {
			_ = s.Store.AppendAudit(ctx, o.ID, &u.ID, u.Login, "auth.sign_in", "user", u.ID, map[string]any{"ip": s.clientIP(r)})
		}
	}
	return sess, nil
}

var devLoginPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$`)

// POST /api/v1/auth/dev-login: development-only sign-in without GitHub.
// Refused unless AGENTGUARD_DEV_LOGIN is set, which configuration
// validation forbids in production. Dev users get negative GitHub IDs
// so they can never collide with real accounts.
func (s *Server) handleDevLogin(w http.ResponseWriter, r *http.Request) error {
	if !s.Cfg.DevLogin || s.Cfg.Production() {
		return errNotFound
	}
	var body struct {
		Login string `json:"login"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	login := strings.ToLower(strings.TrimSpace(body.Login))
	if !devLoginPattern.MatchString(login) {
		return invalid("login", "Use 1-39 lowercase letters, digits or hyphens.")
	}
	h := sha256.Sum256([]byte(login))
	id := -int64(uint32(h[0])<<24|uint32(h[1])<<16|uint32(h[2])<<8|uint32(h[3])) - 1
	if _, err := s.signIn(w, r, id, login, login+" (dev)", ""); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

// GET /api/v1/auth/session: the current user, CSRF token and memberships.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, a *Auth) error {
	orgs, err := s.Store.ListOrganizationsForUser(r.Context(), a.User.ID)
	if err != nil {
		return err
	}
	invites, err := s.Store.InvitationsForLogin(r.Context(), a.User.Login)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":               a.User,
		"csrf_token":         s.csrfToken(a.Session.ID),
		"expires_at":         a.Session.ExpiresAt,
		"organizations":      orgs,
		"invitations":        invites,
		"github_token_valid": a.Session.GitHubTokenEnc != nil && (a.Session.GitHubTokenExpiresAt == nil || a.Session.GitHubTokenExpiresAt.After(time.Now())),
	})
	return nil
}

// POST /api/v1/auth/logout: end the session.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, a *Auth) error {
	if err := s.Store.DeleteSession(r.Context(), a.Session.ID); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

// sessionGitHubToken decrypts the session's GitHub user token.
func (s *Server) sessionGitHubToken(a *Auth) (string, error) {
	if a.Session.GitHubTokenEnc == nil {
		return "", errors.New("no GitHub token in session")
	}
	if a.Session.GitHubTokenExpiresAt != nil && a.Session.GitHubTokenExpiresAt.Before(time.Now()) {
		return "", errors.New("GitHub token expired")
	}
	plain, err := s.Box.Open(a.Session.GitHubTokenEnc, []byte("session:"+a.Session.ID))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
