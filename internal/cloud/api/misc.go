package api

import (
	"context"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cli"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/authz"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/billing"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/notifications"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
	"github.com/NamanSharma2112/AgentGuard/internal/rules"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
)

// GET /healthz: the process is up.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	return nil
}

// GET /readyz: the database answers.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Store.Pool.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unavailable", "database": "unreachable"})
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
	return nil
}

// GET /api/v1/meta: what this deployment supports, so the web app can
// tell the truth about unconfigured integrations.
func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) error {
	billingLive := s.Billing != nil && s.Billing.Live()
	provider := "none"
	if s.Billing != nil {
		provider = s.Billing.Name()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"environment":       s.Cfg.Env,
		"github_configured": s.GitHub.Configured(),
		"github_app_slug":   s.GitHub.AppSlug(),
		"dev_login":         s.Cfg.DevLogin && !s.Cfg.Production(),
		"billing_provider":  provider,
		"billing_live":      billingLive,
		"email_provider":    s.Cfg.EmailProvider,
		"scanner_version":   cli.Version(),
	})
	return nil
}

// GET /api/v1/rules: the scanner's rule catalog.
func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) error {
	out := []map[string]any{}
	for _, rl := range append(scanner.FileRules(), rules.Builtin()...) {
		out = append(out, map[string]any{
			"id": rl.ID, "title": rl.Title, "category": rl.Category, "severity": strings.ToLower(rl.Severity.String()),
			"confidence": strings.ToLower(rl.Confidence.String()), "description": rl.Description, "remediation": rl.Remediation,
		})
	}
	slices.SortFunc(out, func(a, b map[string]any) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// GET /api/v1/plans
func (s *Server) handlePlans(w http.ResponseWriter, r *http.Request) error {
	plans, err := s.Store.ListPlans(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": plans})
	return nil
}

// GET /api/v1/orgs/{org}/audit-log?action=
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	if err := s.Entitlements.Require(r.Context(), o.Org.ID, billing.FeatureAuditLog); err != nil {
		return err
	}
	f := store.AuditFilter{Action: r.URL.Query().Get("action"), Page: page(r)}
	if len(f.Action) > 60 || strings.ContainsAny(f.Action, "%_\\") {
		return invalid("action", "Invalid action filter.")
	}
	items, total, err := s.Store.ListAudit(r.Context(), o.Org.ID, f)
	if err != nil {
		return err
	}
	list(w, items, total, f.Page)
	return nil
}

// GET /api/v1/orgs/{org}/notifications
func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	items, unread, err := s.Store.ListNotifications(r.Context(), o.Org.ID, o.User.ID, 50)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "unread": unread})
	return nil
}

// POST /api/v1/orgs/{org}/notifications/read {"id": optional}
func (s *Server) handleMarkRead(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	var body struct {
		ID string `json:"id"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	if body.ID != "" && !uuidLike(body.ID) {
		return errNotFound
	}
	if err := s.Store.MarkNotificationsRead(r.Context(), o.Org.ID, o.User.ID, body.ID); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

// GET /api/v1/orgs/{org}/notification-preferences
func (s *Server) handleGetPrefs(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	p, err := s.Store.GetNotificationPrefs(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	emailOK, _ := s.Entitlements.Has(r.Context(), o.Org.ID, billing.FeatureEmailNotifications)
	writeJSON(w, http.StatusOK, map[string]any{
		"preferences": p, "kinds": notifications.AllKinds,
		"email_available": emailOK && s.Cfg.EmailProvider != "none", "email_provider": s.Cfg.EmailProvider,
		"can_edit": authz.Allowed(o.Role, authz.ManageNotifications),
	})
	return nil
}

// PUT /api/v1/orgs/{org}/notification-preferences
func (s *Server) handlePutPrefs(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	var p store.NotificationPrefs
	if err := decode(r, &p); err != nil {
		return err
	}
	for _, k := range p.Kinds {
		if !slices.Contains(notifications.AllKinds, k) {
			return invalid("kinds", "Unknown notification kind %q.", k)
		}
	}
	if len(p.EmailRecipients) > 20 {
		return invalid("email_recipients", "At most 20 recipients.")
	}
	for _, e := range p.EmailRecipients {
		at := strings.Index(e, "@")
		if len(e) > 254 || at < 1 || at == len(e)-1 || strings.ContainsAny(e, " \r\n<>,;\"") {
			return invalid("email_recipients", "%q is not a valid email address.", e)
		}
	}
	if p.EmailEnabled {
		if err := s.Entitlements.Require(r.Context(), o.Org.ID, billing.FeatureEmailNotifications); err != nil {
			return err
		}
	}
	err := s.Store.InTx(r.Context(), func(tx *store.Store) error {
		if err := tx.SaveNotificationPrefs(r.Context(), o.Org.ID, p); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, o, "notifications.updated", "organization", o.Org.ID,
			map[string]any{"in_app": p.InAppEnabled, "email": p.EmailEnabled, "recipients": len(p.EmailRecipients), "kinds": p.Kinds})
	})
	if err != nil {
		return err
	}
	return s.handleGetPrefs(w, r, o)
}

// ---- billing ----

// GET /api/v1/orgs/{org}/billing
func (s *Server) handleBilling(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	plan, sub, err := s.Entitlements.Current(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	usage, err := s.Entitlements.GetUsage(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	plans, err := s.Store.ListPlans(r.Context())
	if err != nil {
		return err
	}
	provider, live := "none", false
	if s.Billing != nil {
		provider, live = s.Billing.Name(), s.Billing.Live()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"plan": plan, "subscription": sub, "usage": usage, "plans": plans,
		"provider": provider, "live": live, "can_manage": authz.Allowed(o.Role, authz.ManageBilling),
	})
	return nil
}

// POST /api/v1/orgs/{org}/billing/checkout {"plan_id"}
func (s *Server) handleCheckout(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	if s.Billing == nil {
		return billing.ErrNoProvider
	}
	var body struct {
		PlanID string `json:"plan_id"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	plan, err := s.Store.GetPlan(r.Context(), body.PlanID)
	if err != nil || plan.PriceCents == 0 {
		return invalid("plan_id", "Choose a paid plan.")
	}
	ret := s.Cfg.PublicURL + "/orgs/" + url.PathEscape(o.Org.Slug) + "/billing"
	link, err := s.Billing.StartCheckout(r.Context(), o.Org.ID, plan, ret)
	if err != nil {
		return err
	}
	_ = s.audit(r.Context(), s.Store, o, "billing.checkout_started", "subscription", o.Org.ID, map[string]any{"plan": plan.ID, "provider": s.Billing.Name()})
	writeJSON(w, http.StatusOK, map[string]any{"url": link, "live": s.Billing.Live()})
	return nil
}

// POST /api/v1/orgs/{org}/billing/portal
func (s *Server) handlePortal(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	if s.Billing == nil {
		return billing.ErrNoProvider
	}
	sub, err := s.Store.GetSubscription(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	link, err := s.Billing.PortalURL(r.Context(), sub, s.Cfg.PublicURL+"/orgs/"+url.PathEscape(o.Org.Slug)+"/billing")
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": link})
	return nil
}

// POST /api/v1/webhooks/billing/{provider}: verified, idempotent
// subscription updates.
func (s *Server) handleBillingWebhook(w http.ResponseWriter, r *http.Request) error {
	if s.Billing == nil || r.PathValue("provider") != s.Billing.Name() {
		return errNotFound
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil {
		return err
	}
	if len(body) > 1<<20 {
		return errorf(http.StatusRequestEntityTooLarge, "too_large", "Payload too large.")
	}
	headers := map[string]string{}
	for k := range r.Header {
		headers[strings.ToLower(k)] = r.Header.Get(k)
	}
	ev, err := s.Billing.ParseWebhook(body, headers)
	if err != nil {
		return errorf(http.StatusUnauthorized, "invalid_signature", "Invalid signature.")
	}
	return s.applyBillingEvent(r.Context(), w, ev)
}

func (s *Server) applyBillingEvent(ctx context.Context, w http.ResponseWriter, ev *billing.Event) error {
	duplicate := false
	err := s.Store.InTx(ctx, func(tx *store.Store) error {
		fresh, err := tx.RecordWebhookDelivery(ctx, "billing:"+s.Billing.Name(), ev.ID, ev.Type)
		if err != nil {
			return err
		}
		if !fresh {
			duplicate = true
			return nil
		}
		before := ""
		if ev.OrgID != "" {
			if sub, err := tx.GetSubscription(ctx, ev.OrgID); err == nil {
				before = sub.PlanID
			}
		}
		orgID, err := billing.Apply(ctx, tx, s.Billing.Name(), ev)
		if err != nil {
			return errorf(http.StatusUnprocessableEntity, "invalid_event", "%s", err.Error())
		}
		return tx.AppendAudit(ctx, orgID, nil, "billing", "billing.subscription_changed", "subscription", orgID,
			map[string]any{"event": ev.Type, "plan": ev.PlanID, "previous_plan": before, "provider": s.Billing.Name()})
	})
	if err != nil {
		return err
	}
	status := "processed"
	if duplicate {
		status = "duplicate"
	}
	if w != nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": status})
	}
	return nil
}

var mockCheckoutPage = template.Must(template.New("c").Parse(`<!doctype html><html><head><meta charset="utf-8"><title>Mock checkout</title>
<style>body{font:15px system-ui;max-width:520px;margin:60px auto;color:#111}.warn{background:#fff4d6;border:1px solid #e0b84a;padding:12px;border-radius:6px}button{font:inherit;padding:8px 16px}</style></head>
<body><p class="warn"><strong>Development mock.</strong> No payment provider is configured and no money moves. Confirming sends a signed mock webhook through the same code path a real provider would use.</p>
<h1>Subscribe to {{.Plan}}</h1>
<form method="post"><input type="hidden" name="org" value="{{.Org}}"><input type="hidden" name="plan" value="{{.Plan}}"><input type="hidden" name="return" value="{{.Return}}"><input type="hidden" name="sig" value="{{.Sig}}">
<button type="submit">Confirm mock subscription</button> <a href="{{.Return}}">Cancel</a></form></body></html>`))

// GET/POST /api/v1/billing/mock/checkout: development-only checkout.
func (s *Server) handleMockCheckout(w http.ResponseWriter, r *http.Request) error {
	mock, ok := s.Billing.(*billing.MockProvider)
	if !ok || s.Cfg.Production() {
		return errNotFound
	}
	if err := r.ParseForm(); err != nil {
		return errorf(http.StatusBadRequest, "invalid_form", "Invalid form.")
	}
	org, plan, ret, sig := r.Form.Get("org"), r.Form.Get("plan"), r.Form.Get("return"), r.Form.Get("sig")
	if !mock.VerifyCheckout(org, plan, ret, sig) || !strings.HasPrefix(ret, s.Cfg.PublicURL+"/") {
		return errorf(http.StatusBadRequest, "invalid_checkout", "Invalid or tampered checkout link.")
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
		return mockCheckoutPage.Execute(w, map[string]string{"Org": org, "Plan": plan, "Return": ret, "Sig": sig})
	}
	if err := s.applyBillingEvent(r.Context(), nil, billing.MockActivation(org, plan)); err != nil {
		var apiErr *Error
		if errors.As(err, &apiErr) {
			return apiErr
		}
		return err
	}
	http.Redirect(w, r, ret+"?checkout=success", http.StatusSeeOther)
	return nil
}
