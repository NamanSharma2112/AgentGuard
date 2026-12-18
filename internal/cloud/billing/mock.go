package billing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/secretbox"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

// MockProvider is a development-only provider. Checkout returns a URL to
// the API's mock checkout page, which posts a signed webhook to itself,
// exercising the same webhook path a real provider would use. It is
// refused in production by configuration validation, and every response
// that involves it is labeled as a mock.
type MockProvider struct {
	// Secret signs mock webhooks (BILLING_WEBHOOK_SECRET, or derived).
	Secret string
	// APIURL is the public API origin, for the mock checkout page.
	APIURL string
}

// Name implements Provider.
func (m *MockProvider) Name() string { return "mock" }

// Live implements Provider: the mock never moves money.
func (m *MockProvider) Live() bool { return false }

// StartCheckout implements Provider.
func (m *MockProvider) StartCheckout(_ context.Context, orgID string, plan *store.Plan, returnURL string) (string, error) {
	q := url.Values{}
	q.Set("org", orgID)
	q.Set("plan", plan.ID)
	q.Set("return", returnURL)
	q.Set("sig", m.sign(orgID+"|"+plan.ID+"|"+returnURL))
	return m.APIURL + "/api/v1/billing/mock/checkout?" + q.Encode(), nil
}

// PortalURL implements Provider.
func (m *MockProvider) PortalURL(_ context.Context, sub *store.Subscription, returnURL string) (string, error) {
	return returnURL, nil
}

// VerifyCheckout checks a mock checkout link's signature.
func (m *MockProvider) VerifyCheckout(orgID, planID, returnURL, sig string) bool {
	return hmac.Equal([]byte(sig), []byte(m.sign(orgID+"|"+planID+"|"+returnURL)))
}

func (m *MockProvider) sign(s string) string {
	h := hmac.New(sha256.New, []byte(m.Secret))
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

// SignWebhook signs a mock webhook body.
func (m *MockProvider) SignWebhook(body []byte) string { return m.sign(string(body)) }

// ParseWebhook implements Provider.
func (m *MockProvider) ParseWebhook(body []byte, headers map[string]string) (*Event, error) {
	if !hmac.Equal([]byte(headers["x-mock-signature"]), []byte(m.sign(string(body)))) {
		return nil, ErrInvalidSignature
	}
	var ev Event
	if err := json.Unmarshal(body, &ev); err != nil || ev.ID == "" {
		return nil, ErrInvalidSignature
	}
	return &ev, nil
}

// MockActivation builds the event a successful mock checkout produces.
func MockActivation(orgID, planID string) *Event {
	now := time.Now().UTC()
	return &Event{
		ID:                     "mock_evt_" + secretbox.RandomToken(9),
		Type:                   "subscription.activated",
		OrgID:                  orgID,
		PlanID:                 planID,
		ProviderCustomerID:     "mock_cus_" + orgID[:8],
		ProviderSubscriptionID: "mock_sub_" + orgID[:8],
		PeriodStart:            now,
		PeriodEnd:              now.AddDate(0, 1, 0),
	}
}
