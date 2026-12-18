# Billing configuration

**Status: no live payment provider is integrated.** With the default
`BILLING_PROVIDER=none`, organizations stay on the plan they have (new ones
start on Free), the dashboard says that purchases are unavailable, and the
checkout endpoints return `503 billing_not_configured`. Nothing appears to
work that doesn't.

## Plans

Plans live in the `plans` table (seeded by `migrations/0001_init.sql`):

| Plan | Price | Repos | Scans / month | Members | History | Features |
|------|-------|-------|---------------|---------|---------|----------|
| Free | $0 | 3 | 50 | 3 | 14 days | — |
| Team | $49 / month | 25 | 2,000 | 25 | 90 days | automatic scans, policies, audit log |
| Business | $199 / month | 200 | 20,000 | 200 | 365 days | + custom rules, email notifications |

These are placeholders to adjust before launch. Limits are enforced by
`internal/cloud/billing.Entitlements` regardless of provider.

## The mock provider (development only)

`BILLING_PROVIDER=mock` adds a simulated checkout page. Completing it sends
a signed webhook to `/api/v1/webhooks/billing/mock`, which goes through the
same idempotent path a real provider would. The API refuses to start with
the mock provider in production, and the dashboard labels it **Mock
billing**.

## Adding a real provider

Implement `billing.Provider` (`internal/cloud/billing/billing.go`):

- `StartCheckout` returns the provider's hosted checkout URL.
- `PortalURL` returns the customer portal URL.
- `ParseWebhook` verifies the provider's signature and maps events to
  `billing.Event` (activated, renewed, canceled, payment failed).
- `Live` reports whether live (not test) credentials are configured.

Then register it in `cmd/agentguard-cloud-api/main.go` and add its settings
to the config validation. Use the provider's hosted checkout so card data
never touches AgentGuard.

## Choosing a provider

Which provider you can use depends on where your business is registered and
whom you sell to. Confirm with the provider and your accountant; the notes
below are a starting point, checked in December 2026:

- **Stripe** – the most common choice for SaaS subscriptions. For businesses
  registered in India, new Stripe accounts are
  [invite-only](https://support.stripe.com/questions/stripe-accounts-are-invite-only-in-india).
- **Razorpay** – Indian payment gateway with subscriptions; accepting
  international cards needs approval for your account.
- **A merchant of record** (for example Paddle or Lemon Squeezy) – sells on
  your behalf and handles sales tax/VAT/GST in buyers' countries; higher fees,
  less tax work. Check that they accept sellers from your country.

No provider is chosen in this repository. Provide credentials through your
secret manager only, never in source or chat.
