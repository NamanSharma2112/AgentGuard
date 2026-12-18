package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		"DATABASE_URL":   "postgres://localhost/agentguard",
		"ENCRYPTION_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	}
}

func TestMissingRequiredValues(t *testing.T) {
	_, err := LoadFrom(env(map[string]string{}))
	if err == nil {
		t.Fatal("no error without DATABASE_URL and ENCRYPTION_KEY")
	}
	for _, want := range []string{"DATABASE_URL is required", "ENCRYPTION_KEY is required", "openssl rand -base64 32"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestDefaultsWithoutGitHub(t *testing.T) {
	c, err := LoadFrom(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.GitHub.Configured || c.BillingProvider != "none" || c.DevLogin {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestProductionRefusesDevelopmentSwitches(t *testing.T) {
	m := base()
	m["AGENTGUARD_ENV"] = "production"
	m["PUBLIC_URL"] = "http://cloud.example.com"
	m["AGENTGUARD_DEV_LOGIN"] = "true"
	m["BILLING_PROVIDER"] = "mock"
	m["EMAIL_PROVIDER"] = "log"
	_, err := LoadFrom(env(m))
	if err == nil {
		t.Fatal("production accepted development settings")
	}
	for _, want := range []string{"PUBLIC_URL must use https", "AGENTGUARD_DEV_LOGIN", "BILLING_PROVIDER=mock", "EMAIL_PROVIDER=log"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestGitHubAllOrNothing(t *testing.T) {
	m := base()
	m["GITHUB_APP_ID"] = "1"
	_, err := LoadFrom(env(m))
	if err == nil || !strings.Contains(err.Error(), "partly configured") {
		t.Fatalf("partial GitHub config: %v", err)
	}

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	m["GITHUB_APP_SLUG"] = "agentguard"
	m["GITHUB_CLIENT_ID"] = "Iv1.x"
	m["GITHUB_CLIENT_SECRET"] = "secret"
	m["GITHUB_WEBHOOK_SECRET"] = "0123456789abcdef0123"
	m["GITHUB_APP_PRIVATE_KEY"] = strings.ReplaceAll(pemText, "\n", `\n`) // single-line form
	c, err := LoadFrom(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if !c.GitHub.Configured || c.GitHub.PrivateKey == nil {
		t.Fatal("GitHub not configured")
	}
	// Error messages must not echo the secrets.
	m["GITHUB_APP_ID"] = "not-a-number"
	_, err = LoadFrom(env(m))
	if err == nil || strings.Contains(err.Error(), "secret") && strings.Contains(err.Error(), m["GITHUB_CLIENT_SECRET"]+"\"") {
		t.Fatalf("unexpected: %v", err)
	}
}

func TestLeaseMustExceedTimeout(t *testing.T) {
	m := base()
	m["SCAN_TIMEOUT"] = "10m"
	m["SCAN_LEASE"] = "5m"
	if _, err := LoadFrom(env(m)); err == nil || !strings.Contains(err.Error(), "SCAN_LEASE") {
		t.Fatalf("lease shorter than timeout accepted: %v", err)
	}
}

func TestTrustProxyHeaders(t *testing.T) {
	c, err := LoadFrom(env(base()))
	if err != nil || c.TrustProxyHeaders {
		t.Fatalf("TrustProxyHeaders defaults to %v (err %v), want false", c.TrustProxyHeaders, err)
	}
	m := base()
	m["TRUST_PROXY_HEADERS"] = "true"
	if c, err = LoadFrom(env(m)); err != nil || !c.TrustProxyHeaders {
		t.Fatalf("TRUST_PROXY_HEADERS=true not applied (err %v)", err)
	}
}
