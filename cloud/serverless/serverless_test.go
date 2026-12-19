package serverless

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestSmokeAgainstPostgres(t *testing.T) {
	if os.Getenv("SERVERLESS_TEST_DATABASE_URL") == "" {
		t.Skip()
	}
	t.Setenv("DATABASE_URL", os.Getenv("SERVERLESS_TEST_DATABASE_URL"))
	t.Setenv("AGENTGUARD_ENV", "production")
	t.Setenv("PUBLIC_URL", "https://agentguard-web.example.app")
	for _, p := range []string{"/healthz", "/readyz", "/api/v1/auth/me"} {
		rec := httptest.NewRecorder()
		API(rec, httptest.NewRequest("GET", p, nil))
		t.Logf("%s -> %d %s", p, rec.Code, strings.TrimSpace(rec.Body.String())[:min(200, len(strings.TrimSpace(rec.Body.String())))])
	}
	rec := httptest.NewRecorder()
	Setup(rec, httptest.NewRequest("GET", "/api/setup", nil))
	t.Logf("setup -> %d %d bytes has form=%v", rec.Code, rec.Body.Len(), strings.Contains(rec.Body.String(), "settings/apps/new"))
	rec = httptest.NewRecorder()
	Setup(rec, httptest.NewRequest("GET", "/api/setup?code=x&state=wrong", nil))
	t.Logf("bad state -> %d", rec.Code)
	rec = httptest.NewRecorder()
	Worker(rec, httptest.NewRequest("GET", "/api/worker", nil), 0)
	t.Logf("worker -> %d %s", rec.Code, rec.Body.String())
	_ = http.StatusOK
}
