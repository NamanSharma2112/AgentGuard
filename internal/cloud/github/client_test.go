package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/config"
)

func TestVerifySignature(t *testing.T) {
	body := []byte(`{"action":"created"}`)
	header := SignatureHeader("s3cret-s3cret-s3cret", body)
	if !VerifySignature("s3cret-s3cret-s3cret", body, header) {
		t.Fatal("valid signature rejected")
	}
	for _, h := range []string{"", "sha1=abc", "sha256=zz", strings.Replace(header, "a", "b", 1)} {
		if VerifySignature("s3cret-s3cret-s3cret", body, h) && h != header {
			t.Errorf("invalid signature %q accepted", h)
		}
	}
	if VerifySignature("", body, SignatureHeader("", body)) {
		t.Error("an empty secret must never verify")
	}
	if VerifySignature("s3cret-s3cret-s3cret", append(body, ' '), header) {
		t.Error("modified body accepted")
	}
}

func testClient(t *testing.T, h http.Handler) *Client {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(config.GitHubConfig{Configured: true, AppID: 1, PrivateKey: key, APIURL: srv.URL, WebURL: srv.URL})
}

func TestInstallationTokenIsCached(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ey") {
			t.Errorf("token request not authenticated with an App JWT")
		}
		w.WriteHeader(201)
		w.Write([]byte(`{"token":"ghs_x","expires_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`))
	}))
	for i := 0; i < 3; i++ {
		if tok, err := c.InstallationToken(context.Background(), 7); err != nil || tok != "ghs_x" {
			t.Fatalf("token = %q, %v", tok, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("minted %d tokens, want 1 (cached)", calls.Load())
	}
	c.ForgetInstallation(7)
	c.InstallationToken(context.Background(), 7)
	if calls.Load() != 2 {
		t.Fatal("forgotten token still cached")
	}
}

func TestRateLimitAndErrors(t *testing.T) {
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "access_tokens"):
			w.WriteHeader(201)
			w.Write([]byte(`{"token":"t","expires_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`))
		case strings.Contains(r.URL.Path, "/limited/"):
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", "0")
			w.WriteHeader(403)
		case strings.Contains(r.URL.Path, "/gone/"):
			w.WriteHeader(404)
		default:
			w.WriteHeader(502)
		}
	}))
	ctx := context.Background()
	_, err := c.BranchHead(ctx, 1, "o/limited", "main")
	var rl *RateLimitError
	if !errors.As(err, &rl) || !Retryable(err) {
		t.Fatalf("rate limit: %v", err)
	}
	if _, err := c.BranchHead(ctx, 1, "o/gone", "main"); !errors.Is(err, ErrNotFound) || Retryable(err) {
		t.Fatalf("404: %v", err)
	}
	if _, err := c.BranchHead(ctx, 1, "o/flaky", "main"); err == nil || !Retryable(err) {
		t.Fatalf("502: %v", err)
	}
	if _, err := c.BranchHead(ctx, 1, "../../evil", "main"); err == nil {
		t.Fatal("invalid repository name accepted")
	}
	if err := c.DownloadTarball(ctx, 1, "o/r", "main; rm -rf", nil, 10); err == nil {
		t.Fatal("non-SHA ref accepted")
	}
}

func TestUnconfigured(t *testing.T) {
	c := New(config.GitHubConfig{})
	if _, err := c.InstallationToken(context.Background(), 1); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("got %v", err)
	}
}
