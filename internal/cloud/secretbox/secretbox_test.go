package secretbox

import (
	"bytes"
	"testing"
	"time"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed := b.Seal([]byte("ghu_token"), []byte("session:1"))
	if bytes.Contains(sealed, []byte("ghu_token")) {
		t.Fatal("plaintext visible in ciphertext")
	}
	if got, err := b.Open(sealed, []byte("session:1")); err != nil || string(got) != "ghu_token" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := b.Open(sealed, []byte("session:2")); err == nil {
		t.Fatal("ciphertext moved to another session decrypted")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.Open(sealed, []byte("session:1")); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
}

func TestTokens(t *testing.T) {
	b, _ := New(bytes.Repeat([]byte{1}, 32))
	tok, err := b.SealToken("oauth", map[string]string{"n": "x"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err := b.OpenToken("oauth", tok, &v); err != nil || v["n"] != "x" {
		t.Fatalf("OpenToken = %v, %v", v, err)
	}
	if err := b.OpenToken("install", tok, &v); err == nil {
		t.Fatal("token accepted for another purpose")
	}
	expired, _ := b.SealToken("oauth", 1, -time.Second)
	if err := b.OpenToken("oauth", expired, &v); err == nil {
		t.Fatal("expired token accepted")
	}
	other, _ := New(bytes.Repeat([]byte{2}, 32))
	if err := other.OpenToken("oauth", tok, &v); err == nil {
		t.Fatal("token accepted under another key")
	}
}
