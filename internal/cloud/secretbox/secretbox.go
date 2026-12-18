// Package secretbox encrypts small secrets (GitHub user tokens, signed
// state values) with AES-256-GCM, and derives purpose-specific keys from
// the single ENCRYPTION_KEY so one key is never used for two jobs.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// Box encrypts and authenticates data.
type Box struct {
	aead cipher.AEAD
	mac  []byte
}

// New derives the encryption and MAC keys from master (32 bytes).
func New(master []byte) (*Box, error) {
	if len(master) != 32 {
		return nil, errors.New("secretbox: key must be 32 bytes")
	}
	block, err := aes.NewCipher(Derive(master, "encryption"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead, mac: Derive(master, "mac")}, nil
}

// Derive returns a 32-byte key for purpose (HMAC-SHA256 of the purpose).
func Derive(master []byte, purpose string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("agentguard-cloud/" + purpose))
	return m.Sum(nil)
}

// Seal encrypts plaintext. additional binds the ciphertext to a context
// (for example a session ID), so it cannot be moved to another row.
func (b *Box) Seal(plaintext, additional []byte) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("secretbox: no randomness: " + err.Error())
	}
	return b.aead.Seal(nonce, nonce, plaintext, additional)
}

// Open decrypts a value produced by Seal with the same additional data.
func (b *Box) Open(sealed, additional []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("secretbox: ciphertext too short")
	}
	return b.aead.Open(nil, sealed[:n], sealed[n:], additional)
}

// MAC returns an HMAC of data under a purpose-specific key.
func (b *Box) MAC(purpose string, data []byte) []byte {
	m := hmac.New(sha256.New, Derive(b.mac, purpose))
	m.Write(data)
	return m.Sum(nil)
}

// envelope is a sealed, expiring value used for OAuth and installation
// state.
type envelope struct {
	Purpose string          `json:"p"`
	Expires int64           `json:"e"`
	Data    json.RawMessage `json:"d"`
}

// SealToken encrypts v as a URL-safe token valid for ttl and only for
// purpose.
func (b *Box) SealToken(purpose string, v any, ttl time.Duration) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	env, err := json.Marshal(envelope{Purpose: purpose, Expires: time.Now().Add(ttl).Unix(), Data: data})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b.Seal(env, []byte(purpose))), nil
}

// ErrInvalidToken is returned for a token that is malformed, tampered
// with, for another purpose or expired.
var ErrInvalidToken = errors.New("invalid or expired token")

// OpenToken decrypts a token from SealToken into v.
func (b *Box) OpenToken(purpose, token string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(token) > 4096 {
		return ErrInvalidToken
	}
	plain, err := b.Open(raw, []byte(purpose))
	if err != nil {
		return ErrInvalidToken
	}
	var env envelope
	if err := json.Unmarshal(plain, &env); err != nil || env.Purpose != purpose || time.Now().Unix() > env.Expires {
		return ErrInvalidToken
	}
	if err := json.Unmarshal(env.Data, v); err != nil {
		return ErrInvalidToken
	}
	return nil
}

// RandomToken returns n random bytes, base64url-encoded.
func RandomToken(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic("secretbox: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

// Hash returns the SHA-256 of s, for storing lookup tokens.
func Hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}
