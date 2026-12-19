// Package logging configures structured JSON logs for Cloud services.
// Callers must never pass secrets, tokens or file contents as log values;
// the attribute filter below is a last line of defence for common names.
package logging

import (
	"io"
	"log/slog"
	"strings"
)

var sensitive = []string{"token", "secret", "password", "authorization", "cookie", "private_key", "code_verifier"}

// New returns a JSON logger at level ("debug", "info", "warn", "error").
func New(w io.Writer, level string) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: lv,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			key := strings.ToLower(a.Key)
			for _, s := range sensitive {
				if strings.Contains(key, s) {
					return slog.String(a.Key, "[REDACTED]")
				}
			}
			return a
		},
	}))
}
