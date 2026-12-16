package config

import (
	"strings"
	"testing"
	"unicode"
)

// FuzzParse checks that no input makes Parse panic, and that errors never
// carry raw control characters to the terminal.
func FuzzParse(f *testing.F) {
	f.Add([]byte("version: 1\n"))
	f.Add([]byte("version: 1\nrules:\n  - {id: C1, name: n, severity: low, confidence: low, pattern: '(?i)a.b'}\n"))
	f.Add([]byte("version: 1\nscan: {max_file_size: 10, excluded_directories: [a, b]}\n"))
	f.Add([]byte("a: &x [*x]\n"))
	f.Add([]byte("version: 1\nrules: [{id: \"\\e[2J\", name: \"\\u202e\"}]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse("c.yaml", data)
		if err != nil {
			if strings.IndexFunc(err.Error(), func(r rune) bool { return unicode.IsControl(r) && r != '\n' }) >= 0 {
				t.Errorf("error contains a control character: %q", err.Error())
			}
			return
		}
		if cfg.MaxFileSize < 1 || cfg.MaxFileSize > MaxFileSizeLimit || len(cfg.CustomRules) > MaxCustomRules {
			t.Errorf("accepted configuration breaks a limit: %+v", cfg)
		}
	})
}
