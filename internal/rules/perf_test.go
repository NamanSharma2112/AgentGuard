package rules

import (
	"strings"
	"testing"
	"time"
)

// Rules run on attacker-controlled files. Each of these inputs is the worst
// case for at least one rule; a 1 MiB file must still be scanned quickly.
func TestBuiltinRulesHandleHostileInputQuickly(t *testing.T) {
	const size = 1 << 20
	inputs := map[string]string{
		"bidi marks without RTL text": strings.Repeat("a\u200e", size/4),
		"one huge zero-width run":     strings.Repeat("\u200b", size/3),
		"alternating zero-width":      strings.Repeat("a\u200b", size/4),
		"variation selectors":         strings.Repeat("a\ufe0f", size/4),
		"tag characters":              strings.Repeat("\U000E0041", size/4),
		"one long mixed-script word":  strings.Repeat("aа", size/3),
		"many open comments":          strings.Repeat("<!--", size/4),
		"many hidden tags":            strings.Repeat("<b hidden>", size/10),
		"no newlines plain text":      strings.Repeat("ignore ", size/7),
	}
	for name, text := range inputs {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			Run(Builtin(), "AGENTS.md", []byte(text))
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("scanning took %v, want under 5s", elapsed)
			}
		})
	}
}
