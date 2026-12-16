package discovery

import (
	"path/filepath"
	"testing"
)

func TestIsAgentFile(t *testing.T) {
	tests := []struct {
		name string
		path string // written with forward slashes; converted to OS form below
		want bool
	}{
		// Exact file names, anywhere in the tree.
		{"agents at root", "AGENTS.md", true},
		{"claude at root", "CLAUDE.md", true},
		{"skill nested", "skills/deploy/SKILL.md", true},
		{"mcp config", ".mcp.json", true},
		{"copilot instructions", ".github/copilot-instructions.md", true},
		{"lowercase name", "agents.md", true},
		{"mixed case name", "Claude.MD", true},

		// Cursor rules: .mdc inside a .cursor/rules directory.
		{"cursor rule", ".cursor/rules/style.mdc", true},
		{"cursor rule in subfolder", ".cursor/rules/frontend/react.mdc", true},
		{"cursor rule in nested package", "packages/web/.cursor/rules/style.mdc", true},
		{"cursor rule mixed case", ".Cursor/Rules/Style.MDC", true},
		{"cursor rule wrong extension", ".cursor/rules/style.md", false},
		{"mdc outside rules dir", ".cursor/style.mdc", false},
		{"mdc in lookalike dir", "my.cursor/rules/style.mdc", false},

		// Claude rules: .md inside a .claude/rules directory.
		{"claude rule", ".claude/rules/testing.md", true},
		{"claude rule nested package", "svc/.claude/rules/testing.md", true},
		{"claude rule wrong extension", ".claude/rules/testing.mdc", false},
		{"md outside claude rules", ".claude/notes.md", false},

		// Things that must not match.
		{"readme", "README.md", false},
		{"name as prefix", "AGENTS.md.bak", false},
		{"name as suffix", "MY_AGENTS.md", false},
		{"mcp without dot", "mcp.json", false},
		{"empty path", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := isAgentFile(filepath.FromSlash(tc.path))
			if got != tc.want {
				t.Errorf("isAgentFile(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}
