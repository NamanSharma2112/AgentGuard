package discovery

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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
		{"claude skill deep", ".claude/skills/review/checks/SKILL.md", true},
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

		// Other agents' instruction files.
		{"gemini at root", "GEMINI.md", true},
		{"gemini nested", "pkg/gemini.md", true},
		{"cursor legacy rules", ".cursorrules", true},
		{"windsurf legacy rules", ".windsurfrules", true},
		{"windsurf rule", ".windsurf/rules/style.md", true},
		{"windsurf rule wrong extension", ".windsurf/rules/style.txt", false},
		{"cline rules file", ".clinerules", true},
		{"cline rules folder", ".clinerules/coding.md", true},
		{"cline rules folder text", ".clinerules/sub/notes.txt", true},
		{"cline rules folder other", ".clinerules/image.png", false},
		{"copilot instructions file", ".github/instructions/go.instructions.md", true},
		{"copilot prompt file", ".github/prompts/release.prompt.md", true},
		{"copilot chat mode", ".github/chatmodes/review.chatmode.md", true},
		{"copilot custom agent", ".github/agents/planner.agent.md", true},
		{"prompt file outside .github", "docs/release.prompt.md", false},
		{"claude command", ".claude/commands/deploy.md", true},
		{"claude namespaced command", ".claude/commands/frontend/component.md", true},
		{"claude subagent", ".claude/agents/reviewer.md", true},

		// Agent configuration in JSON.
		{"vscode mcp", ".vscode/mcp.json", true},
		{"cursor mcp", ".cursor/mcp.json", true},
		{"cursor mcp mixed case", ".Cursor/MCP.json", true},
		{"gemini settings", ".gemini/settings.json", true},
		{"claude settings", ".claude/settings.json", true},
		{"claude local settings", ".claude/settings.local.json", true},
		{"claude settings nested package", "svc/.claude/settings.json", true},
		{"vscode settings", ".vscode/settings.json", false},
		{"mcp json elsewhere", "config/mcp.json", false},
		{"settings elsewhere", "settings.json", false},
		{"claude settings too deep", ".claude/backup/settings.json", false},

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

// discoverFiles returns only the files, for tests about file matching.
func discoverFiles(root string) ([]string, error) {
	r, err := Discover(root, Options{})
	if err != nil {
		return nil, err
	}
	return r.Files, nil
}

func TestDiscoverFilesNonexistentRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "does-not-exist")

	files, err := discoverFiles(root)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("discoverFiles(%q) error = %v, want an error wrapping fs.ErrNotExist", root, err)
	}
	if files != nil {
		t.Errorf("discoverFiles(%q) files = %v, want nil on error", root, files)
	}
}

func TestDiscoverFilesRootIsFile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "AGENTS.md")
	if err := os.WriteFile(root, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := discoverFiles(root); err == nil {
		t.Fatalf("discoverFiles(%q) error = nil, want an error for a non-directory root", root)
	}
}

func TestDiscoverFilesEmptyRoot(t *testing.T) {
	if _, err := discoverFiles(""); err == nil {
		t.Fatal(`discoverFiles("") error = nil, want an error`)
	}
}

func TestResolveRootFollowsSymlinkedRoot(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not supported here: %v", err)
	}

	got, err := resolveRoot(link)
	if err != nil {
		t.Fatalf("resolveRoot(%q) error = %v", link, err)
	}
	// The target may itself sit under a symlink (e.g. /var -> /private/var on
	// macOS), so compare against its fully resolved form.
	want, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("resolveRoot(%q) = %q, want %q", link, got, want)
	}
}

// writeTree creates each file under root. Paths use forward slashes.
func writeTree(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		path := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// assertFiles fails the test unless got equals want. want uses forward slashes.
func assertFiles(t *testing.T, got []string, want ...string) {
	t.Helper()
	for i := range want {
		want[i] = filepath.FromSlash(want[i])
	}
	if !slices.Equal(got, want) {
		t.Errorf("discoverFiles() = %q, want %q", got, want)
	}
}

func TestDiscoverFiles(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  []string
	}{
		{"agents at root", []string{"AGENTS.md"}, []string{"AGENTS.md"}},
		{"claude at root", []string{"CLAUDE.md"}, []string{"CLAUDE.md"}},
		{"nested skill", []string{"skills/deploy/SKILL.md"}, []string{"skills/deploy/SKILL.md"}},
		{"claude skill", []string{".claude/skills/review/SKILL.md", ".claude/skills/review/notes.md"}, []string{".claude/skills/review/SKILL.md"}},
		{"cursor rule", []string{".cursor/rules/style.mdc"}, []string{".cursor/rules/style.mdc"}},
		{"claude rule", []string{".claude/rules/testing.md"}, []string{".claude/rules/testing.md"}},
		{"copilot instructions", []string{".github/copilot-instructions.md"}, []string{".github/copilot-instructions.md"}},
		{"mcp config", []string{".mcp.json"}, []string{".mcp.json"}},
		{"ignores readme", []string{"README.md", "docs/guide.md"}, nil},
		{"skips node_modules", []string{"AGENTS.md", "node_modules/pkg/AGENTS.md"}, []string{"AGENTS.md"}},
		{"skips nested node_modules", []string{"web/node_modules/pkg/CLAUDE.md"}, nil},
		{"skips .git", []string{".git/AGENTS.md"}, nil},
		{"skips vendor", []string{"vendor/lib/SKILL.md"}, nil},
		{"exclusion is case-sensitive", []string{"Vendor/SKILL.md"}, []string{"Vendor/SKILL.md"}},
		{"directory named like agent file", []string{"AGENTS.md/notes.txt"}, nil},
		{
			"nested structure",
			[]string{"a/b/c/d/AGENTS.md", "a/b/CLAUDE.md", "a/.cursor/rules/x.mdc", "a/b/c/README.md"},
			[]string{"a/.cursor/rules/x.mdc", "a/b/CLAUDE.md", "a/b/c/d/AGENTS.md"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, tc.files...)

			got, err := discoverFiles(root)
			if err != nil {
				t.Fatalf("discoverFiles() error = %v", err)
			}
			assertFiles(t, got, tc.want...)
		})
	}
}

// WalkDir visits "core" before "core.mdc" (lexical order within a directory),
// but as full paths ".cursor/rules/core.mdc" sorts first because '.' < '/'.
func TestDiscoverFilesReturnsSortedPaths(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root,
		".cursor/rules/core/x.mdc",
		".cursor/rules/core.mdc",
		"z/AGENTS.md",
		"AGENTS.md",
	)

	got, err := discoverFiles(root)
	if err != nil {
		t.Fatalf("discoverFiles() error = %v", err)
	}
	assertFiles(t, got,
		".cursor/rules/core.mdc",
		".cursor/rules/core/x.mdc",
		"AGENTS.md",
		"z/AGENTS.md",
	)
}

func TestDiscoverFilesIsDeterministic(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "b/CLAUDE.md", "a/AGENTS.md", ".mcp.json", "c/.claude/rules/x.md")

	first, err := discoverFiles(root)
	if err != nil {
		t.Fatalf("discoverFiles() error = %v", err)
	}
	for i := 0; i < 5; i++ {
		again, err := discoverFiles(root)
		if err != nil {
			t.Fatalf("discoverFiles() error = %v", err)
		}
		if !slices.Equal(first, again) {
			t.Fatalf("run %d = %q, first run = %q", i+2, again, first)
		}
	}
}

func TestDiscoverFilesRootNamedLikeExcludedDir(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vendor")
	writeTree(t, root, "AGENTS.md")

	got, err := discoverFiles(root)
	if err != nil {
		t.Fatalf("discoverFiles() error = %v", err)
	}
	assertFiles(t, got, "AGENTS.md")
}

// Matching must use paths relative to root, or a root that happens to live
// under a rules directory would make every .md file look like a rule.
func TestDiscoverFilesMatchesRelativeToRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".claude", "rules", "project")
	writeTree(t, root, "README.md")

	got, err := discoverFiles(root)
	if err != nil {
		t.Fatalf("discoverFiles() error = %v", err)
	}
	assertFiles(t, got)
}

func TestDiscoverFilesDoesNotFollowSymlinks(t *testing.T) {
	outside := t.TempDir()
	writeTree(t, outside, "AGENTS.md")

	root := t.TempDir()
	links := map[string]string{
		"linked-dir": outside,                             // directory outside the repo
		"CLAUDE.md":  filepath.Join(outside, "AGENTS.md"), // file outside the repo
		"loop":       ".",                                 // would recurse forever if followed
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symlinks not supported here: %v", err)
		}
	}

	got, err := discoverFiles(root)
	if err != nil {
		t.Fatalf("discoverFiles() error = %v", err)
	}
	assertFiles(t, got)
}

func TestDiscoverReportsAgentLinks(t *testing.T) {
	outside := t.TempDir()
	writeTree(t, outside, "AGENTS.md", "rules/x.mdc")

	root := t.TempDir()
	writeTree(t, root, "AGENTS.md", ".claude/rules/real.md", "docs/readme.md")
	links := map[string]string{
		"CLAUDE.md":                filepath.Join(outside, "AGENTS.md"),
		".cursor/rules":            filepath.Join(outside, "rules"),
		".claude/rules/shared.md":  filepath.Join(outside, "AGENTS.md"),
		".github":                  outside,
		".vscode":                  outside,
		".windsurf/rules":          filepath.Join(outside, "rules"),
		".clinerules":              filepath.Join(outside, "rules"),
		"pkg/.github/prompts":      outside,
		"pkg/.github/workflows":    outside, // not where agents look
		"pkg/.vscode/launch.json":  outside, // not where agents look
		"docs/latest":              outside, // not where agents look
		"node_modules/x/CLAUDE.md": outside, // excluded directory
	}
	for name, target := range links {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symlinks not supported here: %v", err)
		}
	}

	got, err := Discover(root, Options{})
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	assertFiles(t, got.Files, ".claude/rules/real.md", "AGENTS.md")
	assertFiles(t, got.Links, ".claude/rules/shared.md", ".clinerules", ".cursor/rules", ".github", ".vscode",
		".windsurf/rules", "CLAUDE.md", "pkg/.github/prompts")

	want, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != want {
		t.Errorf("Root = %q, want %q", got.Root, want)
	}
}

func TestDiscoverExcludedDirs(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "AGENTS.md", "vendor/AGENTS.md", "build/CLAUDE.md", "pkg/Build/CLAUDE.md")

	tests := []struct {
		name     string
		excluded []string
		want     []string
	}{
		{"defaults", nil, []string{"AGENTS.md", "build/CLAUDE.md", "pkg/Build/CLAUDE.md"}},
		{"none", []string{}, []string{"AGENTS.md", "build/CLAUDE.md", "pkg/Build/CLAUDE.md", "vendor/AGENTS.md"}},
		{"custom, case-sensitive", []string{"build"}, []string{"AGENTS.md", "pkg/Build/CLAUDE.md", "vendor/AGENTS.md"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Discover(root, Options{ExcludedDirs: tc.excluded})
			if err != nil {
				t.Fatal(err)
			}
			assertFiles(t, got.Files, tc.want...)
		})
	}
}

func TestDiscoverFilesUnreadableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root Unix user for permission bits to apply")
	}
	root := t.TempDir()
	writeTree(t, root, "AGENTS.md", "locked/CLAUDE.md")
	locked := filepath.Join(root, "locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) }) // let t.TempDir remove it

	files, err := discoverFiles(root)
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("discoverFiles() error = %v, want an error wrapping fs.ErrPermission", err)
	}
	if files != nil {
		t.Errorf("discoverFiles() files = %q, want nil on error", files)
	}
}
