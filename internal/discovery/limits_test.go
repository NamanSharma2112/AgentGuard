package discovery

import (
	"context"
	"errors"
	"strconv"
	"testing"
)

// The default exclusions must never hide the folders agents read from.
func TestDefaultExclusionsKeepAgentFolders(t *testing.T) {
	for _, dir := range DefaultExcludedDirs() {
		for _, agent := range append(AgentFolders(), "skills", "rules", "commands", "agents", "instructions", "prompts") {
			if dir == agent {
				t.Errorf("DefaultExcludedDirs contains %q", dir)
			}
		}
	}
}

func TestDefaultExclusionsSkipCachesButNotBuildOutput(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root,
		".venv/lib/AGENTS.md", "__pycache__/CLAUDE.md", ".next/server/AGENTS.md", ".gradle/AGENTS.md",
		// Often committed, so scanned unless excluded explicitly.
		"dist/AGENTS.md", "build/CLAUDE.md", "target/AGENTS.md",
		".claude/skills/x/SKILL.md")
	got, err := Discover(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertFiles(t, got.Files, ".claude/skills/x/SKILL.md", "build/CLAUDE.md", "dist/AGENTS.md", "target/AGENTS.md")
}

func TestMaxFiles(t *testing.T) {
	root := t.TempDir()
	for i := range 5 {
		writeTree(t, root, "d"+strconv.Itoa(i)+"/AGENTS.md")
	}
	writeTree(t, root, "README.md", "src/main.go") // other files do not count

	if got, err := Discover(root, Options{MaxFiles: 5}); err != nil || len(got.Files) != 5 {
		t.Fatalf("MaxFiles 5 with 5 files: %v files, err %v", got, err)
	}
	_, err := Discover(root, Options{MaxFiles: 4})
	if !errors.Is(err, ErrTooManyFiles) {
		t.Fatalf("MaxFiles 4 with 5 files: err = %v, want ErrTooManyFiles", err)
	}
	if got, err := Discover(root, Options{MaxFiles: -1}); err != nil || len(got.Files) != 5 {
		t.Fatalf("no limit: %v, %v", got, err)
	}
}

func TestCanceledContextStopsTheWalk(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "AGENTS.md")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := Discover(root, Options{Context: ctx})
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("Discover with a canceled context = %v, %v; want context.Canceled and no result", got, err)
	}
}
