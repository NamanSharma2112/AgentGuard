package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The Action must run git to list a pull request's changes, so unlike the
// agentguard command it may import os/exec, but only in internal/gitdiff,
// which runs git with fixed arguments. Nothing may use the network itself
// or load code: git fetches the base commit, and the scanner and reporters
// stay as unable to run programs as in the command line.
var forbidden = map[string]string{
	"net":      "opens network connections",
	"net/http": "makes HTTP requests",
	"net/rpc":  "makes network calls",
	"net/smtp": "sends email",
	"plugin":   "loads code at run time",
}

const execAllowedIn = "github.com/NamanSharma2112/AgentGuard/internal/gitdiff"

func TestBinaryRunsOnlyGitAndCannotUseTheNetwork(t *testing.T) {
	gocmd, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not available")
	}
	out, err := exec.Command(gocmd, "list", "-deps",
		"-f", "{{.ImportPath}}{{range .Imports}} {{.}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 10 {
		t.Fatalf("go list returned too few packages: %q", lines)
	}
	usesGitdiff := false
	for _, line := range lines {
		fields := strings.Fields(line)
		pkg, imports := fields[0], fields[1:]
		if why, bad := forbidden[pkg]; bad {
			t.Errorf("the binary depends on %s, which %s", pkg, why)
		}
		usesGitdiff = usesGitdiff || pkg == execAllowedIn
		for _, imp := range imports {
			// Packages outside this module (the standard library, the YAML
			// parser) are covered by the forbidden list above.
			if imp == "os/exec" && strings.HasPrefix(pkg, "github.com/NamanSharma2112/AgentGuard") && pkg != execAllowedIn {
				t.Errorf("%s imports os/exec; only %s may run programs", pkg, execAllowedIn)
			}
		}
	}
	if !usesGitdiff {
		t.Errorf("the binary does not use %s; the test is checking the wrong thing", execAllowedIn)
	}
}
