package main

import (
	"os/exec"
	"strings"
	"testing"
)

// AgentGuard reads untrusted files. It must never run a program, open a
// network connection or load code, whatever those files say. This test
// enforces that structurally: no package the binary is built from, our own
// or a dependency, directly or indirectly, may import the packages that do
// those things. (net/url, which only parses URLs, is allowed.)
var forbidden = map[string]string{
	"os/exec":  "runs programs",
	"net":      "opens network connections",
	"net/http": "makes HTTP requests",
	"net/rpc":  "makes network calls",
	"net/smtp": "sends email",
	"plugin":   "loads code at run time",
}

func TestBinaryCannotExecuteOrUseTheNetwork(t *testing.T) {
	gocmd, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not available")
	}
	out, err := exec.Command(gocmd, "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 10 {
		t.Fatalf("go list returned too few packages: %q", deps)
	}
	for _, pkg := range deps {
		if why, bad := forbidden[pkg]; bad {
			t.Errorf("the binary depends on %s, which %s", pkg, why)
		}
	}
}
