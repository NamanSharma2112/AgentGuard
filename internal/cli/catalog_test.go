package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/rules"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
)

var update = flag.Bool("update", false, "rewrite docs/rules.md from the rule definitions")

const catalogPath = "../../docs/rules.md"

// docs/rules.md is generated from the rules themselves, so the catalog
// cannot drift from the code. After changing a rule, run:
//
//	go test ./internal/cli -run TestRuleCatalog -update
func TestRuleCatalogIsCurrent(t *testing.T) {
	want := renderCatalog()
	if *update {
		if err := os.WriteFile(catalogPath, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(got), "\r\n", "\n") != want {
		t.Error("docs/rules.md is out of date; run: go test ./internal/cli -run TestRuleCatalog -update")
	}
}

var catalogGroups = []struct{ prefix, title string }{
	{"AG0", "File checks"},
	{"AG1", "Unicode and invisible characters"},
	{"AG2", "Hidden content"},
	{"AG3", "Encoded payloads"},
	{"AG4", "Prompt injection"},
	{"AG5", "Exfiltration and dangerous commands"},
	{"AG6", "MCP configuration"},
	{"AG7", "Agent settings"},
}

func renderCatalog() string {
	all := append(scanner.FileRules(), rules.Builtin()...)
	var b strings.Builder
	b.WriteString(`# Rule catalog

<!-- Generated from the rule definitions by internal/cli/catalog_test.go.
     Do not edit by hand; run: go test ./internal/cli -run TestRuleCatalog -update -->

AgentGuard has ` + fmt.Sprint(len(all)) + ` built-in rules. ` + "`agentguard rules list`" + ` prints the same
list, including any custom rules from ` + "`--config`" + `.

The severity and confidence below are each rule's defaults. A rule may change
them for a particular finding: for example, a prompt-injection phrase quoted
in a code block is lowered to medium severity and low confidence, and one
disguised with invisible or look-alike characters is raised to high
confidence. See [Severity and confidence](../README.md#severity-and-confidence).

"Applies to" is the kind of file the rule reads: **all** agent files,
**instructions** (Markdown and other text instruction files), **mcp** (MCP
server configuration: ` + "`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`" + ` and
` + "`.gemini/settings.json`" + `) or **settings** (Claude Code settings:
` + "`.claude/settings.json`" + ` and ` + "`.claude/settings.local.json`" + `).

| ID | Severity | Confidence | Title |
|----|----------|------------|-------|
`)
	for _, r := range all {
		fmt.Fprintf(&b, "| [%s](#%s) | %s | %s | %s |\n", r.ID, strings.ToLower(r.ID), r.Severity, r.Confidence, r.Title)
	}
	for _, g := range catalogGroups {
		fmt.Fprintf(&b, "\n## %s\n", g.title)
		for _, r := range all {
			if !strings.HasPrefix(r.ID, g.prefix) {
				continue
			}
			fmt.Fprintf(&b, "\n### %s\n\n**%s**\n\n", r.ID, r.Title)
			fmt.Fprintf(&b, "Severity %s, confidence %s, category `%s`, applies to %s.\n\n",
				r.Severity, r.Confidence, r.Category, strings.ReplaceAll(r.Target.String(), "+", " and "))
			fmt.Fprintf(&b, "%s\n\n", r.Description)
			fmt.Fprintf(&b, "Fix: %s\n", r.Remediation)
		}
	}
	return b.String()
}

func TestCatalogGroupsCoverEveryRule(t *testing.T) {
	for _, r := range append(scanner.FileRules(), rules.Builtin()...) {
		found := false
		for _, g := range catalogGroups {
			found = found || strings.HasPrefix(r.ID, g.prefix)
		}
		if !found {
			t.Errorf("rule %s is in no catalog group", r.ID)
		}
	}
}
