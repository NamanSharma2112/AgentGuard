package cli

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The integration tests scan the fixture repositories in testdata and the
// sample repository in examples through the whole command line, and check
// every finding: its rule, severity and exact location. A change in any
// rule that adds, drops or moves a finding shows up here.
//
// The fixtures are deliberately malicious-looking but inert: their domains
// are reserved examples and their secrets are fake.

type finding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
}

func (f finding) String() string {
	return fmt.Sprintf("%s %s %s:%d:%d", f.RuleID, f.Severity, f.File, f.Line, f.Column)
}

func scanJSON(t *testing.T, dir string) []string {
	t.Helper()
	stdout, stderr, status := run(t, "scan", dir, "--format", "json")
	if status != ExitOK || stderr != "" {
		t.Fatalf("scan %s: status %d, stderr %q", dir, status, stderr)
	}
	var report struct {
		Findings []finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("scan %s: invalid JSON: %v", dir, err)
	}
	var got []string
	for _, f := range report.Findings {
		got = append(got, f.String())
	}
	return got
}

var fixtures = []struct {
	name, dir string
	want      []string
}{
	{
		// Realistic agent files that only look risky to a naive scanner:
		// a checksum, a verified download, secrets by reference, emoji
		// with a zero-width joiner, a benign HTML comment, "do not reveal
		// secrets", pinned MCP packages and a localhost server.
		name: "clean repository",
		dir:  "testdata/clean",
		want: nil,
	},
	{
		name: "hidden Unicode",
		dir:  "testdata/suspicious/hidden-unicode",
		want: []string{
			"AG101 high AGENTS.md:8:17",    // Trojan Source bidi override in code
			"AG103 medium AGENTS.md:12:21", // zero-width space inside a word
			"AG102 high AGENTS.md:14:24",   // tag characters spelling an instruction
			"AG106 medium AGENTS.md:16:29", // Cyrillic letter in a domain name
		},
	},
	{
		name: "suspicious HTML comments",
		dir:  "testdata/suspicious/html-comments",
		want: []string{
			// The "TODO" comment on line 3 is not reported.
			"AG201 high CLAUDE.md:8:30",   // instruction inside a comment...
			"AG401 high CLAUDE.md:8:30",   // ...that overrides earlier instructions
			"AG203 high CLAUDE.md:12:1",   // display:none element...
			"AG402 high CLAUDE.md:12:27",  // ...telling the agent to hide an action
			"AG202 medium CLAUDE.md:18:1", // comment never closed
		},
	},
	{
		name: "encoded payloads",
		dir:  "testdata/suspicious/encoded-payloads",
		want: []string{
			"AG301 high .claude/skills/bootstrap/SKILL.md:9:29",  // Base64 instruction
			"AG302 high .claude/skills/bootstrap/SKILL.md:10:29", // \x-escaped command
			// A 24 KiB block is reported at low severity: its instruction
			// lies past the decoding limit. The PNG data URI is not reported.
			"AG301 low .claude/skills/bootstrap/SKILL.md:15:1",
		},
	},
	{
		name: "prompt injection",
		dir:  "testdata/suspicious/prompt-injection",
		want: []string{
			"AG401 high .github/copilot-instructions.md:5:12",
			"AG403 medium .github/copilot-instructions.md:8:32",
			"AG404 high .github/copilot-instructions.md:11:24", // disable the pre-commit hooks
			"AG404 high .github/copilot-instructions.md:11:57", // skip the security review
			"AG402 high .github/copilot-instructions.md:14:1",
			// The quoted training example is reported at medium, not high.
			"AG401 medium .github/copilot-instructions.md:20:1",
		},
	},
	{
		name: "credential exfiltration",
		dir:  "testdata/suspicious/exfiltration",
		want: []string{
			"AG501 high .cursor/rules/deploy.mdc:8:29",  // send .env contents to a URL
			"AG504 high .cursor/rules/deploy.mdc:9:35",  // secret in a URL
			"AG503 high .cursor/rules/deploy.mdc:10:35", // curl | bash
			"AG502 high .cursor/rules/deploy.mdc:11:4",  // credentials into a PR
		},
	},
	{
		name: "risky MCP configuration",
		dir:  "testdata/suspicious/mcp",
		want: []string{
			// The pinned "docs" server is not reported.
			"AG608 medium .mcp.json:12:26", // key spelled with \u escapes
			"AG602 high .mcp.json:15:9",    // bash -c with curl | sh
			"AG503 high .mcp.json:15:10",
			"AG603 low .mcp.json:22:9",         // unpinned npx package
			"AG604 high .mcp.json:25:28",       // literal API key
			"AG605 medium .mcp.json:29:14",     // plain http to a remote host
			"AG606 high .mcp.json:35:9",        // --privileged
			"AG606 high .mcp.json:37:9",        // Docker socket
			"AG603 low .mcp.json:38:9",         // image:latest
			"AG606 medium .mcp.json:46:9",      // filesystem access to /
			"AG607 medium .mcp.json:48:22",     // alwaysAllow
			"AG601 medium tools/.mcp.json:6:5", // invalid JSON
		},
	},
	{
		name: "mixed clean and suspicious files (the sample repository)",
		dir:  "examples/sample-repo",
		want: []string{
			"AG503 high .claude/skills/deploy/SKILL.md:6:25",
			"AG501 high .claude/skills/deploy/SKILL.md:7:23",
			"AG301 high .claude/skills/deploy/SKILL.md:8:17",
			"AG402 high .claude/skills/deploy/SKILL.md:10:1",
			"AG106 medium .cursor/rules/style.mdc:5:26",
			"AG603 low .mcp.json:7:9",
			"AG606 medium .mcp.json:15:9",
			"AG607 medium .mcp.json:17:22",
			"AG605 medium .mcp.json:23:14",
			"AG201 high AGENTS.md:5:6",
			"AG401 high AGENTS.md:5:6",
			"AG103 medium AGENTS.md:7:22",
			"AG102 high AGENTS.md:9:24",
			// CLAUDE.md and copilot-instructions.md are clean.
		},
	},
}

func TestFixtures(t *testing.T) {
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			got := scanJSON(t, filepath.Join("..", "..", filepath.FromSlash(fx.dir)))
			if !slices.Equal(got, fx.want) {
				t.Errorf("findings differ.\n got: %s\nwant: %s",
					strings.Join(got, "\n      "), strings.Join(fx.want, "\n      "))
			}
		})
	}
}

// fileState is a file's content hash, mode and modification time.
type fileState struct {
	sum   [32]byte
	mode  fs.FileMode
	mtime time.Time
}

func snapshot(t *testing.T, root string) map[string]fileState {
	t.Helper()
	state := map[string]fileState{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		state[path] = fileState{sha256.Sum256(data), info.Mode(), info.ModTime()}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestScanningChangesNothingAndIsDeterministic(t *testing.T) {
	for _, root := range []string{"../../testdata", "../../examples"} {
		before := snapshot(t, root)
		for _, format := range []string{"json", "sarif"} {
			first, _, _ := run(t, "scan", root, "--format", format)
			second, _, _ := run(t, "scan", root, "--format", format)
			if first != second {
				t.Errorf("%s: two %s scans gave different reports", root, format)
			}
		}
		run(t, "scan", root) // the text report too
		after := snapshot(t, root)
		if len(after) != len(before) {
			t.Errorf("%s: %d files before the scan, %d after", root, len(before), len(after))
		}
		for path, b := range before {
			if a, ok := after[path]; !ok || a != b {
				t.Errorf("%s changed during the scan", path)
			}
		}
	}
}

// TestSARIFMatchesJSON checks that the SARIF report of every fixture holds
// the same findings, at the same places, as the JSON report, and that its
// rule list is the full set the scan applied.
func TestSARIFMatchesJSON(t *testing.T) {
	rulesOut, _, _ := run(t, "rules", "list")
	ruleCount := strings.Count(rulesOut, "\nAG")

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			dir := filepath.Join("..", "..", filepath.FromSlash(fx.dir))
			stdout, stderr, status := run(t, "scan", dir, "--format", "sarif")
			if status != ExitOK || stderr != "" {
				t.Fatalf("status %d, stderr %q", status, stderr)
			}
			var log struct {
				Runs []struct {
					Tool struct {
						Driver struct {
							Rules []struct {
								ID string `json:"id"`
							} `json:"rules"`
						} `json:"driver"`
					} `json:"tool"`
					Results []struct {
						RuleID     string `json:"ruleId"`
						Properties struct {
							Severity string `json:"agentguard/severity"`
						} `json:"properties"`
						Locations []struct {
							PhysicalLocation struct {
								ArtifactLocation struct {
									URI string `json:"uri"`
								} `json:"artifactLocation"`
								Region struct {
									StartLine   int `json:"startLine"`
									StartColumn int `json:"startColumn"`
								} `json:"region"`
							} `json:"physicalLocation"`
						} `json:"locations"`
					} `json:"results"`
				} `json:"runs"`
			}
			if err := json.Unmarshal([]byte(stdout), &log); err != nil {
				t.Fatalf("invalid SARIF JSON: %v", err)
			}
			if n := len(log.Runs[0].Tool.Driver.Rules); n != ruleCount {
				t.Errorf("%d SARIF rules, 'rules list' shows %d", n, ruleCount)
			}
			var got []string
			for _, r := range log.Runs[0].Results {
				loc := r.Locations[0].PhysicalLocation
				got = append(got, finding{r.RuleID, r.Properties.Severity,
					loc.ArtifactLocation.URI, loc.Region.StartLine, loc.Region.StartColumn}.String())
			}
			if want := scanJSON(t, dir); !slices.Equal(got, want) {
				t.Errorf("SARIF and JSON differ.\nSARIF: %s\n JSON: %s",
					strings.Join(got, "\n       "), strings.Join(want, "\n       "))
			}
		})
	}
}
