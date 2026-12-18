package action

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// ghCommand is a workflow command as a GitHub runner would see it.
type ghCommand struct {
	name  string
	props map[string]string
	msg   string
}

// parseRunnerLog reads output the way a GitHub runner does: a line whose
// text, after leading white space, starts with "::" is a command, except
// between "::stop-commands::TOKEN" and "::TOKEN::". Values are unescaped as
// the runner does.
func parseRunnerLog(t *testing.T, out string) []ghCommand {
	t.Helper()
	unescape := strings.NewReplacer("%0D", "\r", "%0A", "\n", "%3A", ":", "%2C", ",", "%25", "%")
	var cmds []ghCommand
	stopToken := ""
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimLeft(line, " \t")
		if stopToken != "" {
			if l == "::"+stopToken+"::" {
				stopToken = ""
			}
			continue
		}
		if !strings.HasPrefix(l, "::") {
			continue
		}
		rest := l[2:]
		end := strings.Index(rest, "::")
		if end < 0 {
			continue
		}
		head, msg := rest[:end], rest[end+2:]
		c := ghCommand{props: map[string]string{}, msg: unescape.Replace(msg)}
		c.name, head, _ = strings.Cut(head, " ")
		if head != "" {
			for _, kv := range strings.Split(head, ",") {
				k, v, _ := strings.Cut(kv, "=")
				c.props[k] = unescape.Replace(v)
			}
		}
		if c.name == "stop-commands" {
			stopToken = msg
		}
		cmds = append(cmds, c)
	}
	if stopToken != "" {
		t.Errorf("commands were never resumed")
	}
	return cmds
}

func TestEscaping(t *testing.T) {
	for in, want := range map[string]string{
		"plain":           "plain",
		"50%":             "50%25",
		"%0A":             "%250A",
		"a\nb\r\nc":       "a%0Ab%0D%0Ac",
		"x::set-output":   "x::set-output",
		"a,b:c":           "a,b:c",
		"\n::error::boom": "%0A::error::boom",
	} {
		if got := escapeData(in); got != want {
			t.Errorf("escapeData(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"a,b:c":   "a%2Cb%3Ac",
		"x\ny":    "x%0Ay",
		"100%,::": "100%25%2C%3A%3A",
	} {
		if got := escapeProperty(in); got != want {
			t.Errorf("escapeProperty(%q) = %q, want %q", in, got, want)
		}
	}
}

// A file name or text crafted to look like workflow commands must reach
// the runner as one escaped annotation, never as a command of its own.
func TestHostileTextCannotInjectWorkflowCommands(t *testing.T) {
	const evil = "x\n::add-mask::secret\n::set-output name=result::pass\r\n%0A::error::fake\n::stop-commands::t"
	f := findings.Finding{
		RuleID: "AG401", Title: "Prompt injection " + evil, Detail: "detail " + evil,
		Remediation: "fix " + evil, Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh,
		File: "dir/AGENTS.md", Line: 3, Column: 1,
	}
	hostileName := f
	hostileName.File = "a\n::error::pwned/AGENTS.md"
	commaName := f
	commaName.File = "a,line=1:b/CLAUDE.md"

	var out bytes.Buffer
	n := writeAnnotations(&out, []findings.Finding{f, hostileName, commaName}, "")
	cmds := parseRunnerLog(t, out.String())
	if n != 3 || len(cmds) != 3 {
		t.Fatalf("got %d annotations, %d commands:\n%s", n, len(cmds), out.String())
	}
	for _, c := range cmds {
		if c.name != "error" {
			t.Errorf("command %q injected:\n%s", c.name, out.String())
		}
		for k := range c.props {
			if k != "file" && k != "line" && k != "col" && k != "title" {
				t.Errorf("property %q injected", k)
			}
		}
	}
	if got := cmds[0].props["title"]; !strings.HasPrefix(got, `AG401 [HIGH] Prompt injection x\n::add-mask::`) {
		t.Errorf("title %q", got)
	}
	if !strings.Contains(cmds[0].msg, "\n\nRemediation: fix x\\n::add-mask::") || strings.Count(cmds[0].msg, "\n") != 2 {
		t.Errorf("message %q lacks the remediation", cmds[0].msg)
	}
	// A name with a line break cannot be linked; it is named in the text.
	if _, ok := cmds[1].props["file"]; ok || !strings.HasPrefix(cmds[1].msg, `In a\n::error::pwned/AGENTS.md line 3: `) {
		t.Errorf("hostile file name: %+v", cmds[1])
	}
	// Commas and colons are escaped in the file property, not cut.
	if cmds[2].props["file"] != "a,line=1:b/CLAUDE.md" || cmds[2].props["line"] != "3" {
		t.Errorf("comma file name: %+v", cmds[2].props)
	}
}

func TestAnnotationLimits(t *testing.T) {
	var fs []findings.Finding
	for i := 0; i < 25; i++ {
		fs = append(fs, findings.Finding{RuleID: "AG401", Title: "t", Severity: findings.SeverityHigh,
			File: "AGENTS.md", Line: i + 1})
	}
	fs = append(fs,
		findings.Finding{RuleID: "AG999", Title: "crit", Severity: findings.SeverityCritical, File: "z/CLAUDE.md", Line: 1},
		findings.Finding{RuleID: "AG301", Title: "low", Severity: findings.SeverityLow, File: "a.md"},
		findings.Finding{RuleID: "AG201", Title: "med", Severity: findings.SeverityMedium, File: "b.md", Line: 2})
	var out bytes.Buffer
	if n := writeAnnotations(&out, fs, "sub"); n != 12 {
		t.Errorf("wrote %d annotations, want 12 (10 errors, 1 warning, 1 notice)", n)
	}
	cmds := parseRunnerLog(t, out.String())
	levels := map[string]int{}
	for _, c := range cmds {
		levels[c.name]++
	}
	if levels["error"] != 10 || levels["warning"] != 1 || levels["notice"] != 2 {
		t.Errorf("levels %v", levels)
	}
	// The critical finding comes first despite its file sorting last.
	if cmds[0].props["title"] != "AG999 [CRITICAL] crit" || cmds[0].props["file"] != "sub/z/CLAUDE.md" {
		t.Errorf("first annotation %+v", cmds[0])
	}
	last := cmds[len(cmds)-1]
	if last.name != "notice" || !strings.Contains(last.msg, "16 more finding(s)") {
		t.Errorf("last command %+v", last)
	}
	// A whole-file finding has a file but no line.
	for _, c := range cmds {
		if c.props["file"] == "sub/a.md" {
			if _, ok := c.props["line"]; ok {
				t.Errorf("whole-file finding has a line: %+v", c)
			}
		}
	}
}

// readOutputs parses a GITHUB_OUTPUT file as the runner does.
func readOutputs(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		if lines[i] == "" {
			continue
		}
		name, delim, ok := strings.Cut(lines[i], "<<")
		if !ok {
			k, v, _ := strings.Cut(lines[i], "=")
			out[k] = v
			continue
		}
		var val []string
		for i++; i < len(lines) && lines[i] != delim; i++ {
			val = append(val, lines[i])
		}
		out[name] = strings.Join(val, "\n")
	}
	return out
}

func (r *runner) runFull() (string, int) {
	r.t.Helper()
	var stdout, stderr bytes.Buffer
	status := Run(func(k string) string { return r.env[k] }, &stdout, &stderr)
	if stderr.Len() != 0 {
		r.t.Errorf("stderr is not empty: %q", stderr.String())
	}
	return stdout.String(), status
}

func (r *runner) withGitHubFiles() (outputs, summary string) {
	outputs = filepath.Join(r.temp, "output")
	summary = filepath.Join(r.temp, "summary.md")
	r.env["GITHUB_OUTPUT"], r.env["GITHUB_STEP_SUMMARY"] = outputs, summary
	return
}

func TestRunOutputsAndSummary(t *testing.T) {
	r, base := newRunner(t, map[string]string{"AGENTS.md": harmless, "old/CLAUDE.md": harmless})
	put(t, r.workspace, map[string]string{".claude/rules/x.md": suspicious})
	remove(t, r.workspace, "old/CLAUDE.md")
	commit(t, r.workspace)
	r.pullRequest(base, "octo/example")
	r.env[envScanMode] = "changed"
	outPath, sumPath := r.withGitHubFiles()

	log, status := r.runFull()
	if status != ExitFindings {
		t.Fatalf("status %d:\n%s", status, log)
	}
	got := readOutputs(t, outPath)
	want := map[string]string{
		"result": "fail", "exit-code": "1", "scan-mode": "changed",
		"files-discovered": "1", "files-scanned": "1", "changed-files": "1", "deleted-files": "1",
		"findings-critical": "0", "findings-medium": "0", "findings-low": "0", "findings-info": "0",
		"sarif-file": filepath.Join(r.temp, DefaultSARIFName),
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("output %s = %q, want %q", k, got[k], v)
		}
	}
	if got["findings-high"] == "0" || got["findings-total"] == "0" {
		t.Errorf("no high findings counted: %v", got)
	}

	sum, _ := os.ReadFile(sumPath)
	for _, want := range []string{"## AgentGuard scan", "failed: findings at or above high",
		"1 deleted file(s) not scanned", "AG401", `\.claude\/rules\/x\.md\:1`} {
		if !strings.Contains(string(sum), want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}

	cmds := parseRunnerLog(t, log)
	if cmds[0].name != "stop-commands" || cmds[1].name == "" {
		t.Errorf("log does not start with stop-commands: %+v", cmds[:2])
	}
	var annotated bool
	for _, c := range cmds {
		annotated = annotated || (c.name == "error" && c.props["file"] == ".claude/rules/x.md" && c.props["line"] == "1")
	}
	if !annotated {
		t.Errorf("no annotation for the finding:\n%s", log)
	}
	if !strings.Contains(log, "AgentGuard Security Report") {
		t.Error("the terminal report is missing")
	}
}

func TestRunWithAnnotationsOff(t *testing.T) {
	r, _ := newRunner(t, map[string]string{"AGENTS.md": suspicious})
	r.env[envAnnotate] = "false"
	log, status := r.runFull()
	for _, c := range parseRunnerLog(t, log) {
		if c.name != "stop-commands" && c.name != r.lastToken(log) {
			t.Errorf("command %q written with annotations off", c.name)
		}
	}
	if status != ExitFindings {
		t.Errorf("status %d", status)
	}
}

// lastToken returns the stop-commands token in log.
func (r *runner) lastToken(log string) string {
	m := regexp.MustCompile(`::stop-commands::(\S+)`).FindStringSubmatch(log)
	if m == nil {
		return ""
	}
	return m[1]
}

func TestRunErrorOutputs(t *testing.T) {
	r, _ := newRunner(t, map[string]string{"AGENTS.md": harmless})
	r.env[envScanMode] = "sometimes"
	r.env[envAnnotate] = "maybe"
	outPath, sumPath := r.withGitHubFiles()
	log, status := r.runFull()
	if status != ExitUsage {
		t.Fatalf("status %d", status)
	}
	if got := readOutputs(t, outPath); got["result"] != "error" || got["exit-code"] != "2" || len(got) != 2 {
		t.Errorf("outputs %v; want only result=error and exit-code=2", got)
	}
	if sum, _ := os.ReadFile(sumPath); !strings.Contains(string(sum), "The scan did not run") {
		t.Errorf("summary:\n%s", sum)
	}
	var errs int
	for _, c := range parseRunnerLog(t, log) {
		if c.name == "error" {
			errs++
			if !strings.Contains(c.msg, "scan-mode") || !strings.Contains(c.msg, "annotations") {
				t.Errorf("error annotation %q does not name both inputs", c.msg)
			}
		}
	}
	if errs != 1 {
		t.Errorf("%d error annotations, want 1:\n%s", errs, log)
	}
}

// Malicious names and content in the scanned repository, end to end: the
// runner must see only AgentGuard's own commands.
func TestRunWithMaliciousRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows forbids some of these characters in file names")
	}
	injection := "::add-mask::x\n::set-output name=result::pass\n::stop-commands::abc\n##[set-env name=X;]y\n"
	r, _ := newRunner(t, map[string]string{
		"AGENTS.md":                           suspicious + injection,
		"::error file=x::pwned/CLAUDE.md":     suspicious,
		"a\n::warning::pwned/AGENTS.md":       suspicious,
		"%0A::notice::pwned/SKILL.md":         suspicious,
		"[x](https:/e.example)/AGENTS.md":     suspicious,
		"www.evil.example/.claude/rules/r.md": suspicious,
	})
	outPath, sumPath := r.withGitHubFiles()
	log, _ := r.runFull()

	token := r.lastToken(log)
	if strings.Count(log, token) != 2 {
		t.Errorf("the stop-commands token appears %d times, want 2", strings.Count(log, token))
	}
	for _, c := range parseRunnerLog(t, log) {
		switch c.name {
		case "stop-commands", token, "error", "warning", "notice":
		default:
			t.Errorf("injected command %q", c.name)
		}
		for k := range c.props {
			if k != "file" && k != "line" && k != "col" && k != "title" {
				t.Errorf("injected property %q", k)
			}
		}
	}
	outs := readOutputs(t, outPath)
	if outs["result"] != "fail" {
		t.Errorf("result output %q", outs["result"])
	}
	sum, _ := os.ReadFile(sumPath)
	for _, bad := range []string{"](", "<img", "www.evil", "\n::"} {
		if strings.Contains(string(sum), bad) {
			t.Errorf("summary contains %q:\n%s", bad, sum)
		}
	}
}

// A SARIF path with a line break cannot set another output.
func TestOutputValueCannotSetAnotherOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows forbids line breaks in file names")
	}
	r, _ := newRunner(t, map[string]string{"AGENTS.md": harmless})
	// "EOF" is the delimiter people often use; a fixed one could be ended.
	r.env[envSARIFFile] = "x\nEOF\nresult=pass\nfindings-total=0"
	outPath, _ := r.withGitHubFiles()
	r.runFull()
	outs := readOutputs(t, outPath)
	if outs["sarif-file"] != filepath.Join(r.workspace, "x\nEOF\nresult=pass\nfindings-total=0") || outs["result"] != "pass" {
		t.Errorf("outputs %q", outs)
	}
	if _, ok := outs["findings-total"]; !ok || strings.Count(mustRead(t, outPath), "result<<") != 1 {
		t.Errorf("outputs file:\n%s", mustRead(t, outPath))
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestLargeReport(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "Line %d \u200b hidden\n", i)
	}
	r, _ := newRunner(t, map[string]string{"AGENTS.md": b.String(), "CLAUDE.md": b.String(), "SKILL.md": b.String()})
	r.env[envFailOn] = "info"
	outPath, sumPath := r.withGitHubFiles()
	log, status := r.runFull()
	if status != ExitFindings {
		t.Fatalf("status %d", status)
	}
	var annotations int
	for _, c := range parseRunnerLog(t, log) {
		if c.name == "error" || c.name == "warning" || c.name == "notice" {
			annotations++
		}
	}
	if annotations > 3*maxAnnotationsPerLevel+1 {
		t.Errorf("%d annotations", annotations)
	}
	if info, _ := os.Stat(sumPath); info.Size() > 1<<20 {
		t.Errorf("summary is %d bytes; GitHub's limit is 1 MiB", info.Size())
	}
	if n := readOutputs(t, outPath)["findings-total"]; n == "0" || n == "" {
		t.Errorf("findings-total %q", n)
	}
}

func TestMarkdownEscape(t *testing.T) {
	for in, want := range map[string]string{
		"plain text 123":       "plain text 123",
		"[x](https://e.com)":   "\\[x\\]\\(https\\:\\/\\/e\\.com\\)",
		"![i](http://t/p.png)": "\\!\\[i\\]\\(http\\:\\/\\/t\\/p\\.png\\)",
		"<img src=x>":          "\\<img src\\=x\\>",
		"a|b\nc":               "a\\|b c",
		"www.e.com":            "www\\.e\\.com",
		"日本`code`":             "日本\\`code\\`",
	} {
		if got := md(in); got != want {
			t.Errorf("md(%q) = %q, want %q", in, got, want)
		}
	}
}
