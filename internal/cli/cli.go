// Package cli implements the agentguard command line. Run takes the
// arguments and output streams and returns the exit status, so the whole
// command can be tested in-process; cmd/agentguard only calls os.Exit.
package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/config"
	"github.com/NamanSharma2112/AgentGuard/internal/discovery"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/reporter"
	"github.com/NamanSharma2112/AgentGuard/internal/rules"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
	"github.com/NamanSharma2112/AgentGuard/internal/suppress"
)

// Exit statuses. Findings and failures are kept apart so that a CI job can
// tell "the scan found something" from "the scan did not run".
const (
	ExitOK       = 0 // the command succeeded; no finding reached --fail-on
	ExitFindings = 1 // the scan completed and a finding reached --fail-on
	ExitUsage    = 2 // invalid arguments, flag values or configuration
	ExitError    = 3 // the scan or the output failed
)

const usage = `AgentGuard scans the files AI coding agents read as instructions or
configuration (AGENTS.md, CLAUDE.md, SKILL.md, .mcp.json, Copilot and Cursor
rules) for hidden text, prompt injection, data exfiltration and risky MCP
servers. It only reads files: nothing is run, changed or sent anywhere.

Usage:
  agentguard scan [PATH] [flags]   Scan the repository at PATH (default ".")
  agentguard rules list [flags]    List the rules a scan applies
  agentguard doctor [PATH]         Check that AgentGuard works on this machine
  agentguard version               Print the version
  agentguard help [COMMAND]        Show help for a command

Run 'agentguard scan --help' for the scan flags and exit statuses.

A report with no findings does not prove a repository is safe.
`

const scanUsage = `Usage: agentguard scan [PATH] [flags]

Scan the AI agent instruction and configuration files in the repository at
PATH (default: the current directory). Files are only read: nothing is run,
changed or sent anywhere.

Flags:
  --format FORMAT    Output format: text, json, sarif or html (default text).
                     SARIF 2.1.0 is for code-scanning tools such as GitHub
                     code scanning; html is a self-contained page.
  --output FILE      Write the report to FILE instead of standard output and
                     print a one-line summary. FILE is replaced only after
                     the scan succeeds; an agent file or a symbolic link is
                     never overwritten.
  -q, --quiet        Print only the one-line summary (text format), or
                     nothing but the summary when --output is used.
  --severity LEVEL   Show only findings at or above LEVEL (default info).
  --fail-on LEVEL    Exit with status 1 if any finding is at or above LEVEL,
                     including findings hidden by --severity (default none).
  --config FILE      Read settings, custom rules, ignore entries and severity
                     overrides from FILE. AgentGuard never loads a
                     configuration from the repository it scans.
  --baseline FILE    Accept the findings in FILE, a JSON report from an earlier
                     scan (--format json), so only new findings count. Lines
                     may move; a finding about changed text is new.
  --no-ignore-comments
                     Do not honor agentguard-ignore comments in the scanned
                     files. Use it for repositories you do not control: the
                     comments are written by whoever wrote the files.
  --exclude DIR      Also skip directories named DIR, such as dist or build.
                     Repeat the flag for more names. Skipped directories are
                     not scanned at all, so exclude only what you trust.
  --max-files N      Stop with status 3 if more than N agent files are found
                     (default 10000; 0 means no limit).
  --timeout DURATION Stop with status 3 if the scan takes longer, for example
                     30s or 5m (default 5m; 0 means no limit).
  -h, --help         Show this help.

By default these directories are skipped wherever they appear: .git,
node_modules, vendor and the caches of common build tools (.next, .nuxt,
.svelte-kit, .turbo, .parcel-cache, __pycache__, .venv, .tox, .mypy_cache,
.pytest_cache, .gradle). The config file's scan.excluded_directories
replaces that list; --exclude adds to whichever list applies.

LEVEL is one of critical, high, medium, low or info; --fail-on also takes none.
Flags may come before or after PATH.

Suppressed findings (accepted by an ignore comment, the configuration or the
baseline) are still reported, marked as suppressed, but never count towards
--fail-on. In Markdown and text agent files, a comment such as
  <!-- agentguard-ignore AG401: quoted attack example -->
on its own line accepts the findings of the named rules on the next line;
after text, on its own line. agentguard-ignore-start and agentguard-ignore-end
comments accept a block. A reason after the colon is required.

Exit status:
  0  The scan completed and no finding reached --fail-on.
  1  The scan completed and a finding reached --fail-on.
  2  Invalid arguments, flag values or configuration.
  3  The scan could not complete, for example a directory could not be read.

Examples:
  agentguard scan .
  agentguard scan ./repo --severity medium
  agentguard scan . --format json > report.json
  agentguard scan . --format sarif > agentguard.sarif
  agentguard scan . --format html --output report.html
  agentguard scan . --fail-on high --config agentguard.yaml
  agentguard scan . --format json --output agentguard-baseline.json
  agentguard scan . --fail-on high --baseline agentguard-baseline.json
`

const rulesUsage = `Usage: agentguard rules list [flags]

List the rules a scan applies: the file checks, the built-in rules and any
custom rules from --config.

Flags:
  --config FILE   Include the custom rules from FILE.
  -h, --help      Show this help.
`

const versionUsage = `Usage: agentguard version

Print the version of agentguard.
`

// Run runs the command line args (without the program name), writing
// results to stdout and messages to stderr, and returns the exit status.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "scan":
		return runScan(rest, stdout, stderr)
	case "rules":
		return runRules(rest, stdout, stderr)
	case "doctor":
		return runDoctor(rest, stdout, stderr)
	case "version", "--version":
		return runVersion(rest, stdout, stderr)
	case "help", "-h", "-help", "--help":
		return runHelp(rest, stdout, stderr)
	default:
		return usageError(stderr, "", fmt.Sprintf("unknown command %q", cmd))
	}
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return ExitOK
	}
	text, ok := map[string]string{
		"scan": scanUsage, "rules": rulesUsage, "version": versionUsage, "doctor": doctorUsage,
	}[args[0]]
	if !ok || len(args) > 1 {
		return usageError(stderr, "", fmt.Sprintf("no help for %q", strings.Join(args, " ")))
	}
	fmt.Fprint(stdout, text)
	return ExitOK
}

// scanOptions are the parsed and validated scan flags.
type scanOptions struct {
	path        string
	format      string // "text", "json", "sarif" or "html"
	output      string // report file; empty for standard output
	quiet       bool
	minSeverity findings.Severity
	failOn      findings.Severity // zero: never fail on findings
	configPath  string
	baseline    string
	noIgnores   bool
	exclude     []string
	maxFiles    int
	timeout     time.Duration
}

// listFlag collects the values of a flag that may be repeated.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// agentDirs are folders that hold agent configuration. Excluding one hides
// exactly the files AgentGuard exists to check, so it earns a warning.
var agentDirs = func() map[string]bool {
	m := map[string]bool{}
	for _, dir := range discovery.AgentFolders() {
		m[dir] = true
	}
	return m
}()

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("scan")
	format := fs.String("format", "text", "")
	severity := fs.String("severity", "info", "")
	failOn := fs.String("fail-on", "none", "")
	configPath := fs.String("config", "", "")
	var exclude listFlag
	fs.Var(&exclude, "exclude", "")
	maxFiles := fs.Int("max-files", discovery.DefaultMaxFiles, "")
	timeout := fs.Duration("timeout", 5*time.Minute, "")
	output := fs.String("output", "", "")
	quiet := fs.Bool("quiet", false, "")
	fs.BoolVar(quiet, "q", false, "")
	baseline := fs.String("baseline", "", "")
	noIgnores := fs.Bool("no-ignore-comments", false, "")

	paths, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, scanUsage)
		return ExitOK
	}
	if err != nil {
		return usageError(stderr, "scan", err.Error())
	}

	opts := scanOptions{path: ".", configPath: *configPath, maxFiles: *maxFiles, timeout: *timeout,
		output: *output, quiet: *quiet, baseline: *baseline, noIgnores: *noIgnores}
	switch len(paths) {
	case 0:
	case 1:
		opts.path = paths[0]
	default:
		return usageError(stderr, "scan", fmt.Sprintf("expected one path, got %d: %s", len(paths), strings.Join(paths, " ")))
	}
	switch opts.format = strings.ToLower(*format); opts.format {
	case "text", "json", "sarif", "html":
	default:
		return usageError(stderr, "scan", fmt.Sprintf("invalid --format %q: want text, json, sarif or html", *format))
	}
	if opts.quiet && opts.format != "text" && opts.output == "" {
		return usageError(stderr, "scan", "--quiet with --format "+opts.format+" needs --output: the report is the output")
	}
	if opts.minSeverity, err = findings.ParseSeverity(*severity); err != nil {
		return usageError(stderr, "scan", "--severity: "+err.Error())
	}
	if !strings.EqualFold(strings.TrimSpace(*failOn), "none") {
		if opts.failOn, err = findings.ParseSeverity(*failOn); err != nil {
			return usageError(stderr, "scan", "--fail-on: "+err.Error()+" or none")
		}
	}

	for _, dir := range exclude {
		if dir == "" || dir == "." || dir == ".." || strings.ContainsAny(dir, `/\`) || len(dir) > 255 {
			return usageError(stderr, "scan", fmt.Sprintf("--exclude %q must be a single directory name, such as dist", dir))
		}
		opts.exclude = append(opts.exclude, dir)
	}
	if opts.maxFiles < 0 {
		return usageError(stderr, "scan", fmt.Sprintf("--max-files must be 0 or more, got %d", opts.maxFiles))
	}
	if opts.timeout < 0 {
		return usageError(stderr, "scan", fmt.Sprintf("--timeout must be 0 or more, got %s", opts.timeout))
	}

	cfg, err := loadConfig(opts.configPath)
	if err != nil {
		printError(stderr, err)
		return ExitUsage
	}
	var base *suppress.Baseline
	if opts.baseline != "" {
		if base, err = loadBaseline(opts.baseline); err != nil {
			printError(stderr, err)
			return ExitUsage
		}
		if base.MinSeverity != "" && base.MinSeverity != "info" {
			printError(stderr, fmt.Errorf("warning: baseline %s was written with --severity %s, so findings below %s are not in it", clean(opts.baseline), base.MinSeverity, base.MinSeverity))
		}
	}
	if status, err := checkDirectory(opts.path); err != nil {
		printError(stderr, err)
		return status
	}
	if opts.output != "" {
		if err := checkOutput(opts.output, opts.path); err != nil {
			printError(stderr, err)
			return ExitUsage
		}
	}

	excluded := append([]string{}, cfg.ExcludedDirs...)
	for _, dir := range opts.exclude {
		if agentDirs[strings.ToLower(dir)] {
			printError(stderr, fmt.Errorf("warning: --exclude %s skips a folder that holds agent configuration", dir))
		}
		if !slices.Contains(excluded, dir) {
			excluded = append(excluded, dir)
		}
	}
	ctx := context.Background()
	if opts.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = withTimeout(ctx, opts.timeout)
		defer cancel()
	}
	fileLimit := opts.maxFiles
	if fileLimit == 0 {
		fileLimit = -1 // no limit
	}

	applied := cfg.Rules()
	res, err := scanner.Scan(opts.path, scanner.Options{
		MaxFileSize:    cfg.MaxFileSize,
		ExcludedDirs:   excluded,
		Rules:          applied,
		MaxFiles:       fileLimit,
		Context:        ctx,
		IgnoreComments: !opts.noIgnores,
	})
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		printError(stderr, fmt.Errorf("scan stopped: it took longer than --timeout %s; scan a smaller directory, --exclude large folders, or raise --timeout", opts.timeout))
		return ExitError
	case errors.Is(err, discovery.ErrTooManyFiles):
		printError(stderr, fmt.Errorf("scan stopped: %w; scan a smaller directory, --exclude folders, or raise --max-files", err))
		return ExitError
	case err != nil:
		printError(stderr, fmt.Errorf("scan failed: %w", err))
		return ExitError
	}

	ApplyPolicy(res.Findings, cfg, base)
	report := reporter.NewReport("agentguard", Version(), repositoryName(opts.path),
		len(res.Files), res.Scanned, opts.minSeverity, res.Findings)
	report.Rules = RuleInfo(append(scanner.FileRules(), applied...))
	write := map[string]func(io.Writer, reporter.Report) error{
		"text": reporter.Terminal, "json": reporter.JSON, "sarif": reporter.SARIF, "html": reporter.HTML,
	}[opts.format]
	switch {
	case opts.output != "":
		// Render in memory first: a report that fails half-way must not
		// replace a good one already on disk.
		var buf bytes.Buffer
		if err := write(&buf, report); err != nil {
			printError(stderr, fmt.Errorf("write report: %w", err))
			return ExitError
		}
		if err := writeOutput(opts.output, buf.Bytes()); err != nil {
			printError(stderr, fmt.Errorf("write report: %w", err))
			return ExitError
		}
		if _, err := fmt.Fprintln(stdout, summaryLine(report, res.Findings, "report written to "+clean(opts.output))); err != nil {
			return ExitError
		}
	case opts.quiet:
		if _, err := fmt.Fprintln(stdout, summaryLine(report, res.Findings, "")); err != nil {
			return ExitError
		}
	default:
		if err := write(stdout, report); err != nil {
			printError(stderr, fmt.Errorf("write report: %w", err))
			return ExitError
		}
	}

	if Fails(res.Findings, opts.failOn) {
		return ExitFindings
	}
	return ExitOK
}

// ApplyPolicy applies the configuration's severity overrides and ignore
// entries, then the baseline (which may be nil), to a scan's findings.
// Ignore comments were applied by the scanner.
func ApplyPolicy(fs []findings.Finding, cfg *config.Config, base *suppress.Baseline) {
	suppress.ApplySeverity(fs, cfg.Severity)
	suppress.ApplyIgnores(fs, cfg.Ignores)
	base.Apply(fs)
}

// Fails reports whether a finding that is not suppressed reaches failOn.
// It looks at every finding, not only those shown: hiding low-severity
// noise from the report must not weaken a CI gate. A zero failOn never
// fails.
func Fails(fs []findings.Finding, failOn findings.Severity) bool {
	if failOn == 0 {
		return false
	}
	for _, f := range fs {
		if !f.Suppressed() && f.Severity.AtLeast(failOn) {
			return true
		}
	}
	return false
}

// loadBaseline reads a baseline report from a file.
func loadBaseline(path string) (*suppress.Baseline, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("baseline %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("baseline %q is not a regular file", path)
	}
	if info.Size() > suppress.MaxBaselineSize {
		return nil, fmt.Errorf("baseline %q is %d bytes; the limit is %d", path, info.Size(), suppress.MaxBaselineSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baseline %q: %w", path, err)
	}
	return suppress.ReadBaseline(fmt.Sprintf("%q", path), data)
}

// RuleInfo describes rules for the reporter, which does not depend on the
// rules package.
func RuleInfo(rs []rules.Rule) []reporter.RuleInfo {
	out := make([]reporter.RuleInfo, 0, len(rs))
	for _, r := range rs {
		out = append(out, reporter.RuleInfo{
			ID: r.ID, Title: r.Title, Category: string(r.Category),
			Description: r.Description, Remediation: r.Remediation,
			Severity: r.Severity, Confidence: r.Confidence,
		})
	}
	return out
}

func runRules(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr, "rules", "missing subcommand: want 'agentguard rules list'")
	}
	switch args[0] {
	case "list":
	case "help":
		fmt.Fprint(stdout, rulesUsage)
		return ExitOK
	case "-h", "-help", "--help":
		fmt.Fprint(stdout, rulesUsage)
		return ExitOK
	default:
		return usageError(stderr, "rules", fmt.Sprintf("unknown subcommand %q: want 'list'", args[0]))
	}

	fs := newFlagSet("rules list")
	configPath := fs.String("config", "", "")
	extra, err := parseArgs(fs, args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, rulesUsage)
		return ExitOK
	}
	if err != nil {
		return usageError(stderr, "rules", err.Error())
	}
	if len(extra) > 0 {
		return usageError(stderr, "rules", fmt.Sprintf("unexpected argument %q", extra[0]))
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		printError(stderr, err)
		return ExitUsage
	}

	all := append(scanner.FileRules(), cfg.Rules()...)
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tCONFIDENCE\tCATEGORY\tTITLE")
	for _, r := range all {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", clean(r.ID), r.Severity, r.Confidence, r.Category, clean(r.Title))
	}
	if err := tw.Flush(); err != nil {
		printError(stderr, fmt.Errorf("write rule list: %w", err))
		return ExitError
	}
	fmt.Fprintf(stdout, "\n%d rules.", len(all))
	if n := len(cfg.DisabledRules); n > 0 {
		fmt.Fprintf(stdout, " Disabled in the configuration: %s.", clean(strings.Join(cfg.DisabledRules, ", ")))
	}
	fmt.Fprintln(stdout, " Severities and confidences are defaults; a rule may raise or lower them for a particular finding.")
	return ExitOK
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		if len(args) == 1 && isHelp(args[0]) {
			fmt.Fprint(stdout, versionUsage)
			return ExitOK
		}
		return usageError(stderr, "version", fmt.Sprintf("unexpected argument %q", args[0]))
	}
	fmt.Fprintln(stdout, versionText())
	return ExitOK
}

// newFlagSet returns a flag set that reports errors instead of exiting
// and prints nothing itself: the commands print their own usage.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parseArgs parses flags that may come before, between or after
// positional arguments ("scan . --format json"), which the flag package
// does not support on its own: it stops at the first non-flag. Everything
// after a "--" argument is positional, so a path that starts with "-" can
// be given as "scan -- -dir".
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for i, a := range args {
		if a == "--" {
			args, rest = args[:i], args[i+1:]
			break
		}
	}
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, flagError(err)
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
	return append(positional, rest...), nil
}

// flagError rewords the flag package's messages, which name flags with a
// single dash ("-bogus"), to match the documented "--bogus" form.
func flagError(err error) error {
	const unknown = "flag provided but not defined: -"
	if msg := err.Error(); strings.HasPrefix(msg, unknown) {
		return fmt.Errorf("unknown flag --%s", strings.TrimPrefix(msg, unknown))
	}
	if msg := err.Error(); strings.HasPrefix(msg, "flag needs an argument: -") {
		return fmt.Errorf("flag --%s needs a value", strings.TrimPrefix(msg, "flag needs an argument: -"))
	}
	return err
}

func isHelp(arg string) bool {
	return arg == "-h" || arg == "-help" || arg == "--help"
}

// loadConfig loads the configuration at path, or the defaults when path is
// empty. AgentGuard never looks for a configuration on its own: one found
// inside the scanned repository would let the repository switch off the
// checks meant to inspect it.
func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		return config.Default(), nil
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("invalid configuration:\n%w", err)
	}
	return cfg, nil
}

// checkDirectory validates the path to scan before the scan starts, so a
// mistyped path is reported as a usage error rather than a scan failure.
func checkDirectory(path string) (int, error) {
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ExitUsage, fmt.Errorf("path %q does not exist", path)
	case err != nil:
		return ExitError, fmt.Errorf("cannot access %q: %w", path, err)
	case !info.IsDir():
		return ExitUsage, fmt.Errorf("path %q is not a directory; give the repository's root directory", path)
	}
	return ExitOK, nil
}

// repositoryName is the name shown in reports: the scanned directory's own
// name, not its full path, which can reveal a user name or a private
// directory layout when a report is shared.
func repositoryName(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Base(path)
	}
	return filepath.Base(abs)
}

func usageError(stderr io.Writer, command, msg string) int {
	printError(stderr, errors.New(msg))
	help := "agentguard --help"
	if command != "" {
		help = "agentguard " + command + " --help"
	}
	fmt.Fprintf(stderr, "Run '%s' for usage.\n", help)
	return ExitUsage
}

// printError writes err to stderr, one sanitized line at a time: error
// messages can contain file names from the scanned repository.
func printError(stderr io.Writer, err error) {
	for i, line := range strings.Split(err.Error(), "\n") {
		prefix := "agentguard: "
		if i > 0 {
			prefix = "  "
		}
		fmt.Fprintf(stderr, "%s%s\n", prefix, clean(line))
	}
}

func clean(s string) string { return findings.Sanitize(s, 1000) }

// withTimeout bounds a scan. Tests replace it to get an already-expired
// context, because a real 1ns timer may not fire before a tiny scan ends
// (Windows timers are coarse).
var withTimeout = context.WithTimeout
