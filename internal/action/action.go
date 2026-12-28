package action

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/cli"
	"github.com/NamanSharma2112/AgentGuard/internal/config"
	"github.com/NamanSharma2112/AgentGuard/internal/discovery"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/gitdiff"
	"github.com/NamanSharma2112/AgentGuard/internal/reporter"
	"github.com/NamanSharma2112/AgentGuard/internal/rules"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
	"github.com/NamanSharma2112/AgentGuard/internal/suppress"
)

// Exit statuses, the same as the command line's: a CI job can tell "the
// scan found something" (1) from "the Action was misconfigured" (2) and
// "the scan did not run" (3).
const (
	ExitOK       = cli.ExitOK
	ExitFindings = cli.ExitFindings
	ExitUsage    = cli.ExitUsage
	ExitError    = cli.ExitError
)

// Outcome is everything a run produced, for the step's outputs and for
// tests.
type Outcome struct {
	Inputs *Inputs
	Event  Event
	// Mode is the scan mode actually used. It is ModeFull when a
	// changed-files scan was asked for but the changes could not be
	// determined; Fallback then says why.
	Mode     string
	Fallback string
	// Changes are the files that differ from the base, in changed mode.
	Changes *gitdiff.Changes
	Result  *scanner.Result
	Report  reporter.Report
	// Warnings are problems that did not stop the scan.
	Warnings []string
	// Err is the error that stopped the run, if any.
	Err    error
	Status int
}

// Run runs the Action with the environment env and returns the exit
// status.
//
// Everything goes to stdout. A runner reads workflow commands from both
// stdout and stderr, and does not keep the order between the two, so
// untrusted text on stderr could arrive outside the stop-commands block
// meant to contain it. stderr is used only if stdout itself fails.
func Run(env func(string) string, stdout, stderr io.Writer) int {
	token := newToken()
	fmt.Fprintf(stdout, "::stop-commands::%s\n", token)
	o := run(context.Background(), env, stdout)
	if o.Result != nil {
		if err := reporter.Terminal(stdout, o.Report); err != nil {
			o.Err, o.Status = fmt.Errorf("write report: %w", err), ExitError
			fmt.Fprintf(stderr, "agentguard: %s\n", clean(o.Err.Error()))
		}
	}
	fmt.Fprintf(stdout, "::%s::\n", token)

	// Workflow commands, now that the runner processes them again. Every
	// value is sanitized and escaped by command.
	for _, w := range o.Warnings {
		command(stdout, "warning", [][2]string{{"title", "AgentGuard"}}, clean(w))
	}
	if o.Err != nil {
		command(stdout, "error", [][2]string{{"title", "AgentGuard could not complete the scan"}},
			sanitizeKeepNewlines(o.Err.Error(), 600))
	}
	if o.Result != nil && (o.Inputs == nil || o.Inputs.Annotations) {
		writeAnnotations(stdout, o.Report.Findings, o.Report.URIPrefix)
	}

	if p := strings.TrimSpace(env("GITHUB_OUTPUT")); p != "" {
		if err := writeOutputs(p, outputs(o)); err != nil {
			command(stdout, "warning", [][2]string{{"title", "AgentGuard"}}, clean(err.Error()))
		}
	}
	if p := strings.TrimSpace(env("GITHUB_STEP_SUMMARY")); p != "" {
		if err := appendFile(p, summary(o)); err != nil {
			command(stdout, "warning", [][2]string{{"title", "AgentGuard"}}, clean("write job summary: "+err.Error()))
		}
	}
	return o.Status
}

// outputs are the step outputs. They hold counts, the scan mode and the
// SARIF path, never text from the scanned files.
func outputs(o *Outcome) [][2]string {
	result := map[int]string{ExitOK: "pass", ExitFindings: "fail"}[o.Status]
	if result == "" {
		result = "error"
	}
	out := [][2]string{{"result", result}, {"exit-code", strconv.Itoa(o.Status)}}
	if o.Result == nil {
		return out
	}
	c := map[findings.Severity]int{}
	for _, f := range o.Report.Findings {
		c[f.Severity]++
	}
	changed, deleted := "", ""
	if o.Changes != nil {
		changed, deleted = strconv.Itoa(len(o.Changes.Changed)), strconv.Itoa(len(o.Changes.Deleted))
	}
	return append(out,
		[2]string{"scan-mode", o.Mode},
		[2]string{"files-discovered", strconv.Itoa(o.Report.FilesDiscovered)},
		[2]string{"files-scanned", strconv.Itoa(o.Report.FilesScanned)},
		[2]string{"changed-files", changed},
		[2]string{"deleted-files", deleted},
		[2]string{"findings-total", strconv.Itoa(len(o.Report.Findings))},
		[2]string{"findings-suppressed", strconv.Itoa(len(o.Report.Suppressed))},
		[2]string{"findings-critical", strconv.Itoa(c[findings.SeverityCritical])},
		[2]string{"findings-high", strconv.Itoa(c[findings.SeverityHigh])},
		[2]string{"findings-medium", strconv.Itoa(c[findings.SeverityMedium])},
		[2]string{"findings-low", strconv.Itoa(c[findings.SeverityLow])},
		[2]string{"findings-info", strconv.Itoa(c[findings.SeverityInfo])},
		[2]string{"sarif-file", o.Inputs.SARIFFile},
	)
}

// appendFile appends text to a file the runner provides.
func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(text)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// run does the work of Run, except printing the terminal report and the
// warnings. Errors that stop the run are printed to stderr.
func run(ctx context.Context, env getenv, stderr io.Writer) *Outcome {
	o := &Outcome{}
	fail := func(status int, err error) *Outcome {
		printError(stderr, err)
		o.Err, o.Status = err, status
		return o
	}

	in, err := parseInputs(env)
	if err != nil {
		return fail(ExitUsage, fmt.Errorf("invalid input:\n%w", err))
	}
	o.Inputs = in
	o.Event, err = readEvent(env)
	if err != nil {
		o.Warnings = append(o.Warnings, err.Error())
	}
	cfg := config.Default()
	if in.Config != "" {
		var status int
		if cfg, status, err = loadConfig(ctx, in, o); err != nil {
			return fail(status, err)
		}
	}
	var baseline *suppress.Baseline
	if in.Baseline != "" {
		var status int
		if baseline, status, err = loadBaseline(ctx, in, o); err != nil {
			return fail(status, err)
		}
	}
	if info, err := os.Stat(in.Root); err != nil || !info.IsDir() {
		return fail(ExitUsage, fmt.Errorf("path %q is not a directory in the repository checkout", in.RootRel))
	}
	// The scanner follows a symbolic link at its root, because on the
	// command line the user chose that path. Here a pull request controls
	// the checkout and could turn the scanned directory into a link to
	// anywhere on the runner, so the resolved root must stay inside it.
	if err := rootInsideWorkspace(in); err != nil {
		return fail(ExitError, err)
	}

	// In changed mode, a failure to list the changes falls back to a full
	// scan. Scanning more than asked costs time; scanning less would let
	// a change through unchecked.
	o.Mode = in.Mode
	var only []string
	if in.Mode == ModeChanged {
		base := in.Base
		if base == "" {
			base = o.Event.Base
		}
		o.Changes, err = gitdiff.Detect(ctx, in.Root, base, gitdiff.Options{Fetch: true})
		switch {
		case errors.Is(err, gitdiff.ErrNoBase):
			o.Fallback = fmt.Sprintf("the %s event has no base commit to compare with", eventName(o.Event))
		case err != nil:
			o.Fallback = "the changed files could not be determined: " + err.Error()
		default:
			only = append([]string{}, o.Changes.Changed...) // non-nil: scan only these
		}
		if o.Fallback != "" {
			o.Mode = ModeFull
			o.Changes = nil
			o.Warnings = append(o.Warnings, o.Fallback+"; scanning every agent file instead")
		}
	}

	applied := cfg.Rules()
	res, err := scanner.Scan(in.Root, scanner.Options{
		MaxFileSize:    cfg.MaxFileSize,
		ExcludedDirs:   cfg.ExcludedDirs,
		Rules:          applied,
		Only:           only,
		IgnoreComments: in.IgnoreComments,
	})
	if err != nil {
		return fail(ExitError, fmt.Errorf("scan failed: %w", err))
	}
	if in.IgnoreComments && isPullRequestEvent(o.Event.Name) {
		o.Warnings = append(o.Warnings, requireCommentsInBase(ctx, in, cmpOr(in.Base, o.Event.Base), applied, cfg.MaxFileSize, res.Findings)...)
	}
	cli.ApplyPolicy(res.Findings, cfg, baseline)
	o.Result = res
	o.Report = reporter.NewReport("agentguard", cli.Version(), repositoryName(env, in),
		len(res.Files), res.Scanned, findings.SeverityInfo, res.Findings)
	o.Report.Rules = cli.RuleInfo(append(scanner.FileRules(), applied...))
	o.Report.URIPrefix = in.RootRel

	if err := writeSARIF(in, o.Report); err != nil {
		return fail(ExitError, err)
	}

	o.Status = ExitOK
	if cli.Fails(res.Findings, in.FailOn) {
		o.Status = ExitFindings
	}
	return o
}

// requireCommentsInBase withdraws the suppressions of ignore comments that
// the pull request itself added or changed, and returns a warning for each.
//
// An ignore comment is written in the scanned file, so a pull request
// could otherwise silence the findings of its own changes. A suppression is
// kept only if the base commit's version of the file has an ignore comment
// accepting the same finding: same rule and same text, wherever the lines
// moved. New and edited comments take effect once merged, like the
// configuration and the baseline.
func requireCommentsInBase(ctx context.Context, in *Inputs, base string, applied []rules.Rule, maxSize int64, fs []findings.Finding) []string {
	byFile := map[string][]int{}
	for i, f := range fs {
		if f.Suppression != nil && f.Suppression.Kind == findings.SuppressedByComment {
			byFile[f.File] = append(byFile[f.File], i)
		}
	}
	files := make([]string, 0, len(byFile))
	for file := range byFile {
		files = append(files, file)
	}
	slices.Sort(files)

	var warnings []string
	for _, file := range files {
		accepted := map[string]bool{}
		if base != "" {
			data, err := gitdiff.ReadFile(ctx, in.Workspace, base, path.Join(in.RootRel, file), int(maxSize), gitdiff.Options{Fetch: true})
			if err == nil {
				before := rules.Run(applied, file, data)
				scanner.ApplyIgnoreComments(file, data, before)
				findings.SetFingerprints(before)
				for _, f := range before {
					if f.Suppression != nil && f.Suppression.Kind == findings.SuppressedByComment {
						accepted[f.Fingerprint] = true
					}
				}
			}
		}
		for _, i := range byFile[file] {
			f := &fs[i]
			if accepted[f.Fingerprint] {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("%s: the ignore comment on line %d for %s is not in the base branch, so it applies only after this change is merged",
				path.Join(in.RootRel, file), f.Suppression.Line, f.RuleID))
			f.Suppression = nil
		}
	}
	return warnings
}

// loadBaseline loads the baseline report named by the baseline input. Like
// the configuration, it is read from the base commit for pull requests, so
// a pull request cannot accept its own findings by editing the baseline.
func loadBaseline(ctx context.Context, in *Inputs, o *Outcome) (*suppress.Baseline, int, error) {
	_, rel, _ := insideWorkspace(in.Workspace, in.Baseline)
	var data []byte
	if isPullRequestEvent(o.Event.Name) {
		base := cmpOr(in.Base, o.Event.Base)
		if base == "" {
			return nil, ExitError, fmt.Errorf("baseline %q: the %s event has no base commit to read it from; "+
				"AgentGuard does not read it from the pull request's own files", rel, o.Event.Name)
		}
		var err error
		data, err = gitdiff.ReadFile(ctx, in.Workspace, base, rel, suppress.MaxBaselineSize, gitdiff.Options{Fetch: true})
		if errors.Is(err, gitdiff.ErrNotFound) {
			o.Warnings = append(o.Warnings, fmt.Sprintf("baseline %q does not exist in the base commit, so no baseline is used; "+
				"a pull request cannot add or change the baseline that scans it", rel))
			return nil, ExitOK, nil
		}
		if err != nil {
			return nil, ExitError, fmt.Errorf("read baseline %q from the base commit: %w", rel, err)
		}
		rel += " (base commit)"
	} else {
		root, err := os.OpenRoot(in.Workspace)
		if err != nil {
			return nil, ExitError, err
		}
		defer root.Close()
		f, err := root.Open(filepath.FromSlash(rel))
		if err != nil {
			return nil, ExitUsage, fmt.Errorf("baseline: %w", err)
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
			return nil, ExitUsage, fmt.Errorf("baseline %q is not a regular file", rel)
		}
		if data, err = io.ReadAll(io.LimitReader(f, suppress.MaxBaselineSize+1)); err != nil {
			return nil, ExitError, fmt.Errorf("read baseline %q: %w", rel, err)
		}
	}
	b, err := suppress.ReadBaseline(fmt.Sprintf("%q", rel), data)
	if err != nil {
		return nil, ExitUsage, err
	}
	return b, ExitOK, nil
}

// writeSARIF writes the SARIF report to in.SARIFFile. The file may be
// inside the checked-out repository, whose content a pull request
// controls, so it refuses to write through a symbolic link (which could
// point anywhere on the runner), to anything but a regular file, or over
// an agent file.
func writeSARIF(in *Inputs, r reporter.Report) error {
	var buf bytes.Buffer
	if err := reporter.SARIF(&buf, r); err != nil {
		return err
	}
	path := in.SARIFFile
	if discovery.IsAgentFile(filepath.Base(path)) {
		return fmt.Errorf("sarif-file %q is an agent instruction file; choose another name", filepath.Base(path))
	}
	switch info, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("write SARIF report: %w", err)
	case !info.Mode().IsRegular():
		return fmt.Errorf("write SARIF report: %q exists and is not a regular file (it may be a symbolic link); refusing to write to it", path)
	}

	var f *os.File
	var err error
	if _, rel, ierr := insideWorkspace(in.Workspace, path); ierr == nil {
		// os.Root refuses any path, through symbolic links included, that
		// leads out of the workspace.
		root, rerr := os.OpenRoot(in.Workspace)
		if rerr != nil {
			return fmt.Errorf("write SARIF report: %w", rerr)
		}
		defer root.Close()
		f, err = root.OpenFile(filepath.FromSlash(rel), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	} else {
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	}
	if err != nil {
		return fmt.Errorf("write SARIF report: %w", err)
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return fmt.Errorf("write SARIF report: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write SARIF report: %w", err)
	}
	return nil
}

// loadConfig loads the configuration file named by the config input.
//
// For pull requests and merge queues it reads the file as it is in the
// base commit, from git, not from the checkout. The configuration decides
// what is scanned, so a pull request must not be able to weaken the scan
// of its own changes by editing it. Changes to the configuration take
// effect once merged. A configuration that does not exist in the base
// commit is not used: the built-in defaults apply, with a warning.
//
// For other events (a push, a schedule, a manual run) the checkout is the
// trusted branch itself, and the file is read from it, inside the
// workspace only.
func loadConfig(ctx context.Context, in *Inputs, o *Outcome) (*config.Config, int, error) {
	_, rel, _ := insideWorkspace(in.Workspace, in.Config)
	if isPullRequestEvent(o.Event.Name) {
		base := cmpOr(in.Base, o.Event.Base)
		if base == "" {
			return nil, ExitError, fmt.Errorf("configuration %q: the %s event has no base commit to read it from; "+
				"AgentGuard does not read it from the pull request's own files", rel, o.Event.Name)
		}
		data, err := gitdiff.ReadFile(ctx, in.Workspace, base, rel, config.MaxConfigSize, gitdiff.Options{Fetch: true})
		if errors.Is(err, gitdiff.ErrNotFound) {
			o.Warnings = append(o.Warnings, fmt.Sprintf("configuration %q does not exist in the base commit, "+
				"so the built-in defaults are used; a pull request cannot add or change the configuration that scans it", rel))
			return config.Default(), ExitOK, nil
		}
		if err != nil {
			return nil, ExitError, fmt.Errorf("read configuration %q from the base commit: %w", rel, err)
		}
		cfg, err := config.Parse(rel+" (base commit)", data)
		if err != nil {
			return nil, ExitUsage, fmt.Errorf("invalid configuration:\n%w", err)
		}
		return cfg, ExitOK, nil
	}

	root, err := os.OpenRoot(in.Workspace)
	if err != nil {
		return nil, ExitError, err
	}
	defer root.Close()
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, ExitUsage, fmt.Errorf("invalid configuration:\n%w", err)
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, ExitUsage, fmt.Errorf("invalid configuration: %q is not a regular file", rel)
	}
	data, err := io.ReadAll(io.LimitReader(f, config.MaxConfigSize+1))
	if err != nil {
		return nil, ExitError, fmt.Errorf("read configuration %q: %w", rel, err)
	}
	if len(data) > config.MaxConfigSize {
		return nil, ExitUsage, fmt.Errorf("invalid configuration: %q is larger than %d bytes", rel, config.MaxConfigSize)
	}
	cfg, err := config.Parse(rel, data)
	if err != nil {
		return nil, ExitUsage, fmt.Errorf("invalid configuration:\n%w", err)
	}
	return cfg, ExitOK, nil
}

func isPullRequestEvent(name string) bool {
	return name == "pull_request" || name == "pull_request_target" || name == "merge_group"
}

// rootInsideWorkspace checks that the scan root, with symbolic links
// resolved, is inside the workspace, with its own links resolved.
func rootInsideWorkspace(in *Inputs) error {
	ws, err := filepath.EvalSymlinks(in.Workspace)
	if err != nil {
		return fmt.Errorf("resolve the workspace: %w", err)
	}
	root, err := filepath.EvalSymlinks(in.Root)
	if err != nil {
		return fmt.Errorf("resolve path %q: %w", in.RootRel, err)
	}
	if _, _, err := insideWorkspace(ws, root); err != nil {
		return fmt.Errorf("path %q is a symbolic link, or is inside one, that leads outside the repository checkout; refusing to scan it", in.RootRel)
	}
	return nil
}

// repositoryName is the name shown in reports: owner/name on GitHub.
func repositoryName(env getenv, in *Inputs) string {
	if r := strings.TrimSpace(env("GITHUB_REPOSITORY")); r != "" {
		return r
	}
	return filepath.Base(in.Workspace)
}

func eventName(ev Event) string {
	if ev.Name == "" {
		return "workflow"
	}
	return ev.Name
}

// printError writes err to w, one sanitized line at a time: messages can
// contain file names and git output.
func printError(w io.Writer, err error) {
	for i, line := range strings.Split(err.Error(), "\n") {
		prefix := "agentguard: "
		if i > 0 {
			prefix = "  "
		}
		fmt.Fprintf(w, "%s%s\n", prefix, clean(line))
	}
}

func clean(s string) string { return findings.Sanitize(s, 1000) }
