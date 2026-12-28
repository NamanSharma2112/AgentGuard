// Package action runs AgentGuard as a GitHub Action: it reads the Action's
// inputs and the workflow event, decides which files to scan, runs the
// same scanner as the command line and writes the reports.
//
// Everything GitHub-specific lives here. The scanner, rules and reporters
// know nothing about GitHub, so another CI system, or a hosted service,
// can drive them the same way.
package action

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Environment variables the Action's step sets from its inputs. A
// composite action does not pass inputs to its steps automatically, and
// passing them through the environment, rather than writing them into a
// shell command, means no input value is ever parsed as shell syntax.
const (
	envPath      = "AGENTGUARD_PATH"
	envScanMode  = "AGENTGUARD_SCAN_MODE"
	envFailOn    = "AGENTGUARD_FAIL_ON"
	envConfig    = "AGENTGUARD_CONFIG"
	envSARIFFile = "AGENTGUARD_SARIF_FILE"
	envBase      = "AGENTGUARD_BASE"
	envAnnotate  = "AGENTGUARD_ANNOTATIONS"
	envBaseline  = "AGENTGUARD_BASELINE"
	envComments  = "AGENTGUARD_IGNORE_COMMENTS"
)

// Scan modes.
const (
	ModeFull    = "full"    // every agent file in the repository
	ModeChanged = "changed" // agent files that differ from the base commit
)

// DefaultSARIFName is the SARIF file's name when the sarif-file input is
// empty. It is written to the runner's temporary directory, outside the
// checked-out repository.
const DefaultSARIFName = "agentguard-results.sarif"

// Inputs are the validated Action inputs.
type Inputs struct {
	// Workspace is the absolute path of the checked-out repository.
	Workspace string
	// Root is the absolute path of the directory to scan, inside Workspace.
	Root string
	// RootRel is Root relative to Workspace, slash-separated; "" for the
	// workspace itself.
	RootRel string
	// Mode is ModeFull or ModeChanged.
	Mode string
	// FailOn is the lowest severity that fails the step; 0 means none.
	FailOn findings.Severity
	// Config is the configuration file's absolute path, or "".
	Config string
	// SARIFFile is where the SARIF report is written (absolute).
	SARIFFile string
	// Base overrides the base commit taken from the event, or is "".
	Base string
	// Annotations says whether findings become workflow annotations.
	Annotations bool
	// Baseline is the baseline report's absolute path, or "".
	Baseline string
	// IgnoreComments says whether agentguard-ignore comments are honored.
	IgnoreComments bool
}

// getenv reads an environment variable; os.Getenv in production.
type getenv func(string) string

// parseInputs reads and validates the inputs. It reports every problem,
// not only the first, so a misconfigured workflow can be fixed in one go.
func parseInputs(env getenv) (*Inputs, error) {
	var errs []error
	in := &Inputs{}

	in.Workspace = strings.TrimSpace(env("GITHUB_WORKSPACE"))
	if in.Workspace == "" {
		return nil, errors.New("GITHUB_WORKSPACE is not set: run AgentGuard as a step of a GitHub Actions job")
	}
	if !filepath.IsAbs(in.Workspace) {
		return nil, fmt.Errorf("GITHUB_WORKSPACE %q is not an absolute path", in.Workspace)
	}
	in.Workspace = filepath.Clean(in.Workspace)

	var err error
	if in.Root, in.RootRel, err = insideWorkspace(in.Workspace, value(env, envPath, ".")); err != nil {
		errs = append(errs, fmt.Errorf("path: %w", err))
	}

	switch in.Mode = strings.ToLower(value(env, envScanMode, ModeFull)); in.Mode {
	case ModeFull, ModeChanged:
	default:
		errs = append(errs, fmt.Errorf("scan-mode: invalid value %q: want full or changed", in.Mode))
	}

	if failOn := value(env, envFailOn, "high"); !strings.EqualFold(failOn, "none") {
		if in.FailOn, err = findings.ParseSeverity(failOn); err != nil {
			errs = append(errs, fmt.Errorf("fail-on: %w or none", err))
		}
	}

	if c := value(env, envConfig, ""); c != "" {
		if in.Config, _, err = insideWorkspace(in.Workspace, c); err != nil {
			errs = append(errs, fmt.Errorf("config: %w", err))
		}
	}

	if s := value(env, envSARIFFile, ""); s != "" {
		if in.SARIFFile, _, err = insideWorkspace(in.Workspace, s); err != nil {
			errs = append(errs, fmt.Errorf("sarif-file: %w", err))
		}
	} else {
		dir := strings.TrimSpace(env("RUNNER_TEMP"))
		if dir == "" || !filepath.IsAbs(dir) {
			dir = in.Workspace
		}
		in.SARIFFile = filepath.Join(dir, DefaultSARIFName)
	}

	in.Base = value(env, envBase, "")

	switch a := strings.ToLower(value(env, envAnnotate, "true")); a {
	case "true":
		in.Annotations = true
	case "false":
	default:
		errs = append(errs, fmt.Errorf("annotations: invalid value %q: want true or false", a))
	}

	if b := value(env, envBaseline, ""); b != "" {
		if in.Baseline, _, err = insideWorkspace(in.Workspace, b); err != nil {
			errs = append(errs, fmt.Errorf("baseline: %w", err))
		}
	}
	switch c := strings.ToLower(value(env, envComments, "true")); c {
	case "true":
		in.IgnoreComments = true
	case "false":
	default:
		errs = append(errs, fmt.Errorf("ignore-comments: invalid value %q: want true or false", c))
	}
	return in, errors.Join(errs...)
}

// value returns the trimmed variable, or def when it is empty.
func value(env getenv, name, def string) string {
	if v := strings.TrimSpace(env(name)); v != "" {
		return v
	}
	return def
}

// insideWorkspace resolves p, absolute or relative to the workspace, and
// checks that it stays inside the workspace. It returns the absolute path
// and the slash-separated path relative to the workspace ("" for the
// workspace itself). The check is on the text of the path: symbolic links
// are dealt with where files are opened.
func insideWorkspace(workspace, p string) (abs, rel string, err error) {
	if strings.ContainsRune(p, 0) {
		return "", "", errors.New("contains a NUL character")
	}
	abs = p
	if !filepath.IsAbs(p) {
		abs = filepath.Join(workspace, p)
	}
	abs = filepath.Clean(abs)
	r, err := filepath.Rel(workspace, abs)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("%q is outside the repository checkout", p)
	}
	if r == "." {
		r = ""
	}
	return abs, filepath.ToSlash(r), nil
}
