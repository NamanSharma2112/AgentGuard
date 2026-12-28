package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/discovery"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/reporter"
)

// checkOutput refuses report paths that would change what AgentGuard is
// meant only to read, or write through a link: an agent instruction or
// configuration file (here or in the scanned tree), a symbolic link, or
// anything that is not a regular file.
func checkOutput(output, scanRoot string) error {
	abs, err := filepath.Abs(output)
	if err != nil {
		return fmt.Errorf("--output %q: %w", output, err)
	}
	if discovery.IsAgentFile(abs) {
		return fmt.Errorf("--output %q names an agent instruction or configuration file; AgentGuard never overwrites those", output)
	}
	if root, err := filepath.Abs(scanRoot); err == nil {
		if rel, err := filepath.Rel(root, abs); err == nil && !strings.HasPrefix(rel, "..") && discovery.IsAgentFile(rel) {
			return fmt.Errorf("--output %q is an agent file in the scanned directory; AgentGuard never overwrites those", output)
		}
	}
	info, err := os.Lstat(abs)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		dir, err := os.Stat(filepath.Dir(abs))
		if err != nil || !dir.IsDir() {
			return fmt.Errorf("--output %q: the folder %q does not exist", output, filepath.Dir(output))
		}
		return nil
	case err != nil:
		return fmt.Errorf("--output %q: %w", output, err)
	case info.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("--output %q is a symbolic link; give the real file name", output)
	case !info.Mode().IsRegular():
		return fmt.Errorf("--output %q is not a regular file", output)
	}
	return nil
}

// writeOutput replaces path with data in one step: it writes a temporary
// file next to path and renames it over path, so readers never see half a
// report and a link placed at path in the meantime is replaced, not
// followed.
func writeOutput(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agentguard-report-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// summaryLine is the one-line result printed by --quiet and --output, for
// example "13 findings (7 high, 5 medium, 1 low) in 6 scanned files".
func summaryLine(r reporter.Report, all []findings.Finding, suffix string) string {
	counts := map[findings.Severity]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	var parts []string
	for _, s := range []findings.Severity{findings.SeverityCritical, findings.SeverityHigh,
		findings.SeverityMedium, findings.SeverityLow, findings.SeverityInfo} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], strings.ToLower(s.String())))
		}
	}
	line := fmt.Sprintf("agentguard: %d %s", len(r.Findings), plural(len(r.Findings), "finding", "findings"))
	if len(parts) > 0 {
		line += " (" + strings.Join(parts, ", ") + ")"
	}
	line += fmt.Sprintf(" in %d scanned %s", r.FilesScanned, plural(r.FilesScanned, "file", "files"))
	if r.Hidden > 0 {
		line += fmt.Sprintf("; %d below %s not shown", r.Hidden, strings.ToLower(r.MinSeverity.String()))
	}
	if n := len(r.Suppressed); n > 0 {
		line += fmt.Sprintf("; %d suppressed", n)
	}
	if suffix != "" {
		line += "; " + suffix
	}
	return line
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
