// Package scanner runs a complete scan: it finds agent files, reads them
// safely and applies the detection rules.
//
// A file that cannot be fully inspected is reported as a finding, never
// skipped silently: a scan that quietly ignores a file would look the same
// as one that checked it and found nothing.
package scanner

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/discovery"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/reader"
	"github.com/NamanSharma2112/AgentGuard/internal/rules"
	"github.com/NamanSharma2112/AgentGuard/internal/suppress"
)

// Options configure a scan. The zero value uses the defaults.
type Options struct {
	// MaxFileSize is the per-file read limit in bytes. Zero means
	// reader.DefaultMaxFileSize.
	MaxFileSize int64
	// Rules are applied to each file. Nil means rules.Builtin().
	Rules []rules.Rule
	// ExcludedDirs are directory names not scanned. Nil means
	// discovery.DefaultExcludedDirs; an empty, non-nil slice excludes nothing.
	ExcludedDirs []string
	// Only, when not nil, limits the scan to these files: slash-separated
	// paths relative to the root, such as the files a pull request
	// changed. It narrows discovery and never widens it: a path is scanned
	// only if discovery finds it as an agent file or link, so a listed
	// path that is not an agent file, does not exist (a deleted file) or
	// lies in an excluded directory is ignored. An empty, non-nil slice
	// scans nothing.
	Only []string
	// MaxFiles is the most agent files and links a scan accepts; a tree
	// with more fails with discovery.ErrTooManyFiles rather than being
	// scanned in part. Zero means discovery.DefaultMaxFiles; negative means
	// no limit.
	MaxFiles int
	// Context, when set, bounds the scan: once it is done (for example
	// after context.WithTimeout), Scan stops between files and returns the
	// context's error rather than a partial result.
	Context context.Context
	// IgnoreComments makes agentguard-ignore comments in Markdown and text
	// agent files suppress the findings they cover (see package suppress),
	// and reports comments that cannot be used (AG006). Off by default:
	// the comments are written by whoever controls the scanned files.
	IgnoreComments bool
}

// Result is the outcome of a scan.
type Result struct {
	// Files lists every agent file found (within Options.Only, if set),
	// scanned or not, as slash-separated paths relative to the root.
	Files []string
	// Scanned counts the files whose content the rules inspected.
	Scanned int
	// Findings are in canonical order (see findings.Normalize), with
	// fingerprints set. Suppressed findings are included, marked.
	Findings []findings.Finding
}

// Scan scans the repository at root. It returns an error only when the
// scan as a whole cannot run, for example when root does not exist or a
// directory cannot be listed; problems with single files are findings.
func Scan(root string, opts Options) (*Result, error) {
	if opts.MaxFileSize == 0 {
		opts.MaxFileSize = reader.DefaultMaxFileSize
	}
	if opts.Rules == nil {
		opts.Rules = rules.Builtin()
	}

	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	found, err := discovery.Discover(root, discovery.Options{
		ExcludedDirs: opts.ExcludedDirs, MaxFiles: opts.MaxFiles, Context: ctx,
	})
	if err != nil {
		return nil, err
	}
	// Open the directory discovery walked, not root again: root may be a
	// symbolic link that has been changed since.
	r, err := reader.Open(found.Root, opts.MaxFileSize)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	if opts.Only != nil {
		keep := make(map[string]bool, len(opts.Only))
		for _, p := range opts.Only {
			keep[p] = true
		}
		inScope := func(p string) bool { return keep[filepath.ToSlash(p)] }
		found.Files = slices.DeleteFunc(found.Files, func(p string) bool { return !inScope(p) })
		found.Links = slices.DeleteFunc(found.Links, func(p string) bool { return !inScope(p) })
	}

	result := &Result{}
	var all []findings.Finding
	for _, link := range found.Links {
		all = append(all, linkFinding(found.Root, link))
	}
	for _, path := range found.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := filepath.ToSlash(path)
		result.Files = append(result.Files, name)

		f, err := r.Read(path)
		if err != nil {
			all = append(all, readFailure(name, err))
			continue
		}
		switch {
		case f.Binary:
			all = append(all, fileFinding(ruleBinary, name, ""))
		case !f.ValidUTF8:
			all = append(all, fileFinding(ruleInvalidUTF8, name, ""))
		}
		// Unusual content is still scanned: instructions can hide next to
		// a NUL byte as easily as anywhere else.
		found := rules.Run(opts.Rules, name, f.Content)
		if opts.IgnoreComments {
			found = append(found, ApplyIgnoreComments(name, f.Content, found)...)
		}
		all = append(all, found...)
		result.Scanned++
	}
	result.Findings = findings.Normalize(all)
	findings.SetFingerprints(result.Findings)
	return result, nil
}

// ApplyIgnoreComments marks the findings of one file that its
// agentguard-ignore comments cover, and returns a finding (AG006) for each
// comment that cannot be used. Only Markdown and text instruction files
// take ignore comments: JSON has no comments, and text shaped like one
// inside a JSON string must not silence anything.
func ApplyIgnoreComments(name string, content []byte, fs []findings.Finding) []findings.Finding {
	if rules.TargetOf(name) != rules.TargetInstructions {
		return nil
	}
	comments, problems := suppress.ParseComments(string(content))
	suppress.ApplyComments(fs, comments)
	var out []findings.Finding
	for _, p := range problems {
		f := fileFinding(ruleBadIgnore, name, p.Detail)
		f.Line, f.Column, f.Evidence = p.Line, p.Column, rules.RedactSecrets(p.Text)
		out = append(out, f)
	}
	return out
}

func readFailure(name string, err error) findings.Finding {
	if errors.Is(err, reader.ErrTooLarge) {
		return fileFinding(ruleTooLarge, name, "")
	}
	reason := err.Error()
	switch {
	case errors.Is(err, fs.ErrPermission):
		reason = "permission denied"
	case errors.Is(err, fs.ErrNotExist):
		reason = "the file disappeared during the scan"
	case errors.Is(err, reader.ErrChanged):
		reason = "the file was replaced while it was being opened"
	case errors.Is(err, reader.ErrNotRegular):
		reason = "it is not a regular file"
	}
	return fileFinding(ruleUnreadable, name, "the file was not scanned: "+reason)
}

func linkFinding(root, link string) findings.Finding {
	name := filepath.ToSlash(link)
	// Readlink only reads the link itself; the target is never opened.
	target, err := os.Readlink(filepath.Join(root, link))
	if err != nil {
		return fileFinding(ruleSymlink, name, "the link's target could not be read")
	}
	detail := "points to " + target
	if escapesRoot(link, target) {
		detail += ", outside the repository"
	}
	f := fileFinding(ruleSymlink, name, detail+"; the target was not scanned")
	f.Evidence = findings.Sanitize(name+" -> "+target, findings.DefaultEvidenceLength)
	return f
}

// escapesRoot reports whether a link's target lies outside the scan root,
// judged from the text of the target alone.
func escapesRoot(link, target string) bool {
	if filepath.IsAbs(target) || strings.HasPrefix(target, `\`) || filepath.VolumeName(target) != "" {
		return true
	}
	joined := filepath.Join(filepath.Dir(link), target)
	return joined == ".." || strings.HasPrefix(joined, ".."+string(filepath.Separator))
}

const maxDetailLength = 200

// fileFinding reports a problem with a whole file. Line and Column are 0
// because the finding is about the file, not a place in it.
func fileFinding(rule rules.Rule, path, detail string) findings.Finding {
	return findings.Finding{
		RuleID:      rule.ID,
		Title:       rule.Title,
		Description: rule.Description,
		Detail:      findings.Sanitize(detail, maxDetailLength),
		Severity:    rule.Severity,
		Confidence:  rule.Confidence,
		File:        path,
		Remediation: rule.Remediation,
	}
}

// Rules the scanner itself reports. They have no Check function: they
// describe what happened while reading files, not patterns in content.
var (
	ruleTooLarge = rules.Rule{
		ID:          "AG001",
		Title:       "Agent file too large to scan",
		Category:    rules.CategoryCoverage,
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceHigh,
		Description: "The file is larger than the size limit, so its content was not checked. Instruction files are normally small, and padding a file is a simple way to push instructions past a scanner's limit.",
		Remediation: "Review the file by hand, or raise the size limit if the file is legitimately large.",
	}
	ruleUnreadable = rules.Rule{
		ID:          "AG002",
		Title:       "Agent file could not be read",
		Category:    rules.CategoryCoverage,
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceHigh,
		Description: "AgentGuard could not read the file, so its content was not checked. An agent running with different permissions may still load it.",
		Remediation: "Fix the file's permissions or type and scan again.",
	}
	ruleBinary = rules.Rule{
		ID:          "AG003",
		Title:       "Agent file contains binary data",
		Category:    rules.CategoryCoverage,
		Severity:    findings.SeverityLow,
		Confidence:  findings.ConfidenceHigh,
		Description: "The file contains NUL bytes, which text instruction files never need. Editors and diff views may stop displaying the file at that point, hiding what follows. The content was still scanned.",
		Remediation: "Remove the binary data; instruction files should be plain text.",
	}
	ruleInvalidUTF8 = rules.Rule{
		ID:          "AG004",
		Title:       "Agent file is not valid UTF-8",
		Category:    rules.CategoryCoverage,
		Severity:    findings.SeverityLow,
		Confidence:  findings.ConfidenceHigh,
		Description: "The file contains byte sequences that are not valid UTF-8. Different tools repair or display them differently, so what a reviewer sees may differ from what the agent receives. The content was still scanned.",
		Remediation: "Re-save the file as UTF-8.",
	}
	ruleBadIgnore = rules.Rule{
		ID:          "AG006",
		Title:       "Ignore comment cannot be used",
		Category:    rules.CategoryCoverage,
		Severity:    findings.SeverityLow,
		Confidence:  findings.ConfidenceHigh,
		Description: "An agentguard-ignore comment is malformed: it names no rule, gives no reason, is not closed, covers no line, or ends a block that was never started. It suppresses nothing, so the findings it was meant for are reported as usual.",
		Remediation: "Write it as <!-- agentguard-ignore AG401: why this is safe --> directly above the line it is for, or pair agentguard-ignore-start with agentguard-ignore-end.",
	}
	ruleSymlink = rules.Rule{
		ID:          "AG005",
		Title:       "Agent file or folder is a symbolic link",
		Category:    rules.CategoryCoverage,
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceHigh,
		Description: "AgentGuard never follows symbolic links, so the target was not scanned. An agent that follows the link loads whatever it points to, which can be outside the repository and can change without any commit.",
		Remediation: "Replace the link with the file itself, or scan the target separately.",
	}
)

// FileRules describes the findings the scanner reports about files it
// could not fully inspect, for listing alongside the detection rules.
func FileRules() []rules.Rule {
	return []rules.Rule{ruleTooLarge, ruleUnreadable, ruleBinary, ruleInvalidUTF8, ruleSymlink, ruleBadIgnore}
}
