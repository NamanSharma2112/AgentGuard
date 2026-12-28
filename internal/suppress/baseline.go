package suppress

import (
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// MaxBaselineSize is the largest baseline file read, in bytes.
const MaxBaselineSize = 32 << 20

// Baseline is a set of findings accepted earlier, read from an AgentGuard
// JSON report. A finding in the current scan is in the baseline when its
// fingerprint is: the same rule, file and text, regardless of line number.
type Baseline struct {
	remaining map[string]int // fingerprint -> uses left
	// Entries is the number of findings the baseline accepts.
	Entries int
	// MinSeverity is the --severity the report was written with. Findings
	// below it were not recorded, so they are not in the baseline.
	MinSeverity string
}

var fingerprintFormat = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ReadBaseline parses an AgentGuard JSON report as a baseline. name is used
// in error messages. The report's findings are accepted, and so are the
// findings it lists as suppressed by an earlier baseline, so a report
// written while a baseline was in use is a complete baseline again.
// Findings suppressed for other reasons are not: their own ignore comment
// or entry decides about them.
func ReadBaseline(name string, data []byte) (*Baseline, error) {
	if len(data) > MaxBaselineSize {
		return nil, fmt.Errorf("baseline %s is %d bytes; the limit is %d", name, len(data), MaxBaselineSize)
	}
	type entry struct {
		Fingerprint string `json:"fingerprint"`
		Suppression *struct {
			Kind string `json:"kind"`
		} `json:"suppression"`
	}
	var report struct {
		SchemaVersion int    `json:"schema_version"`
		Tool          string `json:"tool"`
		Summary       struct {
			MinimumSeverity string `json:"minimum_severity"`
		} `json:"summary"`
		Findings   []entry `json:"findings"`
		Suppressed []entry `json:"suppressed"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("baseline %s is not an AgentGuard JSON report: %s", name, findings.Sanitize(err.Error(), 200))
	}
	if report.Tool != "agentguard" || report.SchemaVersion != 1 {
		return nil, fmt.Errorf("baseline %s is not an AgentGuard JSON report (schema version 1); write one with: agentguard scan --format json --output FILE", name)
	}

	b := &Baseline{remaining: map[string]int{}, MinSeverity: findings.Sanitize(report.Summary.MinimumSeverity, 20)}
	add := func(e entry) error {
		if !fingerprintFormat.MatchString(e.Fingerprint) {
			return fmt.Errorf("baseline %s has a finding without a valid fingerprint; reports from AgentGuard before 1.2.0 have none, so write the baseline again", name)
		}
		b.remaining[e.Fingerprint]++
		b.Entries++
		return nil
	}
	for _, e := range report.Findings {
		if err := add(e); err != nil {
			return nil, err
		}
	}
	for _, e := range report.Suppressed {
		if e.Suppression != nil && e.Suppression.Kind == string(findings.SuppressedByBaseline) {
			if err := add(e); err != nil {
				return nil, err
			}
		}
	}
	return b, nil
}

// Apply marks findings that are in the baseline as suppressed. Each
// baseline entry accepts one finding, so a finding that appears more often
// than before is reported for the extra copies. Findings must have their
// fingerprints set. Findings that are already suppressed are left alone.
func (b *Baseline) Apply(fs []findings.Finding) {
	if b == nil {
		return
	}
	for i := range fs {
		f := &fs[i]
		if f.Suppressed() || b.remaining[f.Fingerprint] == 0 {
			continue
		}
		b.remaining[f.Fingerprint]--
		f.Suppression = &findings.Suppression{Kind: findings.SuppressedByBaseline, Reason: "accepted in the baseline"}
	}
}
