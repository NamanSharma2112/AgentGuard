// Package policies validates organization security policies and turns
// them into scanner options. Custom rules use the open-source scanner's
// YAML rule format and are validated by its own parser (internal/config),
// which compiles patterns with RE2 (linear time, no backtracking) and
// caps their size and cost; nothing in a policy can run code.
package policies

import (
	"fmt"
	"slices"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
	agconfig "github.com/NamanSharma2112/AgentGuard/internal/config"
	"github.com/NamanSharma2112/AgentGuard/internal/discovery"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/rules"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
)

// MaxCustomRulesYAML bounds the stored YAML.
const MaxCustomRulesYAML = 64 << 10

// Effective is a policy with repository overrides applied.
type Effective struct {
	MinSeverity     findings.Severity
	DisabledRules   []string
	CustomRulesYAML string
	ScanSchedule    string
	DismissMinRole  string
}

// Describe explains in plain words what the policy enforces.
func (e Effective) Describe() []string {
	out := []string{fmt.Sprintf("Findings below %s severity are not recorded.", e.MinSeverity)}
	if e.MinSeverity == findings.SeverityInfo {
		out[0] = "Findings of every severity are recorded."
	}
	if len(e.DisabledRules) > 0 {
		out = append(out, "These rules are disabled: "+strings.Join(e.DisabledRules, ", ")+".")
	}
	if strings.TrimSpace(e.CustomRulesYAML) != "" {
		out = append(out, "Custom rules run alongside the built-in rules.")
	}
	switch e.ScanSchedule {
	case "daily", "weekly":
		out = append(out, "Monitored repositories are scanned "+e.ScanSchedule+" in addition to scans on push.")
	default:
		out = append(out, "No scheduled scans; repositories are scanned on push (where the plan allows) and on demand.")
	}
	out = append(out, fmt.Sprintf("Findings can be dismissed or accepted as a risk by %ss and above.", e.DismissMinRole))
	return out
}

// Merge applies a repository override (may be nil) to the organization
// policy.
func Merge(org *store.Policy, repo *store.Policy) Effective {
	e := Effective{MinSeverity: findings.SeverityInfo, ScanSchedule: "off", DismissMinRole: "member"}
	apply := func(p *store.Policy) {
		if p == nil {
			return
		}
		if p.MinSeverity != nil {
			if s, err := findings.ParseSeverity(*p.MinSeverity); err == nil {
				e.MinSeverity = s
			}
		}
		if p.DisabledRules != nil {
			e.DisabledRules = p.DisabledRules
		}
		if p.CustomRulesYAML != nil {
			e.CustomRulesYAML = *p.CustomRulesYAML
		}
		if p.ScanSchedule != nil {
			e.ScanSchedule = *p.ScanSchedule
		}
		if p.DismissMinRole != nil {
			e.DismissMinRole = *p.DismissMinRole
		}
	}
	apply(org)
	apply(repo)
	return e
}

// KnownRuleIDs lists every built-in rule ID, including the scanner's file
// checks.
func KnownRuleIDs() []string {
	var ids []string
	for _, r := range rules.Builtin() {
		ids = append(ids, r.ID)
	}
	for _, r := range scanner.FileRules() {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	return ids
}

// ParseCustomRules validates custom rules YAML in the scanner's
// configuration format. Only "version" and "rules" may appear: scan
// settings (file size, excluded directories) are managed by Cloud so a
// policy cannot hide files from scans.
func ParseCustomRules(yamlText string) ([]rules.Rule, error) {
	if strings.TrimSpace(yamlText) == "" {
		return nil, nil
	}
	if len(yamlText) > MaxCustomRulesYAML {
		return nil, fmt.Errorf("custom rules are %d bytes; the limit is %d", len(yamlText), MaxCustomRulesYAML)
	}
	cfg, err := agconfig.Parse("custom rules", []byte(yamlText))
	if err != nil {
		return nil, err
	}
	def := agconfig.Default()
	if cfg.MaxFileSize != def.MaxFileSize || !slices.Equal(cfg.ExcludedDirs, def.ExcludedDirs) {
		return nil, fmt.Errorf("custom rules: the \"scan\" section is not allowed in Cloud policies; scan settings are managed by AgentGuard Cloud")
	}
	known := map[string]bool{}
	for _, id := range KnownRuleIDs() {
		known[id] = true
	}
	for _, r := range cfg.CustomRules {
		if known[r.ID] {
			return nil, fmt.Errorf("custom rules: %s is a built-in rule ID; choose another", r.ID)
		}
	}
	return cfg.CustomRules, nil
}

// Validate checks a policy before it is saved. isOverride limits which
// fields may be set; customRulesAllowed reflects the plan.
func Validate(p store.Policy, isOverride, customRulesAllowed bool) error {
	if p.MinSeverity != nil {
		if _, err := findings.ParseSeverity(*p.MinSeverity); err != nil {
			return err
		}
	}
	if p.ScanSchedule != nil && !slices.Contains([]string{"off", "daily", "weekly"}, *p.ScanSchedule) {
		return fmt.Errorf("scan_schedule must be off, daily or weekly")
	}
	if p.DismissMinRole != nil {
		if isOverride {
			return fmt.Errorf("dismiss_min_role can only be set on the organization policy")
		}
		if !slices.Contains([]string{"owner", "admin", "member"}, *p.DismissMinRole) {
			return fmt.Errorf("dismiss_min_role must be owner, admin or member")
		}
	}
	if len(p.DisabledRules) > 200 {
		return fmt.Errorf("too many disabled rules")
	}
	known := map[string]bool{}
	for _, id := range KnownRuleIDs() {
		known[id] = true
	}
	var custom []rules.Rule
	if p.CustomRulesYAML != nil && strings.TrimSpace(*p.CustomRulesYAML) != "" {
		if !customRulesAllowed {
			return ErrCustomRulesNotInPlan
		}
		var err error
		custom, err = ParseCustomRules(*p.CustomRulesYAML)
		if err != nil {
			return err
		}
	}
	for _, r := range custom {
		known[r.ID] = true
	}
	for _, id := range p.DisabledRules {
		if !known[id] {
			return fmt.Errorf("disabled_rules: unknown rule %q", id)
		}
	}
	return nil
}

// ErrCustomRulesNotInPlan is returned when the plan lacks custom rules.
var ErrCustomRulesNotInPlan = fmt.Errorf("custom rules are not included in this organization's plan")

// ScannerOptions builds the options for the shared scanner and a filter
// for its results. The rule set is the scanner's own built-in rules plus
// the policy's custom rules, minus disabled rules.
func ScannerOptions(e Effective, maxFileBytes int64) (scanner.Options, func(findings.Finding) bool, error) {
	custom, err := ParseCustomRules(e.CustomRulesYAML)
	if err != nil {
		return scanner.Options{}, nil, fmt.Errorf("the saved custom rules are no longer valid: %w", err)
	}
	disabled := map[string]bool{}
	for _, id := range e.DisabledRules {
		disabled[id] = true
	}
	all := append(rules.Builtin(), custom...)
	active := make([]rules.Rule, 0, len(all))
	for _, r := range all {
		if !disabled[r.ID] {
			active = append(active, r)
		}
	}
	opts := scanner.Options{
		MaxFileSize:  maxFileBytes,
		Rules:        active,
		ExcludedDirs: discovery.DefaultExcludedDirs(),
	}
	keep := func(f findings.Finding) bool {
		// File checks (AG001-AG005) are reported by the scanner itself and
		// can only be filtered after the scan.
		return !disabled[f.RuleID] && f.Severity.AtLeast(e.MinSeverity)
	}
	return opts, keep, nil
}
