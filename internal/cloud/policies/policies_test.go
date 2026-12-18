package policies

import (
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

func ptr(s string) *string { return &s }

func TestMergeOverrides(t *testing.T) {
	org := &store.Policy{MinSeverity: ptr("low"), DisabledRules: []string{"AG101"}, ScanSchedule: ptr("daily"), DismissMinRole: ptr("admin"), CustomRulesYAML: ptr("")}
	repo := &store.Policy{MinSeverity: ptr("high")}
	e := Merge(org, repo)
	if e.MinSeverity != findings.SeverityHigh || e.ScanSchedule != "daily" || e.DismissMinRole != "admin" || e.DisabledRules[0] != "AG101" {
		t.Fatalf("merged = %+v", e)
	}
	if len(e.Describe()) < 3 {
		t.Fatal("description too short")
	}
}

func TestValidate(t *testing.T) {
	ok := store.Policy{MinSeverity: ptr("medium"), ScanSchedule: ptr("weekly"), DismissMinRole: ptr("member"), DisabledRules: []string{"AG101", "AG005"}}
	if err := Validate(ok, false, false); err != nil {
		t.Fatal(err)
	}
	bad := []store.Policy{
		{MinSeverity: ptr("urgent")},
		{ScanSchedule: ptr("hourly")},
		{DismissMinRole: ptr("viewer")},
		{DisabledRules: []string{"NOPE1"}},
		{CustomRulesYAML: ptr("version: 1\nrules: []\n")}, // plan does not allow
	}
	for i, p := range bad {
		if err := Validate(p, false, false); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if err := Validate(store.Policy{DismissMinRole: ptr("admin")}, true, true); err == nil {
		t.Error("an override set dismiss_min_role")
	}
}

func TestScannerOptionsDisableRules(t *testing.T) {
	opts, keep, err := ScannerOptions(Effective{MinSeverity: findings.SeverityInfo, DisabledRules: []string{"AG101", "AG005"}}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range opts.Rules {
		if r.ID == "AG101" {
			t.Fatal("disabled rule still active")
		}
	}
	if keep(findings.Finding{RuleID: "AG005", Severity: findings.SeverityHigh}) {
		t.Fatal("disabled file check AG005 not filtered")
	}
}

func TestCustomRulesUseScannerValidation(t *testing.T) {
	if _, err := ParseCustomRules("version: 1\nscan:\n  excluded_dirs: [docs]\n"); err == nil || !strings.Contains(err.Error(), "scan") {
		t.Fatalf("scan section accepted: %v", err)
	}
	rs, err := ParseCustomRules("version: 1\nrules:\n  - id: ORG1\n    name: x\n    severity: low\n    confidence: low\n    description: d\n    remediation: r\n    pattern: 'internal'\n")
	if err != nil || len(rs) != 1 {
		t.Fatalf("valid rule: %v %v", rs, err)
	}
}
