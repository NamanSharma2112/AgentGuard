// Package config loads an AgentGuard configuration file: scan settings and
// custom detection rules.
//
// A configuration only describes what to look for. Custom rules are
// regular expressions run by Go's regexp package (RE2), which has no
// backreferences, lookaround or callbacks, so a configuration file cannot
// make AgentGuard run code. Its size and the cost of its patterns are
// limited so that a careless rule cannot make scans unreasonably slow.
//
// AgentGuard reads a configuration only when one is named explicitly. It
// never picks one up from the repository being scanned: a hostile
// repository could otherwise ship a configuration that excludes its own
// malicious files.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/NamanSharma2112/AgentGuard/internal/discovery"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/reader"
	"github.com/NamanSharma2112/AgentGuard/internal/rules"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
	"github.com/NamanSharma2112/AgentGuard/internal/suppress"
)

// Limits on a configuration file. Pattern cost is counted in compiled
// regexp instructions: in the worst case, matching takes roughly 7 ms per
// instruction for each MiB scanned, so the limits keep a full 1 MiB file
// to a few seconds per rule and about 20 seconds for all custom rules.
const (
	MaxConfigSize    = 1 << 20  // bytes in the configuration file
	MaxFileSizeLimit = 16 << 20 // largest allowed scan.max_file_size
	MaxCustomRules   = 100
	MaxPatternLength = 1000 // bytes in one pattern
	MaxPatternCost   = 500  // compiled instructions in one pattern
	MaxTotalCost     = 3000 // compiled instructions in all enabled patterns

	maxExcludedDirs  = 100
	maxIgnores       = 100 // ignore entries
	maxIgnoreRules   = 50  // rule IDs in one ignore entry
	maxIgnorePaths   = 100 // path patterns in one ignore entry
	maxNameLength    = 100
	maxTextLength    = 1000 // description and remediation
	supportedVersion = 1
)

// Config is a validated configuration.
type Config struct {
	// MaxFileSize is the per-file read limit in bytes.
	MaxFileSize int64
	// ExcludedDirs are directory names not scanned.
	ExcludedDirs []string
	// CustomRules are the enabled custom rules, in file order.
	CustomRules []rules.Rule
	// DisabledRules are the IDs of custom rules with "enabled: false".
	DisabledRules []string
	// Ignores accept findings by rule and path, each for a stated reason.
	Ignores []suppress.Ignore
	// Severity overrides the severity of rules' findings, by rule ID.
	Severity map[string]findings.Severity
}

// Default returns the configuration used when no file is given.
func Default() *Config {
	return &Config{
		MaxFileSize:  reader.DefaultMaxFileSize,
		ExcludedDirs: discovery.DefaultExcludedDirs(),
	}
}

// Rules returns the built-in rules followed by the enabled custom rules.
func (c *Config) Rules() []rules.Rule {
	return append(rules.Builtin(), c.CustomRules...)
}

// Load reads and validates the configuration file at path.
func Load(path string) (*Config, error) {
	// Check the type before opening: opening a named pipe would block.
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("configuration %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("configuration %q is not a regular file", path)
	}
	if info.Size() > MaxConfigSize {
		return nil, fmt.Errorf("configuration %q is %d bytes; the limit is %d", path, info.Size(), MaxConfigSize)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("configuration %q: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("configuration %q: %w", path, err)
	}
	return Parse(path, data)
}

// Parse validates a configuration. name is used in error messages. Every
// problem found is reported, each with its line number.
func Parse(name string, data []byte) (*Config, error) {
	if len(data) > MaxConfigSize {
		return nil, fmt.Errorf("%s: the file is %d bytes; the limit is %d", name, len(data), MaxConfigSize)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: the file is empty; it needs at least \"version: 1\"", name)
		}
		return nil, fmt.Errorf("%s: invalid YAML: %s", name, clean(strings.TrimPrefix(err.Error(), "yaml: ")))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: the file must hold a single YAML document", name)
	}

	if len(doc.Content) == 0 {
		return nil, fmt.Errorf("%s: the file is empty; it needs at least \"version: 1\"", name)
	}
	p := &parser{name: name}
	cfg := p.config(doc.Content[0])
	if err := p.err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

type parser struct {
	name string
	errs []lineError
}

// lineError is a problem at a line of the configuration file.
type lineError struct {
	line int
	msg  string
}

func (e lineError) Error() string { return e.msg }

func (p *parser) errorf(n *yaml.Node, format string, args ...any) {
	p.errs = append(p.errs, lineError{n.Line, fmt.Sprintf("%s:%d: %s", p.name, n.Line, fmt.Sprintf(format, args...))})
}

// err returns every problem found, in file order.
func (p *parser) err() error {
	slices.SortStableFunc(p.errs, func(a, b lineError) int { return a.line - b.line })
	errs := make([]error, len(p.errs))
	for i, e := range p.errs {
		errs[i] = e
	}
	return errors.Join(errs...)
}

func (p *parser) config(root *yaml.Node) *Config {
	cfg := Default()
	fields, ok := p.mapping(root, "the configuration", "version", "scan", "rules", "ignore", "severity")
	if !ok {
		return cfg
	}

	if v, ok := fields["version"]; !ok {
		p.errorf(root, "missing \"version: %d\"", supportedVersion)
	} else if n, ok := p.integer(v, "version"); ok && n != supportedVersion {
		p.errorf(v, "unsupported version %d; this AgentGuard reads version %d", n, supportedVersion)
	}
	if scan, ok := fields["scan"]; ok {
		p.scan(scan, cfg)
	}
	if list, ok := fields["rules"]; ok {
		p.rules(list, cfg)
	}
	// Ignore entries and overrides may name custom rules, so they are read
	// after the rules.
	known := knownRuleIDs(cfg)
	if list, ok := fields["ignore"]; ok {
		p.ignores(list, cfg, known)
	}
	if m, ok := fields["severity"]; ok {
		p.severity(m, cfg, known)
	}
	return cfg
}

// knownRuleIDs returns the upper-cased IDs of the file checks, the built-in
// rules and the configuration's custom rules, enabled or not.
func knownRuleIDs(cfg *Config) map[string]bool {
	known := make(map[string]bool)
	for _, r := range append(append(scanner.FileRules(), rules.Builtin()...), cfg.CustomRules...) {
		known[strings.ToUpper(r.ID)] = true
	}
	for _, id := range cfg.DisabledRules {
		known[strings.ToUpper(id)] = true
	}
	return known
}

// ruleID reads one rule ID and checks that it names a rule.
func (p *parser) ruleID(n *yaml.Node, label string, known map[string]bool) (string, bool) {
	id, ok := p.text(n, label)
	switch {
	case !ok:
		return "", false
	case !known[strings.ToUpper(id)]:
		p.errorf(n, "%s: no rule has the ID %q; run 'agentguard rules list' to see them", label, clean(id))
		return "", false
	}
	return id, true
}

// ignores reads the ignore list:
//
//	ignore:
//	  - rules: [AG401, AG402]
//	    paths: ["docs/security/**"]   # optional; default: every file
//	    reason: Security docs quote real attacks.
func (p *parser) ignores(n *yaml.Node, cfg *Config, known map[string]bool) {
	items, ok := p.sequence(n, "ignore")
	if !ok {
		return
	}
	if len(items) > maxIgnores {
		p.errorf(n, "ignore lists %d entries; the limit is %d", len(items), maxIgnores)
		return
	}
	for i, item := range items {
		label := fmt.Sprintf("ignore[%d]", i)
		fields, ok := p.mapping(item, label, "rules", "paths", "reason")
		if !ok {
			continue
		}
		errCount := len(p.errs)
		var ig suppress.Ignore

		switch v, ok := fields["rules"]; {
		case !ok:
			p.errorf(item, "%s: missing \"rules\", the rule IDs to ignore", label)
		case v.Kind == yaml.ScalarNode:
			if id, ok := p.ruleID(v, label+".rules", known); ok {
				ig.Rules = append(ig.Rules, id)
			}
		default:
			ids, ok := p.sequence(v, label+".rules")
			switch {
			case !ok:
			case len(ids) == 0:
				p.errorf(v, "%s: rules is empty; name at least one rule", label)
			case len(ids) > maxIgnoreRules:
				p.errorf(v, "%s: rules lists %d IDs; the limit is %d", label, len(ids), maxIgnoreRules)
			default:
				for _, idNode := range ids {
					if id, ok := p.ruleID(idNode, label+".rules", known); ok {
						ig.Rules = append(ig.Rules, id)
					}
				}
			}
		}

		if v, ok := fields["paths"]; ok {
			patterns, ok := p.sequence(v, label+".paths")
			switch {
			case !ok:
			case len(patterns) == 0:
				p.errorf(v, "%s: paths is empty; leave it out to ignore the rules in every file", label)
			case len(patterns) > maxIgnorePaths:
				p.errorf(v, "%s: paths lists %d patterns; the limit is %d", label, len(patterns), maxIgnorePaths)
			default:
				for _, pn := range patterns {
					pattern, ok := p.text(pn, label+".paths")
					if !ok {
						continue
					}
					if err := suppress.CheckPattern(pattern); err != nil {
						p.errorf(pn, "%s: path pattern %q: %v", label, clean(pattern), err)
						continue
					}
					ig.Paths = append(ig.Paths, pattern)
				}
			}
		}

		switch v, ok := fields["reason"]; {
		case !ok:
			p.errorf(item, "%s: missing \"reason\"; say why these findings are safe to ignore", label)
		default:
			reason, ok := p.text(v, label+".reason")
			reason = strings.TrimSpace(reason)
			switch {
			case !ok:
			case reason == "":
				p.errorf(v, "%s: reason is empty", label)
			case len(reason) > suppress.MaxReasonLength:
				p.errorf(v, "%s: reason is %d bytes; the limit is %d", label, len(reason), suppress.MaxReasonLength)
			default:
				ig.Reason = findings.Sanitize(reason, suppress.MaxReasonLength)
			}
		}
		if len(p.errs) == errCount {
			cfg.Ignores = append(cfg.Ignores, ig)
		}
	}
}

// severity reads severity overrides:
//
//	severity:
//	  AG603: high
func (p *parser) severity(n *yaml.Node, cfg *Config, known map[string]bool) {
	if !p.notAlias(n, "severity") {
		return
	}
	if n.Kind != yaml.MappingNode {
		p.errorf(n, "severity must be a mapping of rule IDs to severities, such as \"AG603: high\"")
		return
	}
	cfg.Severity = make(map[string]findings.Severity)
	seen := make(map[string]int)
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if !p.notAlias(key, "severity") || !p.notAlias(value, "severity") {
			continue
		}
		id, ok := p.ruleID(key, "severity", known)
		if !ok {
			continue
		}
		if line, dup := seen[strings.ToUpper(id)]; dup {
			p.errorf(key, "severity: rule %q is listed twice (first on line %d)", clean(id), line)
			continue
		}
		seen[strings.ToUpper(id)] = key.Line
		text, ok := p.text(value, "severity."+id)
		if !ok {
			continue
		}
		level, err := findings.ParseSeverity(text)
		if err != nil {
			p.errorf(value, "severity.%s: %q must be one of info, low, medium, high, critical", clean(id), clean(text))
			continue
		}
		cfg.Severity[id] = level
	}
}

func (p *parser) scan(n *yaml.Node, cfg *Config) {
	fields, ok := p.mapping(n, "scan", "max_file_size", "excluded_directories")
	if !ok {
		return
	}
	if v, ok := fields["max_file_size"]; ok {
		if size, ok := p.integer(v, "max_file_size"); ok {
			if size < 1 || size > MaxFileSizeLimit {
				p.errorf(v, "max_file_size must be between 1 and %d bytes, got %d", MaxFileSizeLimit, size)
			} else {
				cfg.MaxFileSize = size
			}
		}
	}
	if v, ok := fields["excluded_directories"]; ok {
		items, ok := p.sequence(v, "excluded_directories")
		if !ok {
			return
		}
		if len(items) > maxExcludedDirs {
			p.errorf(v, "excluded_directories lists %d names; the limit is %d", len(items), maxExcludedDirs)
			return
		}
		// The list replaces the defaults, so an empty list scans everything.
		dirs := []string{}
		for _, item := range items {
			dir, ok := p.text(item, "an excluded directory")
			switch {
			case !ok:
			case dir == "" || dir == "." || dir == ".." || strings.ContainsAny(dir, `/\`) || len(dir) > 255:
				p.errorf(item, "excluded directory %q must be a single directory name, such as node_modules", dir)
			case slices.Contains(dirs, dir):
				p.errorf(item, "excluded directory %q is listed twice", dir)
			default:
				dirs = append(dirs, dir)
			}
		}
		cfg.ExcludedDirs = dirs
	}
}

var (
	ruleIDFormat = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	reservedID   = regexp.MustCompile(`(?i)^AG\d+$`)
)

func (p *parser) rules(n *yaml.Node, cfg *Config) {
	items, ok := p.sequence(n, "rules")
	if !ok {
		return
	}
	if len(items) > MaxCustomRules {
		p.errorf(n, "%d rules defined; the limit is %d", len(items), MaxCustomRules)
		return
	}

	seen := make(map[string]int) // lowercase ID -> line
	totalCost := 0
	for i, item := range items {
		label := fmt.Sprintf("rules[%d]", i)
		r, enabled, cost, ok := p.rule(item, label)
		if !ok {
			continue
		}
		key := strings.ToLower(r.ID)
		if line, dup := seen[key]; dup {
			p.errorf(item, "%s (%s): rule ID %q is already used on line %d", label, clean(r.ID), r.ID, line)
			continue
		}
		seen[key] = item.Line
		if !enabled {
			cfg.DisabledRules = append(cfg.DisabledRules, r.ID)
			continue
		}
		totalCost += cost
		cfg.CustomRules = append(cfg.CustomRules, r)
	}
	if totalCost > MaxTotalCost {
		p.errorf(n, "the enabled rules' patterns are too expensive together (cost %d, limit %d); simplify or disable some rules", totalCost, MaxTotalCost)
	}
}

// rule parses one custom rule. It reports problems itself and returns
// ok=false if there were any.
func (p *parser) rule(n *yaml.Node, label string) (r rules.Rule, enabled bool, cost int, ok bool) {
	fields, ok := p.mapping(n, label, "id", "name", "description", "severity", "confidence", "pattern", "flags", "enabled", "remediation")
	if !ok {
		return r, false, 0, false
	}
	errCount := len(p.errs)

	// required returns a required text field, reporting it if missing.
	required := func(key string) (*yaml.Node, string) {
		v, ok := fields[key]
		if !ok {
			p.errorf(n, "%s: missing %q", label, key)
			return nil, ""
		}
		text, _ := p.text(v, label+"."+key)
		return v, text
	}
	optional := func(key string, limit int) string {
		v, ok := fields[key]
		if !ok {
			return ""
		}
		text, _ := p.text(v, label+"."+key)
		if len(text) > limit {
			p.errorf(v, "%s: %s is %d bytes; the limit is %d", label, key, len(text), limit)
		}
		return text
	}

	idNode, id := required("id")
	if idNode != nil {
		label = fmt.Sprintf("%s (%s)", label, clean(id))
		switch {
		case !ruleIDFormat.MatchString(id):
			p.errorf(idNode, "%s: rule ID %q must start with a letter and use only letters, digits, '.', '_' and '-' (at most 64)", label, id)
		case reservedID.MatchString(id):
			p.errorf(idNode, "%s: rule IDs like %q are reserved for built-in rules; use your own prefix, such as CUSTOM001", label, id)
		}
	}

	nameNode, name := required("name")
	if nameNode != nil && (name == "" || len(name) > maxNameLength) {
		p.errorf(nameNode, "%s: name must be 1 to %d bytes long", label, maxNameLength)
	}

	sevNode, sevText := required("severity")
	severity, err := findings.ParseSeverity(sevText)
	if sevNode != nil && err != nil {
		p.errorf(sevNode, "%s: severity %q must be one of info, low, medium, high, critical", label, sevText)
	}
	confNode, confText := required("confidence")
	confidence, err := findings.ParseConfidence(confText)
	if confNode != nil && err != nil {
		p.errorf(confNode, "%s: confidence %q must be one of low, medium, high", label, confText)
	}

	patternNode, pattern := required("pattern")
	flags := ""
	if v, ok := fields["flags"]; ok {
		flags, _ = p.text(v, label+".flags")
	}
	var re *regexp.Regexp
	if patternNode != nil {
		re, cost, err = compilePattern(pattern, flags)
		if err != nil {
			p.errorf(patternNode, "%s: %v", label, err)
		}
	}

	enabled = true
	if v, ok := fields["enabled"]; ok {
		if err := v.Decode(&enabled); err != nil || v.Tag != "!!bool" {
			p.errorf(v, "%s: enabled must be true or false", label)
		}
	}

	description := optional("description", maxTextLength)
	remediation := optional("remediation", maxTextLength)
	if remediation == "" {
		remediation = "Review the matched text and remove it if it is not intended."
	}

	if len(p.errs) > errCount {
		return r, false, 0, false
	}
	return rules.Rule{
		ID:          id,
		Title:       name,
		Category:    rules.CategoryCustom,
		Severity:    severity,
		Confidence:  confidence,
		Description: description,
		Remediation: remediation,
		Target:      rules.TargetAll,
		Check:       patternCheck(re),
	}, enabled, cost, true
}

// compilePattern checks and compiles a custom rule's pattern. It returns
// the pattern's cost in compiled instructions.
func compilePattern(pattern, flags string) (*regexp.Regexp, int, error) {
	if pattern == "" {
		return nil, 0, errors.New("pattern is empty")
	}
	if len(pattern) > MaxPatternLength {
		return nil, 0, fmt.Errorf("pattern is %d bytes; the limit is %d", len(pattern), MaxPatternLength)
	}
	for i, f := range flags {
		if !strings.ContainsRune("imsU", f) || strings.ContainsRune(flags[:i], f) {
			return nil, 0, fmt.Errorf("flags %q: each flag may appear once and must be one of i (ignore case), m (multi-line), s (dot matches newline), U (ungreedy)", flags)
		}
	}
	full := pattern
	if flags != "" {
		full = "(?" + flags + ")" + pattern
	}

	// Compile the way regexp does, to measure the program it would run.
	parsed, err := syntax.Parse(full, syntax.Perl)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid pattern: %s", clean(err.Error()))
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, 0, fmt.Errorf("invalid pattern: %s", clean(err.Error()))
	}
	cost := len(prog.Inst)
	if cost > MaxPatternCost {
		return nil, 0, fmt.Errorf("pattern is too expensive to run (cost %d, limit %d); large repeats such as .{0,1000} are the usual cause, so narrow them", cost, MaxPatternCost)
	}

	re, err := regexp.Compile(full)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid pattern: %s", clean(err.Error()))
	}
	if re.MatchString("") {
		return nil, 0, errors.New("pattern matches empty text, so it would match everywhere")
	}
	return re, cost, nil
}

// patternCheck returns a Check function for a custom rule.
func patternCheck(re *regexp.Regexp) func(rules.Document) []rules.Match {
	return func(doc rules.Document) []rules.Match {
		var out []rules.Match
		for _, loc := range re.FindAllStringIndex(doc.Text, -1) {
			if loc[0] == loc[1] {
				continue // zero-width matches, such as \b, mark no text
			}
			out = append(out, rules.Match{Offset: loc[0], Length: loc[1] - loc[0]})
		}
		return out
	}
}

// --- YAML helpers -----------------------------------------------------------

// mapping checks that n is a mapping with only the allowed keys, each once,
// and returns its values by key. ok is false only if n is not a mapping.
// Unknown keys are errors: a misspelled "patern" must not silently produce
// a rule that never runs.
func (p *parser) mapping(n *yaml.Node, what string, allowed ...string) (map[string]*yaml.Node, bool) {
	if !p.notAlias(n, what) {
		return nil, false
	}
	if n.Kind != yaml.MappingNode {
		p.errorf(n, "%s must be a mapping of keys to values", what)
		return nil, false
	}
	// Problems with single keys are recorded and the rest of the mapping is
	// still read, so one run reports every mistake in the file.
	fields := make(map[string]*yaml.Node)
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if !p.notAlias(key, what) || !p.notAlias(value, what) {
			continue
		}
		if first, dup := fields[key.Value]; dup {
			p.errorf(key, "%s: key %q is repeated (first used on line %d)", what, clean(key.Value), first.Line)
			continue
		}
		if !slices.Contains(allowed, key.Value) {
			p.errorf(key, "%s: unknown key %q; expected one of %s", what, clean(key.Value), strings.Join(allowed, ", "))
			continue
		}
		fields[key.Value] = value
	}
	return fields, true
}

func (p *parser) sequence(n *yaml.Node, what string) ([]*yaml.Node, bool) {
	if !p.notAlias(n, what) {
		return nil, false
	}
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "%s must be a list", what)
		return nil, false
	}
	return n.Content, true
}

func (p *parser) text(n *yaml.Node, what string) (string, bool) {
	if !p.notAlias(n, what) {
		return "", false
	}
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		p.errorf(n, "%s must be a single value", what)
		return "", false
	}
	return n.Value, true
}

func (p *parser) integer(n *yaml.Node, what string) (int64, bool) {
	var v int64
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || n.Decode(&v) != nil {
		p.errorf(n, "%s must be a whole number", what)
		return 0, false
	}
	return v, true
}

// notAlias rejects YAML aliases (*name). A configuration has no need for
// them, and refusing them rules out alias-expansion attacks entirely.
func (p *parser) notAlias(n *yaml.Node, what string) bool {
	if n.Kind == yaml.AliasNode {
		p.errorf(n, "%s: YAML aliases (*%s) are not supported", what, clean(n.Value))
		return false
	}
	return true
}

// clean makes text from the configuration safe to print in an error.
func clean(s string) string {
	return findings.Sanitize(s, 200)
}
