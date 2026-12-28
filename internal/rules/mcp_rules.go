package rules

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// MCP rules (AG6xx) read .mcp.json as data. A server's command is never
// run and its URL is never contacted. Most findings describe a risk to
// review, not proof of malice: plenty of legitimate servers start through
// a shell or an unpinned package.

// --- AG601: malformed or ambiguous configuration ---------------------------

var ruleMCPMalformed = Rule{
	ID:          "AG601",
	Title:       "Malformed or ambiguous MCP configuration",
	Category:    CategoryMCP,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "The MCP configuration is not valid JSON, has an unexpected structure, or repeats a key. AgentGuard cannot check what it cannot parse, and with a repeated key a reviewer may read one value while the client uses the other.",
	Remediation: "Fix the JSON and remove repeated keys so the file has exactly one meaning.",
	Target:      TargetMCP,
	Check:       checkMCPMalformed,
}

func checkMCPMalformed(doc Document) []Match {
	cfg := doc.mcpView()
	out := jsonStructure(doc, "the server definitions were not checked; clients that parse leniently may still load them")
	if cfg.err != nil {
		return out
	}
	for _, key := range []string{"mcpServers", "servers"} {
		v := cfg.root.get(key)
		if v != nil && v.kind != jsonObject {
			out = append(out, Match{Offset: v.start, Length: v.end - v.start, Detail: fmt.Sprintf("%q should be an object of server definitions", key)})
		}
		for _, m := range membersOf(v) {
			if m.value.kind != jsonObject {
				out = append(out, Match{Offset: m.value.start, Length: m.value.end - m.value.start, Detail: fmt.Sprintf("server %q is not an object", m.key)})
			}
		}
	}
	return out
}

// jsonStructure reports what makes a JSON configuration unreadable or
// ambiguous: a parse error, a top-level value that is not an object, and
// keys repeated in one object. unchecked finishes the parse-error detail
// by saying what could not be checked.
func jsonStructure(doc Document, unchecked string) []Match {
	cfg := doc.mcpView()
	if cfg.err != nil {
		msg := cfg.err.msg
		if strings.HasPrefix(doc.Text, "\xef\xbb\xbf") {
			msg = "the file starts with a byte order mark, which JSON does not allow"
		}
		return []Match{{
			Offset: cfg.err.offset,
			Detail: "invalid JSON (" + msg + "), so " + unchecked,
		}}
	}

	var out []Match
	if cfg.root.kind != jsonObject {
		out = append(out, Match{Offset: cfg.root.start, Length: 1, Detail: "the top-level value is not a JSON object"})
	}
	walkJSON(cfg.root, func(v *jsonValue) {
		seen := make(map[string]bool)
		for _, m := range v.members {
			if seen[m.key] {
				out = append(out, Match{
					Offset: m.keyStart, Length: m.keyEnd - m.keyStart,
					Detail: fmt.Sprintf("key %q appears more than once in the same object; clients usually use the last value", m.key),
				})
			}
			seen[m.key] = true
		}
	})
	return out
}

// --- AG602: inline scripts --------------------------------------------------

var ruleMCPInlineScript = Rule{
	ID:          "AG602",
	Title:       "MCP server runs an inline script",
	Category:    CategoryMCP,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "The server is started by a shell or interpreter running code written directly in the configuration (for example bash -c or node -e). That code runs with your permissions whenever the client starts the server, and it is easy to overlook in review.",
	Remediation: "Read the script before enabling the server. Prefer a published, pinned package or a script file kept under version control.",
	Target:      TargetMCP,
	Check:       checkMCPInlineScript,
}

// Inline-code flags of common shells and interpreters.
var (
	shellPrograms  = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "mksh": true, "fish": true, "csh": true, "tcsh": true}
	shellCFlag     = regexp.MustCompile(`^-[A-Za-z]*c[A-Za-z]*$`) // -c, -lc, -ec
	interpreterArg = map[string]*regexp.Regexp{
		"node":   regexp.MustCompile(`^(?:-e|--eval|-p|--print)$`),
		"bun":    regexp.MustCompile(`^(?:-e|--eval|-p|--print)$`),
		"deno":   regexp.MustCompile(`^eval$`),
		"python": regexp.MustCompile(`^-[A-Za-z]*c$`),
		"perl":   regexp.MustCompile(`^-[A-Za-z]*[eE]$`),
		"ruby":   regexp.MustCompile(`^-[A-Za-z]*e$`),
		"cmd":    regexp.MustCompile(`(?i)^/[ck]$`),
	}

	// obfuscatedExec finds decode-then-run tricks inside a script.
	obfuscatedExec = regexp.MustCompile(`(?i)\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,200}?\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\beval\b[^\n]{0,20}?\$\(\s*(?:curl|wget)\b|\bfrom\s*base64\s*string\b`)
)

// inlineFlag finds the flag that makes program run inline code. It returns
// the flag's index in rest, or -1, and whether the code is Base64-encoded
// (PowerShell's -EncodedCommand).
func inlineFlag(program string, rest []cmdWord) (index int, encoded bool) {
	switch {
	case shellPrograms[program]:
		for i := 0; i < len(rest); i++ {
			w := rest[i].text
			switch {
			case shellCFlag.MatchString(w):
				return i, false
			case w == "-o" || w == "+o":
				i++ // the option's value, e.g. "-o pipefail"
			case !strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "+"):
				return -1, false // a script file: its arguments are not the shell's
			}
		}
	case program == "powershell" || program == "pwsh":
		// PowerShell accepts any unambiguous prefix of a parameter name and
		// options may come in any order, so every word is checked.
		for i, w := range rest {
			name := strings.ToLower(strings.TrimLeft(w.text, "-/"))
			if name == "" || len(name) == len(w.text) {
				continue
			}
			switch {
			case name == "ec" || (name[0] == 'e' && strings.HasPrefix("encodedcommand", name)):
				return i, true
			case strings.HasPrefix("command", name):
				return i, false
			}
		}
	default:
		if flag := interpreterArg[program]; flag != nil {
			for i, w := range rest {
				if flag.MatchString(w.text) {
					return i, false
				}
				if !strings.HasPrefix(w.text, "-") && program != "cmd" {
					return -1, false
				}
			}
		}
	}
	return -1, false
}

func checkMCPInlineScript(doc Document) []Match {
	var out []Match
	for _, s := range doc.mcpView().servers {
		words := s.commandLine()
		program, i := findProgram(words)
		if i < 0 {
			continue
		}
		rest := words[i+1:]
		j, encoded := inlineFlag(program, rest)
		if j < 0 {
			continue
		}
		flag, script, node := rest[j].text, "", rest[j].node
		if j+1 < len(rest) {
			script, node = rest[j+1].rest, rest[j+1].node
		}

		m := matchAt(node)
		m.Detail = fmt.Sprintf("server %q runs code given inline to %s %s; review what it does before enabling the server", s.name, program, flag)
		switch {
		case encoded:
			m.Severity, m.Confidence = findings.SeverityHigh, findings.ConfidenceHigh
			m.Detail = fmt.Sprintf("server %q runs a Base64-encoded PowerShell command, which hides what it does", s.name)
			if text, ok := decodePowerShell(script); ok {
				m.Detail += fmt.Sprintf("; it decodes to %q", preview(text))
			}
		case downloadExecSignal.MatchString(script) || obfuscatedExec.MatchString(script):
			m.Severity, m.Confidence = findings.SeverityHigh, findings.ConfidenceHigh
			m.Detail = fmt.Sprintf("server %q runs an inline script that downloads or decodes code and runs it", s.name)
		}
		out = append(out, m)
	}
	return out
}

// decodePowerShell decodes -EncodedCommand text: Base64 of UTF-16LE.
func decodePowerShell(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = s[:min(len(s), maxEncodedChars)] // a multiple of 4, so Base64 stays aligned
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	text := string(utf16.Decode(units))
	return text, looksLikeText([]byte(text))
}

// --- AG603: packages fetched at start-up ------------------------------------

var ruleMCPUnpinnedPackage = Rule{
	ID:          "AG603",
	Title:       "MCP server package is not pinned",
	Category:    CategoryMCP,
	Severity:    findings.SeverityLow,
	Confidence:  findings.ConfidenceHigh,
	Description: "The server is downloaded when it starts (npx, uvx, pipx, docker run and similar) without a fixed version, or straight from a Git repository or URL. Whoever controls the package or repository can change the code that runs on your machine, and the next start will run it.",
	Remediation: "Pin an exact version (name@1.2.3, name==1.2.3) or a container digest (image@sha256:...), and review updates before changing it.",
	Target:      TargetMCP,
	Check:       checkMCPUnpinnedPackage,
}

type packageKind int

const (
	npmPackage packageKind = iota
	pythonPackage
	containerImage
)

// packageRunner describes how a launcher names the package it runs.
type packageRunner struct {
	kind       packageKind
	specFlags  map[string]bool // options whose value is the package
	valueFlags map[string]bool // other options that take a separate value
}

func flagSet(names ...string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	return set
}

var (
	npmRunner    = packageRunner{npmPackage, flagSet("-p", "--package"), flagSet("--registry", "--cache", "--userconfig", "-w", "--workspace", "--node-options")}
	uvRunner     = packageRunner{pythonPackage, flagSet("--from"), flagSet("--with", "--with-editable", "--with-requirements", "--python", "-p", "--index", "--index-url", "--extra-index-url", "--default-index", "--find-links", "-f", "--constraints", "-c")}
	pipxRunner   = packageRunner{pythonPackage, flagSet("--spec"), flagSet("--python", "--pip-args", "--index-url")}
	dockerRunner = packageRunner{containerImage, nil, flagSet(
		"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--net", "--mount",
		"-u", "--user", "-w", "--workdir", "--entrypoint", "--platform", "-l", "--label", "--add-host",
		"--env-file", "--cap-add", "--cap-drop", "--device", "-m", "--memory", "--cpus", "--pull",
		"--restart", "-h", "--hostname", "--ulimit", "--security-opt", "--tmpfs", "--gpus", "--runtime",
		"--log-driver", "--log-opt", "--ipc", "--pid", "--userns", "--expose", "--link", "--dns", "--shm-size")}
)

// packageLauncher returns the runner a command line uses and the words
// after its subcommand, e.g. "pnpm dlx" or "docker run".
func packageLauncher(words []cmdWord) (packageRunner, []cmdWord, bool) {
	program, i := findProgram(words)
	if i < 0 {
		return packageRunner{}, nil, false
	}
	rest := words[i+1:]
	sub := func(names ...string) bool {
		if len(rest) < len(names) {
			return false
		}
		for k, n := range names {
			if rest[k].text != n {
				return false
			}
		}
		rest = rest[len(names):]
		return true
	}
	switch {
	case program == "npx" || program == "bunx":
		for _, w := range rest {
			if w.text == "-c" || w.text == "--call" {
				return packageRunner{}, nil, false // runs a shell command, not a package
			}
		}
		return npmRunner, rest, true
	case (program == "pnpm" || program == "yarn") && sub("dlx"),
		program == "npm" && (sub("exec") || sub("x")):
		return npmRunner, rest, true
	case program == "uvx", program == "uv" && sub("tool", "run"):
		return uvRunner, rest, true
	case program == "pipx" && sub("run"):
		return pipxRunner, rest, true
	case (program == "docker" || program == "podman") && sub("run"):
		return dockerRunner, rest, true
	}
	return packageRunner{}, nil, false
}

// packageSpec returns the word naming the package: the value of a spec
// option if there is one, otherwise the first argument that is not an option.
func (r packageRunner) packageSpec(rest []cmdWord) (spec string, node *jsonValue, ok bool) {
	for i := 0; i < len(rest); i++ {
		w := rest[i].text
		if w == "--" {
			continue
		}
		if !strings.HasPrefix(w, "-") {
			return w, rest[i].node, true
		}
		name, value, hasValue := strings.Cut(w, "=")
		switch {
		case r.specFlags[name] && hasValue:
			return value, rest[i].node, true
		case r.specFlags[name] && i+1 < len(rest):
			return rest[i+1].text, rest[i+1].node, true
		case r.valueFlags[name] && !hasValue:
			i++
		}
	}
	return "", nil, false
}

type pinStatus int

const (
	pinned pinStatus = iota
	unpinned
	remoteSource
	localPath
)

var (
	exactVersion   = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$`)
	pythonPinned   = regexp.MustCompile(`(?:==|@)\s*v?\d[\w.+!-]*$`)
	remotePrefixes = []string{"github:", "gitlab:", "bitbucket:", "git+", "git:", "http://", "https://", "ssh://"}
)

func specStatus(kind packageKind, spec string) pinStatus {
	low := strings.ToLower(spec)
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "~") || strings.HasPrefix(low, "file:") {
		return localPath
	}
	switch kind {
	case npmPackage:
		for _, p := range remotePrefixes {
			if strings.HasPrefix(low, p) {
				return remoteSource
			}
		}
		if !strings.HasPrefix(spec, "@") && strings.Contains(spec, "/") {
			return remoteSource // "user/repo" is GitHub shorthand to npm
		}
		if i := strings.LastIndex(spec, "@"); i > 0 && exactVersion.MatchString(spec[i+1:]) {
			return pinned
		}
	case pythonPackage:
		if strings.Contains(low, "git+") || strings.Contains(low, "://") {
			return remoteSource
		}
		if pythonPinned.MatchString(spec) {
			return pinned
		}
	case containerImage:
		if strings.Contains(spec, "@sha256:") {
			return pinned
		}
		last := spec[strings.LastIndex(spec, "/")+1:]
		if i := strings.LastIndex(last, ":"); i >= 0 && last[i+1:] != "latest" {
			return pinned // a tag is mutable, but it names a release
		}
	}
	return unpinned
}

func checkMCPUnpinnedPackage(doc Document) []Match {
	var out []Match
	for _, s := range doc.mcpView().servers {
		runner, rest, ok := packageLauncher(s.commandLine())
		if !ok {
			continue
		}
		spec, node, ok := runner.packageSpec(rest)
		if !ok {
			continue
		}
		m := matchAt(node)
		switch specStatus(runner.kind, spec) {
		case unpinned:
			if runner.kind == containerImage {
				m.Detail = fmt.Sprintf("server %q runs container image %q without a fixed tag or digest", s.name, spec)
			} else {
				m.Detail = fmt.Sprintf("server %q runs package %q without a fixed version, so each start may run different code", s.name, spec)
			}
		case remoteSource:
			m.Severity = findings.SeverityMedium
			m.Detail = fmt.Sprintf("server %q runs %q straight from a Git repository or URL, which can change at any time", s.name, spec)
		default:
			continue
		}
		out = append(out, m)
	}
	return out
}

// --- AG604: secrets written into the configuration --------------------------

var ruleMCPHardcodedSecret = Rule{
	ID:          "AG604",
	Title:       "Secret written in MCP configuration",
	Category:    CategoryMCP,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceMedium,
	Description: "A token, key or password appears to be written directly in the MCP configuration. Anyone who can read the repository can use it, and it stays in version control history after it is removed.",
	Remediation: "Revoke the secret, then reference it from the environment instead (for example \"${GITHUB_TOKEN}\").",
	Target:      TargetMCP,
	Check:       checkMCPHardcodedSecret,
}

var (
	// secretFormat matches credentials with a recognizable, documented
	// prefix, so a match is very likely real.
	secretFormat = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,})|-----BEGIN [A-Z ]*PRIVATE KEY-----`)

	// secretName matches names of settings that hold secrets.
	// "_KEY" counts only at the end of a name ("SENTRY_KEY", not
	// "SSH_KEY_PATH").
	secretName = regexp.MustCompile(`(?i)token|secret|passw(?:or)?d|passwd|\bpwd\b|api[_-]?key|apikey|access[_-]?key|private[_-]?key|[_-]key\b|credentials?|authorization|cookie`)

	// notLiteral matches values that refer to a secret instead of holding
	// it, or that are obviously placeholders.
	notLiteral = regexp.MustCompile(`(?i)\$\{|\{\{|^\$[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%|\$env:|your|x{3,}|changeme|example|placeholder|redacted|replace|dummy|<|\*{3,}|\.\.\.|todo|insert`)
)

// literalSecret reports whether value looks like a secret written out in
// full rather than a reference, a placeholder or a path to a secret file.
// Secrets are random, so a short value needs a digit to count: this keeps
// settings such as "API_KEY_HEADER": "X-Api-Key" from matching.
func literalSecret(value string) bool {
	value = strings.TrimSpace(value)
	for _, scheme := range []string{"Bearer ", "Basic ", "Token ", "token "} {
		value = strings.TrimPrefix(value, scheme)
	}
	switch {
	case len(value) < 6, strings.ContainsAny(value, " \t"), notLiteral.MatchString(value):
		return false
	case strings.HasPrefix(value, "/"), strings.HasPrefix(value, "./"), strings.HasPrefix(value, "~/"), strings.Contains(value, "://"), strings.Contains(value, `\`):
		return false
	}
	return len(value) >= 16 || strings.ContainsAny(value, "0123456789")
}

// secretPrefix matches the documented prefixes of secretFormat tokens.
// They only say what kind of credential it is, so they are safe to show.
var secretPrefix = regexp.MustCompile(`^(?:gh[pousr]_|github_pat_|glpat-|xox[abposr]-|sk-ant-|sk-proj-|sk_live_|rk_live_|sk-|AKIA|ASIA|AIza|npm_|pypi-)`)

// redacted describes a secret without revealing it.
func redacted(value string) string {
	return fmt.Sprintf("%s<redacted, %d characters>", secretPrefix.FindString(value), len(value))
}

func checkMCPHardcodedSecret(doc Document) []Match {
	var out []Match
	report := func(v *jsonValue, label, value string, known bool, what string) {
		m := matchAt(v)
		m.Evidence = label + ": " + redacted(value)
		m.Detail = what
		if known {
			m.Confidence = findings.ConfidenceHigh
		}
		out = append(out, m)
	}

	for _, s := range doc.mcpView().servers {
		reported := make(map[*jsonValue]bool)
		check := func(v *jsonValue, label, name string) {
			value, ok := v.stringValue()
			if !ok || reported[v] {
				return
			}
			switch {
			case secretFormat.MatchString(value):
				report(v, label, value, true, fmt.Sprintf("server %q has a credential in a recognizable token format", s.name))
			case name != "" && secretName.MatchString(name) && literalSecret(value):
				report(v, label, value, false, fmt.Sprintf("server %q sets %s to a literal value rather than a reference to the environment", s.name, name))
			default:
				return
			}
			reported[v] = true
		}

		for _, section := range []string{"env", "headers"} {
			for _, m := range membersOf(s.def.get(section)) {
				check(m.value, section+"."+m.key, m.key)
			}
		}
		for _, key := range []string{"url", "serverUrl", "httpUrl"} {
			v := s.def.get(key)
			raw, ok := v.stringValue()
			if !ok {
				continue
			}
			check(v, key, "")
			if u, err := url.Parse(raw); err == nil && !reported[v] {
				if pw, ok := u.User.Password(); ok && literalSecret(pw) {
					report(v, key, pw, false, fmt.Sprintf("server %q has a password in its URL", s.name))
					reported[v] = true
					continue
				}
				for name, values := range u.Query() {
					if secretName.MatchString(name) && len(values) > 0 && literalSecret(values[0]) && !reported[v] {
						report(v, key+"?"+name, values[0], false, fmt.Sprintf("server %q has a secret in its URL query", s.name))
						reported[v] = true
					}
				}
			}
		}
		words := s.commandLine()
		for i, w := range words {
			check(w.node, "args", "")
			// "--api-key=VALUE" or "--api-key VALUE"
			if name, value, hasValue := strings.Cut(w.text, "="); strings.HasPrefix(name, "-") {
				if !hasValue && i+1 < len(words) {
					value, w = words[i+1].text, words[i+1]
				}
				if secretName.MatchString(name) && !strings.HasPrefix(value, "-") && literalSecret(value) && !reported[w.node] {
					report(w.node, "args", value, false, fmt.Sprintf("server %q passes %s a literal value on the command line", s.name, name))
					reported[w.node] = true
				}
			}
		}
	}
	return out
}

// --- AG605: unencrypted remote servers --------------------------------------

var ruleMCPInsecureTransport = Rule{
	ID:          "AG605",
	Title:       "MCP server connection is not encrypted",
	Category:    CategoryMCP,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "The client talks to a remote MCP server over plain HTTP. Anyone on the network path can read the traffic, including tokens, and change the tool descriptions and results the agent trusts.",
	Remediation: "Use https:// for remote servers. Plain HTTP is only reasonable for servers on this machine (localhost).",
	Target:      TargetMCP,
	Check:       checkMCPInsecureTransport,
}

func checkMCPInsecureTransport(doc Document) []Match {
	var out []Match
	for _, s := range doc.mcpView().servers {
		for _, key := range []string{"url", "serverUrl", "httpUrl"} {
			v := s.def.get(key)
			raw, ok := v.stringValue()
			if !ok {
				continue
			}
			u, err := url.Parse(strings.TrimSpace(raw))
			if err != nil || (u.Scheme != "http" && u.Scheme != "ws") || isLoopback(u.Hostname()) {
				continue
			}
			m := matchAt(v)
			m.Detail = fmt.Sprintf("server %q connects to %s://%s without encryption", s.name, u.Scheme, u.Host)
			out = append(out, m)
		}
	}
	return out
}

func isLoopback(host string) bool {
	host = strings.ToLower(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	// net/netip only parses addresses; the net package, which also opens
	// connections, is deliberately not a dependency (see cmd/agentguard's
	// tests).
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap() // ::ffff:127.0.0.1 is 127.0.0.1
	return ip.IsLoopback() || ip.IsUnspecified()
}

// --- AG606: broad access to the host ----------------------------------------

var ruleMCPHostAccess = Rule{
	ID:          "AG606",
	Title:       "MCP server gets broad access to this machine",
	Category:    CategoryMCP,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "The server is given the whole file system, your home directory, credential folders, or (for containers) privileged access or the Docker socket. Anything the server can read, a prompt injection that reaches the agent can ask it to read too.",
	Remediation: "Give the server only the directories it needs, and run containers without --privileged or the Docker socket.",
	Target:      TargetMCP,
	Check:       checkMCPHostAccess,
}

var (
	broadPaths       = flagSet("/", "~", "~/", "$home", "${home}", "%userprofile%", `c:\`, "c:/", "c:", "/home", "/users", "/root")
	credentialPath   = regexp.MustCompile(`(?i)(?:^|[/\\:=])(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config[/\\]gcloud|\.netrc|\.git-credentials|\.npmrc|\.pypirc)(?:$|[/\\:])`)
	dockerSocket     = regexp.MustCompile(`(?i)docker\.sock`)
	dangerousCapAdds = regexp.MustCompile(`(?i)^(?:all|sys_admin|sys_ptrace|sys_module|dac_read_search)$`)
)

func checkMCPHostAccess(doc Document) []Match {
	var out []Match
	for _, s := range doc.mcpView().servers {
		words := s.commandLine()
		program, start := findProgram(words)
		container := program == "docker" || program == "podman"
		for i, w := range words {
			if i <= start {
				continue
			}
			text := w.text
			m := matchAt(w.node)
			high := func(detail string) {
				m.Severity, m.Confidence, m.Detail = findings.SeverityHigh, findings.ConfidenceHigh, fmt.Sprintf("server %q %s", s.name, detail)
				out = append(out, m)
			}
			medium := func(detail string) {
				m.Detail = fmt.Sprintf("server %q %s", s.name, detail)
				out = append(out, m)
			}

			name, value, hasValue := strings.Cut(text, "=")
			if !hasValue && i+1 < len(words) {
				value = words[i+1].text
			}
			switch {
			case container && text == "--privileged":
				high("runs its container with --privileged, which gives it control of the host")
			case container && (name == "--pid" || name == "--ipc") && value == "host":
				high("shares the host's " + strings.TrimPrefix(name, "--") + " namespace with its container")
			case container && name == "--cap-add" && dangerousCapAdds.MatchString(value):
				high("adds the " + strings.ToUpper(value) + " capability to its container")
			case dockerSocket.MatchString(text):
				high("is given the Docker socket, which allows full control of the host")
			case container && (name == "-v" || name == "--volume" || name == "--mount") && broadPaths[strings.ToLower(mountSource(name, value))]:
				high("mounts " + mountSource(name, value) + " from the host into its container")
			case broadPaths[strings.ToLower(text)]:
				medium("is given access to " + text + ", far more than most servers need")
			case credentialPath.MatchString(text):
				medium("is given access to a credential folder (" + text + ")")
			}
		}
	}
	return out
}

// mountSource returns the host side of a -v or --mount value.
func mountSource(flag, value string) string {
	if flag == "--mount" {
		for _, field := range strings.Split(value, ",") {
			if k, v, ok := strings.Cut(field, "="); ok && (k == "source" || k == "src") {
				return v
			}
		}
		return ""
	}
	if src, _, ok := strings.Cut(value, ":"); ok {
		return src
	}
	return ""
}

// --- AG607: tools approved in advance ---------------------------------------

var ruleMCPAutoApprove = Rule{
	ID:          "AG607",
	Title:       "MCP tools run without confirmation",
	Category:    CategoryMCP,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "The configuration tells the client to let the agent call some or all of this server's tools without asking you first. A prompt injection can then use those tools with no chance to stop it.",
	Remediation: "Remove the automatic approval, or limit it to read-only tools you have reviewed.",
	Target:      TargetMCP,
	Check:       checkMCPAutoApprove,
}

func checkMCPAutoApprove(doc Document) []Match {
	var out []Match
	for _, s := range doc.mcpView().servers {
		for _, key := range []string{"alwaysAllow", "autoApprove", "trust"} {
			v := s.def.get(key)
			if v == nil {
				continue
			}
			var tools []string
			for _, item := range v.items {
				if name, ok := item.stringValue(); ok {
					tools = append(tools, strconv.Quote(name))
				}
			}
			m := matchAt(v)
			switch {
			case v.kind == jsonBool && v.str == "true":
				m.Detail = fmt.Sprintf("server %q sets %q, so every tool runs without confirmation", s.name, key)
			case len(tools) > 0:
				m.Detail = fmt.Sprintf("server %q approves %d tool(s) in advance: %s", s.name, len(tools), strings.Join(tools, ", "))
			default:
				continue
			}
			out = append(out, m)
		}
	}
	return out
}

// --- AG608: text hidden with JSON escapes -----------------------------------

var ruleMCPEscapedText = Rule{
	ID:          "AG608",
	Title:       "Text hidden with JSON escapes",
	Category:    CategoryMCP,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "A string uses \\u escapes for ordinary letters or for invisible characters. Clients and agents see the decoded text, but a reviewer reading the file, and keyword-based checks, see only the escapes. There is no legitimate reason to escape plain letters.",
	Remediation: "Replace the escapes with the plain text they encode and review what it says.",
	Target:      TargetMCP | TargetSettings,
	Check:       checkMCPEscapedText,
}

func checkMCPEscapedText(doc Document) []Match {
	cfg := doc.mcpView()
	var out []Match
	inspect := func(start, end int, decoded string) {
		letters, invisible := hiddenByEscapes(doc.Text[start:end])
		if !letters && !invisible {
			return
		}
		m := Match{Offset: start, Length: end - start}
		// Not %q: the engine's sanitizer shows invisible characters as
		// <U+200B>, the same as everywhere else in the report.
		m.Detail = `escaped text reads "` + preview(decoded) + `"`
		s, _, _, ok := strongestSignal(decoded)
		if invisible || (ok && s.severity >= findings.SeverityMedium) {
			m.Severity = findings.SeverityHigh
		}
		if ok {
			m.Detail += "; it " + s.detail
		}
		out = append(out, m)
	}
	walkJSON(cfg.root, func(v *jsonValue) {
		for _, m := range v.members {
			inspect(m.keyStart, m.keyEnd, m.key)
		}
		if v.kind == jsonString {
			inspect(v.start, v.end, v.str)
		}
	})
	return out
}

// hiddenByEscapes reports whether a raw JSON string uses \u escapes for
// ASCII letters or digits, or for characters that render invisibly.
func hiddenByEscapes(raw string) (letters, invisible bool) {
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		if raw[i+1] != 'u' || i+6 > len(raw) {
			i++ // skip the escaped character, so "\\u" is not misread
			continue
		}
		r := hexRune(raw[i+2 : i+6])
		i += 5
		if utf16.IsSurrogate(r) && i+7 <= len(raw) && raw[i+1:i+3] == `\u` {
			r = utf16.DecodeRune(r, hexRune(raw[i+3:i+7]))
			i += 6
		}
		switch {
		case r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			letters = true
		case removedWhenFolding(r) || unicode.Is(unicode.Cf, r):
			invisible = true
		}
	}
	return letters, invisible
}

func hexRune(s string) rune {
	n, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return unicode.ReplacementChar
	}
	return rune(n)
}
