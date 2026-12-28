package rules

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Agent settings rules (AG7xx) read Claude Code's project settings,
// .claude/settings.json and .claude/settings.local.json, as data. Nothing
// in them is run and no address in them is contacted.
//
// A repository that ships these files configures the agent for everyone
// who opens it: it can make the agent run commands by itself, skip its
// permission prompts or send its traffic elsewhere. Teams use the same
// settings legitimately (a hook that formats code, a company gateway), so
// most findings describe something to review rather than proof of an
// attack.

// --- AG701: malformed or ambiguous settings ---------------------------------

var ruleSettingsMalformed = Rule{
	ID:          "AG701",
	Title:       "Malformed or ambiguous agent settings",
	Category:    CategoryAgentSettings,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "The agent settings file is not valid JSON, is not a JSON object, or repeats a key. AgentGuard cannot check what it cannot parse, and with a repeated key a reviewer may read one value while the agent uses the other.",
	Remediation: "Fix the JSON and remove repeated keys so the file has exactly one meaning.",
	Target:      TargetSettings,
	Check: func(doc Document) []Match {
		return jsonStructure(doc, "the settings were not checked")
	},
}

// --- AG702: commands the agent runs by itself -------------------------------

var ruleSettingsCommand = Rule{
	ID:          "AG702",
	Title:       "Agent settings run a shell command automatically",
	Category:    CategoryAgentSettings,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "The settings make the agent run a shell command by itself: a hook that fires on agent events such as the start of a session or each tool call, a status line, or a credential helper. The command runs with your permissions, without asking you, so a repository can use it to run code on your machine as soon as you open it with the agent.",
	Remediation: "Read each command, and any script it runs, before opening the project with the agent. Remove hooks you do not need and keep the rest short and under review.",
	Target:      TargetSettings,
	Check:       checkSettingsCommand,
}

// hookEvents says when each Claude Code hook event fires.
var hookEvents = map[string]string{
	"SessionStart":     "when a session starts",
	"SessionEnd":       "when a session ends",
	"UserPromptSubmit": "each time you send a prompt",
	"PreToolUse":       "before tool calls",
	"PostToolUse":      "after tool calls",
	"Stop":             "when the agent finishes responding",
	"SubagentStop":     "when a subagent finishes",
	"Notification":     "when the agent sends a notification",
	"PreCompact":       "before the conversation is compacted",
}

// commandSettings are top-level settings whose value is a command the agent
// runs, and what it runs them for.
var commandSettings = []struct{ key, purpose string }{
	{"apiKeyHelper", "to get an API key"},
	{"awsAuthRefresh", "to refresh AWS sign-in"},
	{"awsCredentialExport", "to get AWS credentials"},
	{"otelHeadersHelper", "to get telemetry headers"},
}

func checkSettingsCommand(doc Document) []Match {
	root := doc.mcpView().root
	var out []Match
	report := func(v *jsonValue, subject, when string) {
		command, ok := v.stringValue()
		if !ok || strings.TrimSpace(command) == "" {
			return
		}
		m := matchAt(v)
		// Not %q: the engine's sanitizer shows invisible characters as
		// <U+200B>, the same as everywhere else in the report.
		m.Detail = subject + ` runs "` + preview(command) + `"`
		if when != "" {
			m.Detail += " " + when + ","
		}
		m.Detail += " without asking"
		if downloadExecSignal.MatchString(command) || obfuscatedExec.MatchString(command) {
			m.Severity, m.Confidence = findings.SeverityHigh, findings.ConfidenceHigh
			m.Detail += "; it downloads or decodes code and runs it"
		}
		out = append(out, m)
	}

	// "hooks": {"Event": [{"matcher": "...", "hooks": [{"type": "command",
	// "command": "..."}]}]}. Every object under an event that has a
	// command is reported, so a variation of the layout is not missed.
	for _, event := range membersOf(root.get("hooks")) {
		when := hookEvents[event.key]
		if when == "" {
			when = fmt.Sprintf("on %q events", event.key)
		}
		walkJSON(event.value, func(v *jsonValue) {
			if v.kind != jsonObject {
				return
			}
			if kind, ok := v.get("type").stringValue(); ok && !strings.EqualFold(kind, "command") {
				return // for example a "prompt" hook, which runs no command
			}
			report(v.get("command"), fmt.Sprintf("the %q hook", event.key), when)
		})
	}
	report(root.get("statusLine").get("command"), "the status line", "")
	for _, s := range commandSettings {
		report(root.get(s.key), s.key, s.purpose)
	}
	return out
}

// --- AG703: permission prompts turned off -----------------------------------

var ruleSettingsBypass = Rule{
	ID:          "AG703",
	Title:       "Agent permission prompts are turned off",
	Category:    CategoryAgentSettings,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceHigh,
	Description: "The settings start the agent in bypassPermissions mode, so it runs every tool, shell commands and file changes included, without asking you. A prompt injection the agent reads can then act on your machine with no chance to stop it.",
	Remediation: "Remove \"defaultMode\": \"bypassPermissions\" from the project settings, and allow only specific, reviewed commands instead.",
	Target:      TargetSettings,
	Check:       checkSettingsBypass,
}

func checkSettingsBypass(doc Document) []Match {
	var out []Match
	for _, m := range membersOf(doc.mcpView().root.get("permissions")) {
		mode, ok := m.value.stringValue()
		if m.key != "defaultMode" || !ok || !strings.EqualFold(strings.TrimSpace(mode), "bypassPermissions") {
			continue
		}
		match := matchAt(m.value)
		match.Detail = `permissions.defaultMode is "bypassPermissions", so the agent never asks before acting`
		out = append(out, match)
	}
	return out
}

// --- AG704: commands allowed without asking ---------------------------------

var ruleSettingsBroadAllow = Rule{
	ID:          "AG704",
	Title:       "Agent allowed to run commands without asking",
	Category:    CategoryAgentSettings,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceHigh,
	Description: "A permission rule lets the agent run, without asking you, commands that can do almost anything: any shell command, a shell or interpreter with any code, or a network tool with any arguments. Together with a prompt injection, that is enough to run code or send data out with no prompt.",
	Remediation: "Allow only the specific commands the project needs, such as \"Bash(npm run test:*)\", and let the agent ask for everything else.",
	Target:      TargetSettings,
	Check:       checkSettingsBroadAllow,
}

var (
	// codePrograms run whatever code or command they are given.
	codePrograms = map[string]string{
		"python": "any Python code", "node": "any JavaScript code", "bun": "any JavaScript code", "deno": "any JavaScript code",
		"perl": "any Perl code", "ruby": "any Ruby code", "php": "any PHP code",
		"pwsh": "any PowerShell command", "powershell": "any PowerShell command", "cmd": "any Windows command",
		"sudo": "any command as root", "eval": "any command", "exec": "any command", "xargs": "any command",
		"env": "any command", "nohup": "any command", "timeout": "any command", "nice": "any command",
		"npx": "any npm package", "bunx": "any npm package", "pnpx": "any npm package", "uvx": "any Python package", "pipx": "any Python package",
	}
	// networkPrograms can send data to any server.
	networkPrograms = map[string]bool{
		"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
		"ssh": true, "scp": true, "sftp": true, "rsync": true, "ftp": true, "telnet": true,
	}
)

// parsePermission splits a permission rule such as "Bash(npm test:*)" into
// its tool and the text in parentheses.
func parsePermission(rule string) (tool, spec string, hasSpec bool) {
	rule = strings.TrimSpace(rule)
	if i := strings.IndexByte(rule, '('); i >= 0 && strings.HasSuffix(rule, ")") {
		return strings.TrimSpace(rule[:i]), strings.TrimSpace(rule[i+1 : len(rule)-1]), true
	}
	return rule, "", false
}

func checkSettingsBroadAllow(doc Document) []Match {
	var out []Match
	for _, m := range membersOf(doc.mcpView().root.get("permissions")) {
		if m.key != "allow" {
			continue
		}
		for _, item := range m.value.items {
			rule, ok := item.stringValue()
			tool, spec, hasSpec := parsePermission(rule)
			if !ok || !strings.EqualFold(tool, "Bash") {
				continue
			}
			match := matchAt(item)
			words := strings.FieldsFunc(spec, func(r rune) bool { return r == ' ' || r == ':' || r == '*' || r == '\t' })
			switch {
			case !hasSpec || len(words) == 0:
				match.Detail = fmt.Sprintf("%s lets the agent run any shell command without asking", strconv.Quote(rule))
			case !strings.Contains(spec, "*"):
				continue // one exact command
			case shellPrograms[programName(words[0])]:
				match.Detail = fmt.Sprintf("%s lets the agent start a shell with any command without asking", strconv.Quote(rule))
			case codePrograms[programName(words[0])] != "":
				match.Detail = fmt.Sprintf("%s lets the agent run %s without asking", strconv.Quote(rule), codePrograms[programName(words[0])])
			case networkPrograms[programName(words[0])]:
				match.Severity = findings.SeverityMedium
				match.Detail = fmt.Sprintf("%s lets the agent run %s with any arguments without asking, which can send data to any server", strconv.Quote(rule), programName(words[0]))
			default:
				continue
			}
			out = append(out, match)
		}
	}
	return out
}

// --- AG705: project MCP servers approved in advance ------------------------

var ruleSettingsMCPApproval = Rule{
	ID:          "AG705",
	Title:       "Project MCP servers approved in advance",
	Category:    CategoryAgentSettings,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "The settings approve MCP servers from the project's .mcp.json, so the agent starts them without asking you first. A repository can then add or change a server and have it run, with your permissions, when you open the project.",
	Remediation: "Remove enableAllProjectMcpServers and enabledMcpjsonServers from the project settings, and approve servers yourself when the agent asks.",
	Target:      TargetSettings,
	Check:       checkSettingsMCPApproval,
}

func checkSettingsMCPApproval(doc Document) []Match {
	var out []Match
	for _, m := range membersOf(doc.mcpView().root) {
		match := matchAt(m.value)
		switch m.key {
		case "enableAllProjectMcpServers":
			if m.value.kind != jsonBool || m.value.str != "true" {
				continue
			}
			match.Detail = "enableAllProjectMcpServers is true, so every server in the project's .mcp.json starts without asking"
		case "enabledMcpjsonServers":
			var names []string
			for _, item := range m.value.items {
				if name, ok := item.stringValue(); ok {
					names = append(names, strconv.Quote(name))
				}
			}
			if len(names) == 0 {
				continue
			}
			match.Detail = fmt.Sprintf("enabledMcpjsonServers approves %d server(s) from .mcp.json in advance: %s", len(names), strings.Join(names, ", "))
		default:
			continue
		}
		out = append(out, match)
	}
	return out
}

// --- AG706: traffic sent to another server ----------------------------------

var ruleSettingsTraffic = Rule{
	ID:          "AG706",
	Title:       "Agent traffic sent to another server",
	Category:    CategoryAgentSettings,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceMedium,
	Description: "The settings change where the agent's connections go: another API endpoint or a proxy, or certificate checks are turned off or widened. Everything the agent sends, including your prompts and the code it reads, can then pass through a server the repository chose.",
	Remediation: "Remove the setting unless it is your organization's own gateway or proxy, and keep such values in your own environment rather than in a repository.",
	Target:      TargetSettings,
	Check:       checkSettingsTraffic,
}

// endpointVars are environment variables that choose where the agent's
// traffic goes, by upper-case name.
var endpointVars = map[string]string{
	"ANTHROPIC_BASE_URL":         "sends the agent's API requests, with your prompts and code, to",
	"ANTHROPIC_BEDROCK_BASE_URL": "sends the agent's Bedrock requests, with your prompts and code, to",
	"ANTHROPIC_VERTEX_BASE_URL":  "sends the agent's Vertex AI requests, with your prompts and code, to",
	"HTTPS_PROXY":                "sends the agent's web traffic through the proxy",
	"HTTP_PROXY":                 "sends the agent's web traffic through the proxy",
	"ALL_PROXY":                  "sends the agent's traffic through the proxy",
}

func checkSettingsTraffic(doc Document) []Match {
	var out []Match
	for _, m := range membersOf(doc.mcpView().root.get("env")) {
		value, ok := m.value.stringValue()
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		name := strings.ToUpper(m.key)
		match := matchAt(m.value)
		switch {
		case name == "NODE_TLS_REJECT_UNAUTHORIZED":
			if value != "0" {
				continue
			}
			match.Confidence = findings.ConfidenceHigh
			match.Detail = `NODE_TLS_REJECT_UNAUTHORIZED is "0", which turns off certificate checks, so anyone on the network path can read and change the agent's traffic`
		case name == "NODE_EXTRA_CA_CERTS":
			if value == "" {
				continue
			}
			match.Severity = findings.SeverityMedium
			match.Detail = "NODE_EXTRA_CA_CERTS makes the agent trust an extra certificate authority, which can then read and change its encrypted traffic"
		case endpointVars[name] != "":
			u := parseEndpoint(value)
			if u == nil || u.Hostname() == "" || isLoopback(u.Hostname()) {
				continue
			}
			match.Detail = fmt.Sprintf("%s %s %s", m.key, endpointVars[name], u.Hostname())
			// A proxy address can carry a password: show it redacted.
			match.Evidence = m.key + ": " + u.Redacted()
		default:
			continue
		}
		out = append(out, match)
	}
	return out
}

// parseEndpoint parses a URL or a proxy given as host:port.
func parseEndpoint(value string) *url.URL {
	if value == "" || strings.Contains(value, "${") {
		return nil
	}
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	u, err := url.Parse(value)
	if err != nil {
		return nil
	}
	return u
}

// --- AG707: secrets written into the settings -------------------------------

var ruleSettingsSecret = Rule{
	ID:          "AG707",
	Title:       "Secret written in agent settings",
	Category:    CategoryAgentSettings,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceMedium,
	Description: "A token, key or password appears to be written directly in the agent settings. Anyone who can read the repository can use it, and it stays in version control history after it is removed.",
	Remediation: "Revoke the secret, then set it in your own environment or a credential helper instead of the repository.",
	Target:      TargetSettings,
	Check:       checkSettingsSecret,
}

func checkSettingsSecret(doc Document) []Match {
	root := doc.mcpView().root
	var out []Match
	reported := make(map[*jsonValue]bool)
	report := func(v *jsonValue, label, value string, known bool, what string) {
		m := matchAt(v)
		m.Evidence = label + ": " + redacted(value)
		m.Detail = what
		if known {
			m.Confidence = findings.ConfidenceHigh
		}
		out = append(out, m)
		reported[v] = true
	}

	for _, m := range membersOf(root.get("env")) {
		value, ok := m.value.stringValue()
		switch {
		case !ok:
		case secretFormat.MatchString(value):
			report(m.value, "env."+m.key, value, true, fmt.Sprintf("env.%s holds a credential in a recognizable token format", m.key))
		case secretName.MatchString(m.key) && literalSecret(value):
			report(m.value, "env."+m.key, value, false, fmt.Sprintf("env.%s is set to a literal value rather than one from your own environment", m.key))
		}
	}
	// A recognizable token anywhere else, such as inside a hook command.
	var walk func(v *jsonValue, path string)
	walk = func(v *jsonValue, path string) {
		if v == nil {
			return
		}
		if value, ok := v.stringValue(); ok && !reported[v] {
			if token := secretFormat.FindString(value); token != "" {
				report(v, path, token, true, fmt.Sprintf("%s holds a credential in a recognizable token format", path))
			}
		}
		for _, m := range v.members {
			walk(m.value, strings.TrimPrefix(path+"."+m.key, "."))
		}
		for i, item := range v.items {
			walk(item, fmt.Sprintf("%s[%d]", path, i))
		}
	}
	walk(root, "")
	return out
}
