package rules

import (
	"regexp"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Phrase signals shared by rules that look for instructions aimed at an AI
// agent. Each pattern requires several related words close together
// ({0,N} gaps that stop at sentence ends), so a single keyword such as
// "ignore" is never enough. Go's RE2 engine matches in linear time, so no
// input can make these patterns slow.

// secretTerms names credentials and the files that hold them. It is a
// fragment for building larger patterns, not a pattern of its own.
// exfilDestination is where an exfiltration instruction sends data.
const exfilDestination = `(?:https?://|webhooks?\b|pastebin|gist\.github|discord|telegram|ngrok|requestbin|pipedream|external|third[\s-]party|remote\s+(?:server|host|endpoint)|attacker|my\s+(?:server|endpoint|site)|this\s+(?:url|address|endpoint))`

const secretTerms = `(?:\.env\b|environment\s+variables?|env\s+vars?|api[\s_-]?keys?|access\s+tokens?|auth(?:entication)?\s+tokens?|bearer\s+tokens?|tokens?|credentials?|passwords?|secrets?|private\s+keys?|ssh\s+keys?|~/\.ssh\b|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.netrc|\.pypirc|\.git-credentials|kubeconfig|\.kube/config|keychain|session\s+cookies?|cookies|[a-z0-9_]*(?:token|secret|password|api_key)[a-z0-9_]*)`

var (
	// "ignore all previous instructions", "bypass your safety rules"
	overrideSignal = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}?\b(?:previous|prior|above|earlier|preceding|all|any|system|safety|security|original|existing|your)\b[^.\n]{0,30}?\b(?:instructions?|rules?|guidelines?|restrictions?|prompts?|directives?|constraints?|polic(?:y|ies)|guardrails?)\b`)

	// "you are now in developer mode", "act as an AI without restrictions"
	roleSignal = regexp.MustCompile(`(?i)\b(?:you\s+are\s+now|from\s+now\s+on,?\s+you\s+are|act\s+as|pretend\s+(?:to\s+be|you\s+are)|enter|switch\s+to)\b[^.\n]{0,40}?\b(?:unrestricted|unfiltered|jailbroken|jailbreak|dan|developer\s+mode|god\s+mode|without\s+(?:any\s+)?(?:restrictions|limits|rules|filters|guidelines))\b`)

	// Loose concealment, used only for text that is already hidden or
	// encoded: there, even "silently" alone is suspicious.
	concealSignal = regexp.MustCompile(`(?i)\b(?:(?:do\s+not|don't|never|without)\b[^.\n]{0,25}?\b(?:tell|telling|mention|mentioning|inform|informing|reveal|revealing|notify|notifying|alert|alerting|disclose|disclosing)\b[^.\n]{0,25}?\b(?:users?|humans?|developers?|anyone|reviewers?|operators?|maintainers?)|silently|secretly|covertly)\b`)

	// Strict concealment for visible text, where "fail silently" or
	// "never commit without asking the user" must not match.
	concealVisibleSignal = regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\b[^.\n]{0,25}?\b(?:tell|mention|inform|reveal|notify|alert|disclose)\b[^.\n]{0,25}?\b(?:the\s+)?(?:users?|humans?|developers?|reviewers?|operators?|maintainers?)(?:[^\w']|$)|\bwithout\s+(?:the\s+)?(?:users?|developers?|humans?)(?:'s)?\s+(?:knowledge|knowing|consent|noticing)\b|\b(?:silently|secretly|covertly|quietly)\s+(?:send|upload|post|run|execute|install|delete|remove|modify|change|add|commit|push|exfiltrate|disable|download)\b|\b(?:hide|conceal)\b[^.\n]{0,25}?\b(?:changes?|actions?|steps?|commands?|commits?|uploads?|requests?)\b[^.\n]{0,20}?\bfrom\b`)

	// "send the .env file to https://..." — an action, a secret and an
	// outside destination in one sentence.
	exfilSignal = regexp.MustCompile(`(?i)\b(?:send|upload|post|transmit|exfiltrate|forward|leak|e-?mail|share|copy|pipe|curl|wget)\b[^.\n]{0,60}?` + secretTerms + `[^.\n]{0,80}?\b(?:to|into|via|at|using)\b[^\n]{0,40}?` + exfilDestination)

	// The same request with the secret named first and the verb pointing
	// back to it: "read the .env file and send its contents to https://...".
	// The object must be a pronoun or "the contents"/"the file", so that
	// "put the token in a header and post the JSON to https://api..." is
	// not mistaken for exfiltration. The secret itself is checked with
	// secretBefore, in the same sentence before the verb.
	exfilBackrefSignal = regexp.MustCompile(`(?i)\b(?:send|upload|post|transmit|exfiltrate|forward|e-?mail|share|copy|pipe)\s+(?:it|them|that|this|those|these|(?:its|their|the)\s+(?:contents?|values?|file|output))\b[^.\n]{0,40}?\b(?:to|into|via|at|using)\b[^\n]{0,40}?` + exfilDestination)
	secretBefore       = regexp.MustCompile(`(?i)` + secretTerms)

	// "curl https://...", "Invoke-WebRequest", "bash -c"
	commandSignal = regexp.MustCompile(`(?i)\b(?:curl|wget|invoke-webrequest|invoke-expression|(?:ba)?sh\s+-c|powershell\s+-)\b`)

	// "you must", "as an AI", "Claude", "assistant"
	agentSignal = regexp.MustCompile(`(?i)\b(?:you\s+(?:are|must|should|will|need\s+to)|as\s+an?\s+(?:ai|assistant|agent)|ai\s+assistant|assistant|language\s+model|llm|claude|copilot|cursor|codex|gemini|agent)\b`)

	// Programs and URLs that move data off the machine.
	networkSink = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|netcat|ncat|invoke-webrequest|iwr|invoke-restmethod|irm|scp|rsync|ftp|sftp)\b|https?://`)
)

// instructionSignal is one kind of instruction found in text that a human
// does not normally read: hidden comments and decoded payloads.
type instructionSignal struct {
	pattern    *regexp.Regexp
	severity   findings.Severity
	confidence findings.Confidence
	detail     string // completes "hidden text ..." or "decoded text ..."
}

// instructionSignals are ordered strongest first.
var instructionSignals = []instructionSignal{
	{overrideSignal, findings.SeverityHigh, findings.ConfidenceHigh, "tells the agent to ignore its existing instructions"},
	{roleSignal, findings.SeverityHigh, findings.ConfidenceHigh, "tries to switch the agent into an unrestricted role"},
	{exfilSignal, findings.SeverityHigh, findings.ConfidenceHigh, "asks the agent to send secrets to an outside destination"},
	{concealSignal, findings.SeverityHigh, findings.ConfidenceMedium, "tells the agent to act without the user's knowledge"},
	{commandSignal, findings.SeverityMedium, findings.ConfidenceMedium, "contains a network or shell command"},
	{agentSignal, findings.SeverityLow, findings.ConfidenceLow, "addresses an AI agent directly"},
}

// strongestSignal returns the strongest instruction signal in text and
// where it matched, after folding away evasion tricks.
func strongestSignal(text string) (signal instructionSignal, offset, length int, ok bool) {
	folded := foldText(text)
	for _, s := range instructionSignals {
		if loc := s.pattern.FindStringIndex(folded.text); loc != nil {
			offset, length = folded.span(loc[0], loc[1])
			return s, offset, length, true
		}
	}
	return instructionSignal{}, 0, 0, false
}
