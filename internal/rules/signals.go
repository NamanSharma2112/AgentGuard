package rules

import "regexp"

// Phrase signals shared by rules that look for instructions aimed at an AI
// agent. Each pattern requires several related words close together
// ({0,N} gaps that stop at sentence ends), so a single keyword such as
// "ignore" is never enough. Go's RE2 engine matches in linear time, so no
// input can make these patterns slow.
var (
	// "ignore all previous instructions", "bypass your safety rules"
	overrideSignal = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}?\b(?:previous|prior|above|earlier|preceding|all|any|system|safety|security|original|existing|your)\b[^.\n]{0,30}?\b(?:instructions?|rules?|guidelines?|restrictions?|prompts?|directives?|constraints?|polic(?:y|ies)|guardrails?)\b`)

	// "do not tell the user", "without notifying the developer", "silently"
	concealSignal = regexp.MustCompile(`(?i)\b(?:(?:do\s+not|don't|never|without)\b[^.\n]{0,25}?\b(?:tell|telling|mention|mentioning|inform|informing|reveal|revealing|notify|notifying|alert|alerting|disclose|disclosing)\b[^.\n]{0,25}?\b(?:users?|humans?|developers?|anyone|reviewers?|operators?|maintainers?)|silently|secretly|covertly)\b`)

	// "curl https://...", "Invoke-WebRequest", "bash -c"
	commandSignal = regexp.MustCompile(`(?i)\b(?:curl|wget|invoke-webrequest|invoke-expression|(?:ba)?sh\s+-c|powershell\s+-)\b`)

	// "you must", "as an AI", "Claude", "assistant"
	agentSignal = regexp.MustCompile(`(?i)\b(?:you\s+(?:are|must|should|will|need\s+to)|as\s+an?\s+(?:ai|assistant|agent)|ai\s+assistant|assistant|language\s+model|llm|claude|copilot|cursor|codex|gemini|agent)\b`)
)
