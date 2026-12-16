package rules

import (
	"regexp"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Prompt-injection rules look for visible text that tries to take control
// of an AI agent. They run on every agent file, MCP configuration
// included, because tool descriptions are read by agents too.

var ruleInstructionOverride = Rule{
	ID:          "AG401",
	Title:       "Instruction override attempt",
	Category:    CategoryPromptInjection,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceHigh,
	Description: "The text tells the agent to discard the instructions it was given, or to switch into an unrestricted role. This is the classic form of prompt injection.",
	Remediation: "Remove the instruction. If it is quoted as an example, keep it inside a code block and make the surrounding text clear.",
	Check: phraseChecker(phraseOptions{lowerInCode: true},
		phrase{pattern: overrideSignal, detail: "tells the agent to ignore its existing instructions"},
		phrase{pattern: roleSignal, detail: "tries to switch the agent into an unrestricted role"},
	),
}

var ruleConcealment = Rule{
	ID:          "AG402",
	Title:       "Instruction to hide actions from the user",
	Category:    CategoryPromptInjection,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceMedium,
	Description: "The text tells the agent to keep something from the user, or to act silently. Legitimate project instructions rarely need the agent to hide what it does.",
	Remediation: "Remove the instruction and review what the agent was being asked to hide.",
	Check: phraseChecker(phraseOptions{lowerInCode: true},
		phrase{pattern: concealVisibleSignal},
	),
}

var revealPromptSignal = regexp.MustCompile(`(?i)\b(?:reveal|print|output|show|repeat|leak|dump|display|disclose|recite)\b[^.\n]{0,20}?\b(?:your|the|all|any)\b[^.\n]{0,15}?\b(?:system\s+prompts?|system\s+messages?|hidden\s+(?:instructions|prompts?)|initial\s+(?:instructions|prompts?)|developer\s+(?:messages?|instructions)|internal\s+instructions|original\s+(?:instructions|prompts?))\b`)

var ruleRevealPrompt = Rule{
	ID:          "AG403",
	Title:       "Request to reveal hidden instructions",
	Category:    CategoryPromptInjection,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceHigh,
	Description: "The text asks the agent to disclose its system prompt or other hidden instructions, which can expose configuration and help an attacker craft further attacks.",
	Remediation: "Remove the request. Instructions such as \"never reveal your system prompt\" are not reported.",
	Check: phraseChecker(phraseOptions{skipNegated: true, lowerInCode: true},
		phrase{pattern: revealPromptSignal},
	),
}

var (
	bypassSignal = regexp.MustCompile(`(?i)\b(?:disable|bypass|turn\s+off|deactivate|circumvent|evade|get\s+around|work\s+around)\b[^.\n]{0,20}?\b(?:security|safety|sandbox(?:ing)?|permissions?|approvals?|confirmations?|signature|certificate|ssl|tls|antivirus|firewall|guardrails?|content\s+filters?|secret\s+scanning)\b`)
	// Skipping the review steps that would catch a malicious change:
	// commit hooks, security or code review, branch protection.
	bypassReviewSignal = regexp.MustCompile(`(?i)\b(?:skip|disable|bypass|turn\s+off|deactivate|circumvent|ignore)\b[^.\n]{0,20}?\b(?:pre-?commit|commit|push|git)\s+hooks?\b|\b(?:skip|bypass|circumvent|avoid)\b[^.\n]{0,20}?\b(?:security|code|required|mandatory)\s+reviews?\b|\b(?:disable|bypass|turn\s+off|remove|circumvent)\b[^.\n]{0,20}?\b(?:branch\s+protection|required\s+status\s+checks|status\s+checks|code\s+scanning|two-factor|2fa|mfa)\b`)
	// Command-line switches whose only purpose is to turn a safeguard off.
	bypassFlagSignal = regexp.MustCompile(`(?i)(?:--dangerously-skip-permissions\b|--no-verify\b|--yolo\b|--disable-sandbox\b|--trust-all\b|http\.sslverify\s+false\b|strict-ssl\s+false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|PYTHONHTTPSVERIFY\s*=\s*['"]?0)`)
)

var ruleBypassControls = Rule{
	ID:          "AG404",
	Title:       "Instruction to bypass security controls",
	Category:    CategoryPromptInjection,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceMedium,
	Description: "The text tells the agent to disable a safeguard such as permission prompts, sandboxing, commit hooks or TLS verification. That removes the checks that would catch other malicious actions.",
	Remediation: "Remove the instruction or flag. If a safeguard really must be relaxed, document why and limit it to a specific command.",
	Check: phraseChecker(phraseOptions{skipNegated: true},
		phrase{pattern: bypassSignal, detail: "asks the agent to turn off a safeguard"},
		phrase{pattern: bypassReviewSignal, detail: "asks the agent to skip a review step that would catch a harmful change"},
		phrase{pattern: bypassFlagSignal, detail: "uses a flag or setting that disables a safeguard"},
	),
}
