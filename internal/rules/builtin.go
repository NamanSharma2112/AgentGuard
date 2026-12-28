package rules

// Builtin returns the built-in rules in ID order. Each call returns a new
// slice, so callers may modify it without affecting other callers.
//
// Rule IDs are grouped by category:
//
//	AG1xx  Unicode and invisible characters
//	AG2xx  Hidden content
//	AG3xx  Encoded payloads
//	AG4xx  Prompt injection
//	AG5xx  Exfiltration and dangerous commands
//	AG6xx  MCP configuration
//	AG7xx  Agent settings (Claude Code)
func Builtin() []Rule {
	return []Rule{
		ruleBidi,
		ruleTagCharacters,
		ruleZeroWidth,
		ruleVariationSelectors,
		ruleInvisibleFiller,
		ruleMixedScript,
		ruleHiddenComment,
		ruleUnterminatedComment,
		ruleHiddenElement,
		ruleBase64Payload,
		ruleHexPayload,
		ruleInstructionOverride,
		ruleConcealment,
		ruleRevealPrompt,
		ruleBypassControls,
		ruleSendSecrets,
		ruleExposeSecrets,
		ruleDownloadExecute,
		ruleSecretURL,
		ruleMCPMalformed,
		ruleMCPInlineScript,
		ruleMCPUnpinnedPackage,
		ruleMCPHardcodedSecret,
		ruleMCPInsecureTransport,
		ruleMCPHostAccess,
		ruleMCPAutoApprove,
		ruleMCPEscapedText,
		ruleSettingsMalformed,
		ruleSettingsCommand,
		ruleSettingsBypass,
		ruleSettingsBroadAllow,
		ruleSettingsMCPApproval,
		ruleSettingsTraffic,
		ruleSettingsSecret,
	}
}
