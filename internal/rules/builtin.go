package rules

// Builtin returns the built-in rules in ID order. Each call returns a new
// slice, so callers may modify it without affecting other callers.
//
// Rule IDs are grouped by category:
//
//	AG1xx  Unicode and invisible characters
//	AG2xx  Hidden content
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
	}
}
