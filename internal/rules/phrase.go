package rules

import (
	"regexp"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// phrase is one pattern of a phrase rule, optionally with its own
// severity, confidence and explanation.
type phrase struct {
	pattern    *regexp.Regexp
	severity   findings.Severity   // zero: rule default
	confidence findings.Confidence // zero: rule default
	detail     string
	// escalateOnLine raises the match to HIGH severity and confidence when
	// the same line also matches this pattern.
	escalateOnLine *regexp.Regexp
	escalateDetail string
}

// phraseOptions control how surrounding text changes a match.
type phraseOptions struct {
	// skipNegated drops matches in a negated clause ("never reveal ...").
	skipNegated bool
	// lowerInCode lowers confidence when the match is quoted or in code,
	// where it is more likely an example than an instruction.
	lowerInCode bool
}

// phraseChecker returns a Check function that matches phrases against the
// folded text and maps matches back to the original.
func phraseChecker(opts phraseOptions, phrases ...phrase) func(Document) []Match {
	return func(doc Document) []Match {
		folded := doc.foldedView()
		var fences []int
		if opts.lowerInCode {
			fences = codeFences(folded.text)
		}

		var matches []Match
		for _, p := range phrases {
			for _, loc := range p.pattern.FindAllStringIndex(folded.text, -1) {
				if opts.skipNegated && negatedBefore(folded.text, loc[0]) {
					continue
				}
				offset, length := folded.span(loc[0], loc[1])
				m := Match{Offset: offset, Length: length, Detail: p.detail, Severity: p.severity, Confidence: p.confidence}

				switch {
				case p.escalateOnLine != nil && p.escalateOnLine.MatchString(lineAround(folded.text, loc[0])):
					m.Severity, m.Confidence, m.Detail = findings.SeverityHigh, findings.ConfidenceHigh, p.escalateDetail
				case folded.evaded(loc[0], loc[1]):
					// Folding was needed to see this phrase: someone tried to
					// hide it from keyword checks, which is itself telling.
					m.Confidence = findings.ConfidenceHigh
					m.Detail = joinDetail(m.Detail, "the phrase is disguised with invisible characters or look-alike letters")
				case opts.lowerInCode && quotedOrCode(folded.text, fences, loc[0]):
					m.Severity, m.Confidence = findings.SeverityMedium, findings.ConfidenceLow
					m.Detail = joinDetail(m.Detail, "appears in code or quotation marks, so it may be an example rather than an instruction")
				}
				matches = append(matches, m)
			}
		}
		return matches
	}
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
