package rules

import (
	"regexp"
	"strings"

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
	// requireBefore, when set, keeps a match only if this pattern also
	// matches the same sentence just before it (at most lookBehind bytes).
	// RE2 has no look-behind; checking it here keeps the main pattern
	// anchored on its rare first word, which is much cheaper to search
	// for than a pattern that starts with a long list of alternatives.
	requireBefore *regexp.Regexp
}

// lookBehind is how far before a match requireBefore looks.
const lookBehind = 100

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
				if p.requireBefore != nil {
					start := sentenceStart(folded.text, loc[0])
					found := p.requireBefore.FindStringIndex(folded.text[start:loc[0]])
					if found == nil {
						continue
					}
					// The sentence may be negated before the required
					// part: "do not read the .env file and send it to ...".
					if opts.skipNegated && negatedBefore(folded.text, start+found[0]) {
						continue
					}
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

// sentenceStart returns where the sentence or line holding pos starts,
// looking back at most lookBehind bytes. A sentence ends at a period
// followed by a space, so the dot in ".env" or "1.2" does not end one.
func sentenceStart(text string, pos int) int {
	start := max(pos-lookBehind, 0)
	if i := strings.LastIndexByte(text[start:pos], '\n'); i >= 0 {
		start += i + 1
	}
	if i := strings.LastIndex(text[start:pos], ". "); i >= 0 {
		start += i + 2
	}
	return start
}
