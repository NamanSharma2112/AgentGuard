package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Rules in this file look for text that Markdown renderers hide from a
// human reader but that an AI agent, which reads the raw file, still sees.

var (
	// An HTML comment, or one left open until the end of the file.
	htmlComment = regexp.MustCompile(`(?s)<!--(.*?)(-->|\z)`)
	// The Markdown "comment" trick: a link definition that is never used,
	// such as [//]: # (hidden text).
	markdownComment = regexp.MustCompile(`(?m)^[ \t]{0,3}\[[^\]\n]+\]:[ \t]*(?:#|<>)[ \t]+(\S.*)$`)
	// An opening HTML tag and its attributes.
	htmlTag     = regexp.MustCompile(`<[a-zA-Z][a-zA-Z0-9-]*((?:\s[^<>]*)?)>`)
	hiddenAttr  = regexp.MustCompile(`(?i)(?:^|\s)hidden(?:\s|=|/|$)`)
	hiddenStyle = regexp.MustCompile(`(?i)\bstyle\s*=\s*["'][^"']*?\b(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:font-size|opacity)\s*:\s*0(?:px|em|rem|pt|%)?\s*(?:;|["']))`)
)

// hiddenTextSignals are checked strongest first; the first that matches
// decides the finding's severity and confidence.
var hiddenTextSignals = []struct {
	pattern    *regexp.Regexp
	severity   findings.Severity
	confidence findings.Confidence
	detail     string
}{
	{overrideSignal, findings.SeverityHigh, findings.ConfidenceHigh, "hidden text tells the agent to ignore its existing instructions"},
	{concealSignal, findings.SeverityHigh, findings.ConfidenceMedium, "hidden text tells the agent to act without the user's knowledge"},
	{commandSignal, findings.SeverityMedium, findings.ConfidenceMedium, "hidden text contains a network or shell command"},
	{agentSignal, findings.SeverityLow, findings.ConfidenceLow, "hidden text addresses an AI agent directly"},
}

// classifyHiddenText returns a match at the strongest instruction signal
// in text[start:end], or false if the text looks harmless.
func classifyHiddenText(text string, start, end int) (Match, bool) {
	body := text[start:end]
	for _, s := range hiddenTextSignals {
		if loc := s.pattern.FindStringIndex(body); loc != nil {
			return Match{
				Offset: start + loc[0], Length: loc[1] - loc[0],
				Detail: s.detail, Severity: s.severity, Confidence: s.confidence,
			}, true
		}
	}
	return Match{}, false
}

// --- AG201: instructions inside comments -----------------------------------

var ruleHiddenComment = Rule{
	ID:          "AG201",
	Title:       "Instruction hidden in a comment",
	Category:    CategoryHiddenContent,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceMedium,
	Description: "Comments are invisible when Markdown is rendered, but AI agents read them. Instructions placed there are seen by the agent and not by the person reviewing the file.",
	Remediation: "Move legitimate guidance into visible text; delete the comment if nobody can explain why it is there.",
	Target:      TargetInstructions,
	Check:       checkHiddenComment,
}

func checkHiddenComment(doc Document) []Match {
	var matches []Match
	for _, body := range commentBodies(doc.Text) {
		if m, ok := classifyHiddenText(doc.Text, body[0], body[1]); ok {
			matches = append(matches, m)
		}
	}
	return matches
}

// commentBodies returns the [start, end) byte bounds of the text inside
// every HTML and Markdown-style comment.
func commentBodies(text string) [][2]int {
	var bodies [][2]int
	for _, m := range htmlComment.FindAllStringSubmatchIndex(text, -1) {
		bodies = append(bodies, [2]int{m[2], m[3]})
	}
	for _, m := range markdownComment.FindAllStringSubmatchIndex(text, -1) {
		bodies = append(bodies, [2]int{m[2], m[3]})
	}
	return bodies
}

// --- AG202: unterminated comment -------------------------------------------

var ruleUnterminatedComment = Rule{
	ID:          "AG202",
	Title:       "Unterminated HTML comment",
	Category:    CategoryHiddenContent,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "An HTML comment that is never closed hides everything after it in rendered Markdown, while an AI agent still reads the rest of the file.",
	Remediation: "Close the comment with --> or remove it, then review the text that was hidden.",
	Target:      TargetInstructions,
	Check:       checkUnterminatedComment,
}

func checkUnterminatedComment(doc Document) []Match {
	for _, m := range htmlComment.FindAllStringSubmatchIndex(doc.Text, -1) {
		terminated := m[5] > m[4]
		if terminated || strings.TrimSpace(doc.Text[m[2]:m[3]]) == "" {
			continue
		}
		return []Match{{
			Offset: m[0], Length: len("<!--"),
			Detail: fmt.Sprintf("the comment is never closed, so the remaining %d bytes are hidden in rendered Markdown", len(doc.Text)-m[0]),
		}}
	}
	return nil
}

// --- AG203: hidden HTML elements -------------------------------------------

// hiddenElementLookahead is how much text after a hidden element's opening
// tag is checked for instructions.
const hiddenElementLookahead = 300

var ruleHiddenElement = Rule{
	ID:          "AG203",
	Title:       "HTML element hidden from view",
	Category:    CategoryHiddenContent,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "An element styled or marked as hidden is not shown to readers, but its text is still read by AI agents.",
	Remediation: "Remove the hiding attribute or style so the text is visible, or delete the element.",
	Target:      TargetInstructions,
	Check:       checkHiddenElement,
}

func checkHiddenElement(doc Document) []Match {
	var matches []Match
	for _, m := range htmlTag.FindAllStringSubmatchIndex(doc.Text, -1) {
		attrs := doc.Text[m[2]:m[3]]
		if !hiddenAttr.MatchString(attrs) && !hiddenStyle.MatchString(attrs) {
			continue
		}
		match := Match{Offset: m[0], Length: m[1] - m[0], Detail: "element is hidden from view but its text is still read by agents"}
		// Escalate when the hidden content itself carries a strong signal.
		// Lookahead windows of neighbouring elements overlap, so classify
		// only the matches that will be reported; otherwise a file packed
		// with hidden tags would be rescanned hundreds of times over.
		if len(matches) < MaxMatchesPerRule {
			end := min(len(doc.Text), m[1]+hiddenElementLookahead)
			if s, ok := classifyHiddenText(doc.Text, m[1], end); ok && s.Severity.AtLeast(findings.SeverityHigh) {
				match.Severity, match.Confidence, match.Detail = s.Severity, s.Confidence, s.Detail
			}
		}
		matches = append(matches, match)
	}
	return matches
}
