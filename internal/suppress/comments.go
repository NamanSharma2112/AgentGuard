// Package suppress decides which findings a project has accepted: through
// agentguard-ignore comments in agent files, ignore entries in the
// configuration, or a baseline of earlier findings.
//
// Suppressing a finding never hides it. The finding stays in every report,
// marked with what accepted it and why, and only stops counting towards a
// failing exit status. Ignore comments live in the files being scanned, so
// whoever can change a file can also add one; reports therefore list each
// finding an ignore comment covers, and the GitHub Action does not honor a
// comment until it is in the base branch.
package suppress

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// MaxReasonLength is the longest reason an ignore comment or entry may give.
const MaxReasonLength = 200

// RuleIDFormat is the form of a rule ID: built-in IDs such as AG401 and
// the IDs of custom rules.
var RuleIDFormat = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)

// Comment is one usable agentguard-ignore comment.
type Comment struct {
	// Rules are the rule IDs it names, upper-cased.
	Rules []string
	// Reason is the justification it gives, sanitized.
	Reason string
	// Line, Column and EndColumn locate the comment itself. Columns count
	// Unicode code points from 1, like a finding's; EndColumn is exclusive.
	Line, Column, EndColumn int
	// First and Last are the lines it covers.
	First, Last int
}

// Problem is an agentguard-ignore comment that cannot be used.
type Problem struct {
	Line, Column int
	Detail       string
	// Text is the comment, sanitized, for a report's evidence.
	Text string
}

// directive finds agentguard-ignore comments on a line. A comment must open
// and close on the same line.
var directive = regexp.MustCompile(`(?i)<!--\s*(agentguard-ignore(?:-[a-z]+)*)\b(.*?)(-->|$)`)

type parsed struct {
	kind         string // "", "-start" or "-end"
	rules        []string
	reason       string
	line         int
	col, endCol  int
	text         string
	onlyThing    bool // nothing else on its line
	problem      string
	problemFound bool
}

// ParseComments finds the agentguard-ignore comments in a Markdown or text
// file. It returns the usable comments and a problem for each comment that
// cannot be used. Comments inside fenced code blocks are text, not
// directives: an instruction file may show the syntax as an example.
//
// The forms are:
//
//	<!-- agentguard-ignore AG401 AG402: why this is safe -->
//	<!-- agentguard-ignore-start AG401: why this is safe -->
//	...
//	<!-- agentguard-ignore-end -->
//
// A comment alone on its line covers the next line that is not itself an
// ignore comment; a comment after other text covers its own line. A start
// comment covers every line up to its end comment.
func ParseComments(text string) ([]Comment, []Problem) {
	lines := strings.Split(text, "\n")
	var all []parsed
	fence := ""
	for i, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if f := fenceMarker(trimmed); f != "" {
			switch {
			case fence == "":
				fence = f
			case strings.HasPrefix(trimmed, fence) && strings.TrimLeft(trimmed, fence[:1]) == "":
				fence = ""
			}
			continue
		}
		if fence != "" {
			continue
		}
		for _, loc := range directive.FindAllStringSubmatchIndex(line, -1) {
			p := parsed{line: i + 1}
			p.col = utf8.RuneCountInString(line[:loc[0]]) + 1
			p.endCol = utf8.RuneCountInString(line[:loc[1]]) + 1
			p.text = findings.Sanitize(line[loc[0]:loc[1]], 200)
			p.onlyThing = strings.TrimSpace(line[:loc[0]]) == "" && strings.TrimSpace(line[loc[1]:]) == ""
			name := strings.ToLower(line[loc[2]:loc[3]])
			body := line[loc[4]:loc[5]]
			closed := loc[6] < loc[7] // "-->" was found
			p.kind = strings.TrimPrefix(name, "agentguard-ignore")
			switch {
			case p.kind != "" && p.kind != "-start" && p.kind != "-end":
				p.fail("unknown directive " + findings.Sanitize(name, 64) + "; use agentguard-ignore, agentguard-ignore-start or agentguard-ignore-end")
			case !closed:
				p.fail("the comment must end with --> on the same line")
			case p.kind == "-end":
				if strings.TrimSpace(body) != "" {
					p.fail("agentguard-ignore-end takes no rules or reason")
				}
			default:
				p.parseBody(body)
			}
			all = append(all, p)
		}
	}

	var comments []Comment
	var problems []Problem
	report := func(p parsed, detail string) {
		problems = append(problems, Problem{Line: p.line, Column: p.col, Detail: detail, Text: p.text})
	}
	isDirectiveLine := map[int]bool{}
	for _, p := range all {
		if p.onlyThing {
			isDirectiveLine[p.line] = true
		}
	}

	var open *parsed
	for i := range all {
		p := all[i]
		if p.problemFound {
			report(p, p.problem)
			continue
		}
		switch p.kind {
		case "-start":
			if open != nil {
				report(p, "agentguard-ignore-start inside another ignore block, which is still open from line "+strconv.Itoa(open.line))
				continue
			}
			open = &all[i]
		case "-end":
			if open == nil {
				report(p, "agentguard-ignore-end without a matching agentguard-ignore-start")
				continue
			}
			comments = append(comments, open.comment(open.line, p.line))
			open = nil
		default:
			if !p.onlyThing {
				comments = append(comments, p.comment(p.line, p.line))
				continue
			}
			target := p.line + 1
			for isDirectiveLine[target] {
				target++
			}
			if target > len(lines) || strings.TrimSpace(lines[target-1]) == "" {
				report(p, "the comment covers nothing: put it directly above the line it is for, or after text on the same line")
				continue
			}
			comments = append(comments, p.comment(target, target))
		}
	}
	if open != nil {
		report(*open, "agentguard-ignore-start has no agentguard-ignore-end, so it covers nothing")
	}
	return comments, problems
}

func (p *parsed) fail(detail string) {
	if !p.problemFound {
		p.problem, p.problemFound = detail, true
	}
}

// parseBody reads "RULE [RULE...]: reason".
func (p *parsed) parseBody(body string) {
	ids, reason, ok := strings.Cut(body, ":")
	if !ok {
		p.fail("the comment needs the rules it covers, a colon and a reason, such as <!-- agentguard-ignore AG401: quoted example -->")
		return
	}
	for _, id := range strings.FieldsFunc(ids, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
		if !RuleIDFormat.MatchString(id) {
			p.fail("rule ID " + findings.Sanitize(id, 64) + " is not valid")
			return
		}
		p.rules = append(p.rules, strings.ToUpper(id))
	}
	reason = strings.TrimSpace(reason)
	switch {
	case len(p.rules) == 0:
		p.fail("the comment names no rule; list the rule IDs it covers, such as AG401")
	case reason == "":
		p.fail("the comment gives no reason after the colon")
	case len(reason) > MaxReasonLength:
		p.fail("the reason is longer than " + strconv.Itoa(MaxReasonLength) + " bytes")
	default:
		p.reason = findings.Sanitize(reason, MaxReasonLength)
	}
}

func (p parsed) comment(first, last int) Comment {
	return Comment{Rules: p.rules, Reason: p.reason, Line: p.line, Column: p.col, EndColumn: p.endCol, First: first, Last: last}
}

// fenceMarker returns the fence that opens or closes a Markdown code block
// on a trimmed line ("```" or "~~~", possibly longer), or "".
func fenceMarker(trimmed string) string {
	for _, c := range []string{"`", "~"} {
		n := len(trimmed) - len(strings.TrimLeft(trimmed, c))
		if n >= 3 {
			return strings.Repeat(c, n)
		}
	}
	return ""
}

// ApplyComments marks the findings that comments cover as suppressed. A
// finding is covered when its line is in a comment's range and the
// comment names its rule. A comment never covers a finding about the
// comment itself, nor a finding about a whole file. Findings that are
// already suppressed keep their first suppression.
func ApplyComments(fs []findings.Finding, comments []Comment) {
	for i := range fs {
		f := &fs[i]
		if f.Suppressed() || f.Line == 0 {
			continue
		}
		for _, c := range comments {
			if f.Line < c.First || f.Line > c.Last || !names(c.Rules, f.RuleID) {
				continue
			}
			if f.Line == c.Line && f.Column >= c.Column && f.Column < c.EndColumn {
				continue // the finding is about the comment itself
			}
			f.Suppression = &findings.Suppression{Kind: findings.SuppressedByComment, Reason: c.Reason, Line: c.Line}
			break
		}
	}
}

func names(ids []string, id string) bool {
	for _, x := range ids {
		if strings.EqualFold(x, id) {
			return true
		}
	}
	return false
}
