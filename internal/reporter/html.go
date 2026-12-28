package reporter

import (
	"bytes"
	"cmp"
	"fmt"
	"html/template"
	"io"
)

// HTML writes r as a single, self-contained HTML page.
//
// Every value comes from the scanned repository or the user's configuration,
// so the page is built with html/template, which escapes each value for the
// place it appears in, and each value is also passed through the same
// sanitizer as the terminal report, so invisible or bidirectional characters
// show as <U+...> markers instead of reordering the text around them. The
// page carries a Content-Security-Policy that allows no scripts, no network
// requests and no external resources: even an escaping mistake could not run
// code or send the report anywhere. Like the other formats, it contains the
// engine's short, redacted excerpts and never whole files.
func HTML(w io.Writer, r Report) error {
	c := r.counts()
	data := htmlData{Report: r}
	for _, s := range severities {
		data.Counts = append(data.Counts, htmlCount{Label: s.String(), Class: lower(s), N: c[s]})
	}
	for _, f := range r.Findings {
		data.Findings = append(data.Findings, htmlFinding{
			Severity:    f.Severity.String(),
			Class:       lower(f.Severity),
			Confidence:  f.Confidence.String(),
			RuleID:      name(f.RuleID),
			Title:       name(f.Title),
			Location:    location(f),
			Reason:      text(cmp.Or(f.Detail, f.Description)),
			Evidence:    text(f.Evidence),
			Remediation: text(f.Remediation),
		})
	}
	for _, f := range r.Suppressed {
		data.Suppressed = append(data.Suppressed, htmlSuppressed{
			Severity: f.Severity.String(),
			RuleID:   name(f.RuleID),
			Title:    name(f.Title),
			Location: location(f),
			By:       suppressedBy(f.Suppression),
		})
	}

	var buf bytes.Buffer
	if err := htmlPage.Execute(&buf, data); err != nil {
		return fmt.Errorf("render HTML report: %w", err)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

type htmlData struct {
	Report     Report
	Counts     []htmlCount
	Findings   []htmlFinding
	Suppressed []htmlSuppressed
}

type htmlSuppressed struct {
	Severity, RuleID, Title, Location, By string
}

type htmlCount struct {
	Label, Class string
	N            int
}

type htmlFinding struct {
	Severity, Class, Confidence, RuleID, Title string
	Location, Reason, Evidence, Remediation    string
}

var htmlPage = template.Must(template.New("report").Funcs(template.FuncMap{
	"name": name,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentGuard report: {{name .Report.Repository}}</title>
<style>
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f6f7f9;color:#1b2430}
main{max-width:980px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.meta{color:#5b6778;margin:0 0 24px}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin:0;padding:0;list-style:none}
.counts li{background:#fff;border:1px solid #dde2e8;border-radius:8px;padding:8px 14px}
.counts b{font-size:20px;margin-right:6px}
.f{background:#fff;border:1px solid #dde2e8;border-left:5px solid #8a96a8;border-radius:8px;padding:14px 18px;margin:0 0 12px}
.f h3{font-size:16px;margin:0 0 8px}
.f dl{display:grid;grid-template-columns:110px 1fr;gap:4px 12px;margin:0}
.f dt{color:#5b6778}.f dd{margin:0;overflow-wrap:anywhere}
code{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f0f2f5;border-radius:4px;padding:1px 4px}
.sev{display:inline-block;font-size:12px;font-weight:700;border-radius:4px;padding:1px 6px;margin-right:6px;color:#fff;background:#8a96a8}
.critical{border-left-color:#7a0b16}.critical .sev{background:#7a0b16}
.counts .critical b{color:#7a0b16}.counts .high b{color:#c62828}.counts .medium b{color:#b26a00}.counts .low b{color:#2f6fc6}
.high{border-left-color:#c62828}.high .sev{background:#c62828}
.medium{border-left-color:#b26a00}.medium .sev{background:#b26a00}
.low{border-left-color:#2f6fc6}.low .sev{background:#2f6fc6}
.note{color:#5b6778;font-size:13px;margin-top:32px}
table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #dde2e8;border-radius:8px;font-size:14px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #eef1f4;vertical-align:top;overflow-wrap:anywhere}
th{color:#5b6778;font-weight:600}
</style>
</head>
<body>
<main>
<h1>AgentGuard report</h1>
<p class="meta">Repository <b>{{name .Report.Repository}}</b> · {{.Report.Tool}} {{.Report.Version}} · {{.Report.FilesDiscovered}} files discovered, {{.Report.FilesScanned}} scanned · findings at or above {{.Report.MinSeverity}}</p>
<ul class="counts">{{range .Counts}}<li{{if .N}} class="{{.Class}}"{{end}}><b>{{.N}}</b>{{.Label}}</li>{{end}}</ul>
{{if .Report.Hidden}}<p class="meta">Not shown: {{.Report.Hidden}} below {{.Report.MinSeverity}}.</p>{{end}}
<h2>Findings ({{len .Findings}})</h2>
{{range .Findings}}<section class="f {{.Class}}">
<h3><span class="sev">{{.Severity}}</span><code>{{.RuleID}}</code> {{.Title}}</h3>
<dl>
<dt>Location</dt><dd><code>{{.Location}}</code></dd>
<dt>Confidence</dt><dd>{{.Confidence}}</dd>
<dt>Reason</dt><dd>{{.Reason}}</dd>
{{if .Evidence}}<dt>Evidence</dt><dd><code>{{.Evidence}}</code></dd>{{end}}
{{if .Remediation}}<dt>Fix</dt><dd>{{.Remediation}}</dd>{{end}}
</dl>
</section>
{{else}}<p>No findings.</p>
{{end}}
{{if .Suppressed}}<h2>Suppressed ({{len .Suppressed}})</h2>
<p class="meta">Accepted by an ignore comment, the configuration or a baseline. They are listed here but do not count.</p>
<table>
<tr><th>Severity</th><th>Rule</th><th>Location</th><th>Accepted by</th></tr>
{{range .Suppressed}}<tr><td>{{.Severity}}</td><td><code>{{.RuleID}}</code> {{.Title}}</td><td><code>{{.Location}}</code></td><td>{{.By}}</td></tr>
{{end}}</table>
{{end}}
<p class="note">AgentGuard reports suspicious indicators in AI agent instruction and configuration files. A report with no findings does not prove a repository is safe. Evidence excerpts are shortened, and credentials in them are redacted.</p>
</main>
</body>
</html>
`))
