package report

import (
	_ "embed"
	"html/template"
	"io"
	"time"
)

//go:embed template.html
var htmlTemplate string

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"formatTime": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format(time.RFC3339)
	},
}).Parse(htmlTemplate))

// htmlData wraps ReportData with formatted timestamps for the template.
type htmlData struct {
	ReportData
	CapturedAt  string
	GeneratedAt string
}

// WriteHTML renders a self-contained HTML report.
func WriteHTML(w io.Writer, data ReportData) error {
	hd := htmlData{
		ReportData:  data,
		CapturedAt:  formatTime(data.CapturedAt),
		GeneratedAt: formatTime(data.GeneratedAt),
	}
	return reportTmpl.Execute(w, hd)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339)
}
