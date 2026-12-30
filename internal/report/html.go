package report

import (
	_ "embed"
	"encoding/json"
	"html/template"
	"io"
	"strings"
)

//go:embed template.html
var htmlTemplate string

var reportTmpl = template.Must(template.New("report").Parse(htmlTemplate))

type htmlPage struct {
	Title   string
	Payload template.JS
}

// WriteHTML renders a self-contained HTML report.
func WriteHTML(w io.Writer, data ReportData) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	safe := strings.ReplaceAll(string(raw), "<", "\\u003c")
	title := "TELEHOUND"
	if data.ClusterName != "" {
		title += " — " + data.ClusterName
	}
	return reportTmpl.Execute(w, htmlPage{Title: title, Payload: template.JS(safe)})
}
