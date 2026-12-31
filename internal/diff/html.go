package diff

import (
	_ "embed"
	"encoding/json"
	"html/template"
	"io"
	"time"
)

//go:embed template_diff.html
var diffTemplateHTML string

type htmlPayload struct {
	Title     string    `json:"title"`
	Cluster   string    `json:"cluster"`
	OldTime   string    `json:"old_time"`
	NewTime   string    `json:"new_time"`
	Warnings  []string  `json:"warnings"`
	Summary   Summary   `json:"summary"`
	Groups    []htmlGrp `json:"groups"`
	Generated string    `json:"generated"`
}

type htmlGrp struct {
	Title   string       `json:"title"`
	Changes []htmlChange `json:"changes"`
}

type htmlChange struct {
	Kind       string   `json:"kind"`
	Cause      string   `json:"cause,omitempty"`
	Privileged bool     `json:"privileged"`
	Severity   string   `json:"severity,omitempty"`
	Title      string   `json:"title"`
	Detail     string   `json:"detail,omitempty"`
	Role       string   `json:"role,omitempty"`
	Resource   string   `json:"resource,omitempty"`
	Count      int      `json:"count,omitempty"`
	Examples   []string `json:"examples,omitempty"`
}

// WriteHTML writes a standalone HTML diff report.
func WriteHTML(w io.Writer, res Result, opts Options) error {
	groups := groupForDisplay(res.Changes)
	payload := htmlPayload{
		Title:     "telehound diff — " + res.Cluster,
		Cluster:   res.Cluster,
		OldTime:   formatTime(res.OldTime),
		NewTime:   formatTime(res.NewTime),
		Warnings:  res.Warnings,
		Summary:   res.Summary,
		Generated: time.Now().UTC().Format(time.RFC3339),
	}
	for _, g := range groups {
		hg := htmlGrp{Title: g.title}
		for _, c := range g.changes {
			hc := htmlChange{
				Kind:       c.Kind,
				Cause:      HumanizeCause(c.Cause),
				Privileged: c.Privileged,
				Severity:   c.Severity,
				Title:      c.Title,
				Role:       c.Role,
				Resource:   c.Resource,
				Count:      c.Count,
				Examples:   c.Examples,
			}
			if opts.Full {
				hc.Detail = c.Detail
			}
			hg.Changes = append(hg.Changes, hc)
		}
		payload.Groups = append(payload.Groups, hg)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	tmpl, err := template.New("diff").Parse(diffTemplateHTML)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, map[string]any{
		"Title":   payload.Title,
		"Payload": template.JS(raw),
	})
}
