package output

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/lvnnew/telehound/internal/analyze"
)

var (
	cardTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("245"))
	cardValueStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("252"))
	cardBoxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1).Align(lipgloss.Center)
)

// SummaryCards prints inventory counts, risk severity cards, Hygiene, and optional Dormant.
// bySeverity must be risks-only so CRITICAL/HIGH/… match `risks` finding counts.
// Pass dormant < 0 to omit the DORMANT card (keeps existing callers unchanged in spirit);
// pass >= 0 to show it (0 when activity is absent).
func SummaryCards(o Options, users, roles, resources, edges int, bySeverity map[analyze.Severity]int, hygiene int, dormant ...int) {
	if !o.isHumanSummaryFormat() {
		return
	}
	w := o.writer()
	color := o.ColorEnabled()

	type card struct {
		title    string
		value    int
		severity analyze.Severity // optional styling for severity cards
	}
	cards := []card{
		{"Users", users, ""},
		{"Roles", roles, ""},
		{"Resources", resources, ""},
		{"Edges", edges, ""},
		{"CRITICAL", bySeverity[analyze.SeverityCritical], analyze.SeverityCritical},
		{"HIGH", bySeverity[analyze.SeverityHigh], analyze.SeverityHigh},
		{"MEDIUM", bySeverity[analyze.SeverityMedium], analyze.SeverityMedium},
		{"LOW", bySeverity[analyze.SeverityLow], analyze.SeverityLow},
		{"INFO", bySeverity[analyze.SeverityInfo], analyze.SeverityInfo},
		{"HYGIENE", hygiene, ""},
	}
	if len(dormant) > 0 && dormant[0] >= 0 {
		cards = append(cards, card{"DORMANT", dormant[0], ""})
	}

	if !color {
		parts := make([]string, 0, len(cards))
		for _, c := range cards {
			parts = append(parts, fmt.Sprintf("[%s %d]", c.title, c.value))
		}
		_, _ = fmt.Fprintln(w, wrapPlainCards(parts, terminalWidth()))
		return
	}

	parts := make([]string, 0, len(cards))
	for _, c := range cards {
		var valLine string
		if c.severity != "" {
			valLine = severityCountPill(c.severity, c.value, true)
		} else {
			valLine = cardValueStyle.Render(fmt.Sprintf("%d", c.value))
		}
		inner := cardTitleStyle.Render(c.title) + "\n" + valLine
		parts = append(parts, cardBoxStyle.Render(inner))
	}
	_, _ = fmt.Fprintln(w, wrapStyledCards(parts, terminalWidth()))
}

// wrapStyledCards packs lipgloss card blocks into rows that fit width.
func wrapStyledCards(parts []string, width int) string {
	if width < 40 {
		width = 40
	}
	var rows []string
	var row []string
	rowW := 0
	for _, p := range parts {
		pw := lipgloss.Width(p)
		gap := 0
		if len(row) > 0 {
			gap = 1
		}
		if len(row) > 0 && rowW+gap+pw > width {
			rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, row...))
			row = nil
			rowW = 0
			gap = 0
		}
		row = append(row, p)
		rowW += gap + pw
	}
	if len(row) > 0 {
		rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, row...))
	}
	return strings.Join(rows, "\n")
}

func wrapPlainCards(parts []string, width int) string {
	if width < 40 {
		width = 40
	}
	var rows []string
	var cur string
	for _, p := range parts {
		if cur == "" {
			cur = p
			continue
		}
		cand := cur + " " + p
		if displayWidth(cand) > width {
			rows = append(rows, cur)
			cur = p
			continue
		}
		cur = cand
	}
	if cur != "" {
		rows = append(rows, cur)
	}
	return strings.Join(rows, "\n")
}

func severityCountPill(sev analyze.Severity, n int, color bool) string {
	label := fmt.Sprintf(" %d ", n)
	return SeverityBadgeStyled(sev, label, color)
}

func (o Options) isHumanSummaryFormat() bool {
	switch o.Format {
	case FormatJSON, FormatCSV, FormatMarkdown:
		return false
	default:
		return true
	}
}
