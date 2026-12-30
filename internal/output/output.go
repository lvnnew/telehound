package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"github.com/lvnnew/telehound/internal/analyze"
)

// Format selects the output serialization.
type Format string

const (
	FormatAuto     Format = "auto"
	FormatTable    Format = "table"
	FormatTree     Format = "tree"
	FormatCompact  Format = "compact"
	FormatJSON     Format = "json"
	FormatCSV      Format = "csv"
	FormatMarkdown Format = "markdown"
)

// Options control rendering.
type Options struct {
	Format  Format
	NoColor bool
	Wide    bool
	Writer  io.Writer
}

func (o Options) writer() io.Writer {
	if o.Writer != nil {
		return o.Writer
	}
	return os.Stdout
}

// ColorEnabled reports whether ANSI styling should be applied.
func (o Options) ColorEnabled() bool {
	if o.NoColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	fd := int(os.Stdout.Fd())
	return term.IsTerminal(fd)
}

var (
	headerStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	mutedStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
)

// SeverityBadge returns a styled severity label pill.
func SeverityBadge(severity analyze.Severity, color bool) string {
	return SeverityBadgeStyled(severity, strings.ToUpper(string(severity)), color)
}

// SeverityBadgeStyled renders text with severity-colored pill styling.
func SeverityBadgeStyled(severity analyze.Severity, text string, color bool) string {
	if !color {
		return strings.ToUpper(string(severity))
	}
	if text == "" {
		text = strings.ToUpper(string(severity))
	}
	switch severity {
	case analyze.SeverityCritical:
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color("196")).Render(" " + text + " ")
	case analyze.SeverityHigh:
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color("208")).Render(" " + text + " ")
	case analyze.SeverityMedium:
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("228")).Render(" " + text + " ")
	case analyze.SeverityLow:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("255")).Background(lipgloss.Color("33")).Render(" " + text + " ")
	default:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("240")).Render(" " + text + " ")
	}
}

// WriteJSON encodes v with indentation.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// WriteCSV writes a header row and data rows.
func WriteCSV(w io.Writer, header []string, rows [][]string) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, row := range rows {
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteMarkdownTable renders a GitHub-flavored markdown table.
func WriteMarkdownTable(w io.Writer, header []string, rows [][]string) error {
	if _, err := fmt.Fprintln(w, "| "+strings.Join(header, " | ")+" |"); err != nil {
		return err
	}
	sep := make([]string, len(header))
	for i := range sep {
		sep[i] = "---"
	}
	if _, err := fmt.Fprintln(w, "| "+strings.Join(sep, " | ")+" |"); err != nil {
		return err
	}
	for _, row := range rows {
		if _, err := fmt.Fprintln(w, "| "+strings.Join(escapeMDCells(row), " | ")+" |"); err != nil {
			return err
		}
	}
	return nil
}

func escapeMDCells(cells []string) []string {
	out := make([]string, len(cells))
	for i, c := range cells {
		c = strings.ReplaceAll(c, "|", "\\|")
		out[i] = c
	}
	return out
}

// SummaryLine prints cluster inventory counts.
func SummaryLine(o Options, users, roles, resources, edges int, bySeverity map[analyze.Severity]int) {
	w := o.writer()
	color := o.ColorEnabled()
	line := fmt.Sprintf(
		"users=%d roles=%d resources=%d access_edges=%d | critical=%d high=%d medium=%d low=%d info=%d",
		users, roles, resources, edges,
		bySeverity[analyze.SeverityCritical],
		bySeverity[analyze.SeverityHigh],
		bySeverity[analyze.SeverityMedium],
		bySeverity[analyze.SeverityLow],
		bySeverity[analyze.SeverityInfo],
	)
	if color {
		line = mutedStyle.Render(line)
	}
	_, _ = fmt.Fprintln(w, line)
}

// PrintTable prints a fixed-width table with optional colored header.
func PrintTable(o Options, header []string, rows [][]string) {
	w := o.writer()
	color := o.ColorEnabled()
	widths := columnWidths(header, rows)
	hdrStyle := &headerStyle
	if !color {
		hdrStyle = nil
	}
	_, _ = fmt.Fprintln(w, renderRow(header, widths, hdrStyle))
	for _, row := range rows {
		_, _ = fmt.Fprintln(w, renderRow(row, widths, nil))
	}
}

func columnWidths(header []string, rows [][]string) []int {
	w := make([]int, len(header))
	for i, h := range header {
		w[i] = len(h)
	}
	for _, row := range rows {
		for i, c := range row {
			if i >= len(w) {
				continue
			}
			if len(c) > w[i] {
				w[i] = len(c)
			}
		}
	}
	return w
}

func renderRow(cells []string, widths []int, style *lipgloss.Style) string {
	parts := make([]string, len(widths))
	for i := range widths {
		cell := ""
		if i < len(cells) {
			cell = cells[i]
		}
		padded := padRight(cell, widths[i])
		if style != nil {
			padded = style.Render(padded)
		}
		parts[i] = padded
	}
	return strings.Join(parts, "  ")
}

func padRight(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}

// FindingRow builds display cells for a finding (plain text severity for CSV/MD).
// Columns: severity, id, title, subject, evidence, fix.
func FindingRow(f analyze.Finding, color bool, sevCol bool) []string {
	sev := string(f.Severity)
	if sevCol && color {
		sev = SeverityBadge(f.Severity, true)
	} else {
		sev = strings.ToUpper(sev)
	}
	return []string{sev, f.ID, f.Title, findingSubjectTags(f), f.DisplayEvidence(), f.Fix}
}

func findingSubjectTags(f analyze.Finding) string {
	subj := f.Subject()
	var tags []string
	if f.HasTag(analyze.TagPreset) {
		tags = append(tags, "preset")
	}
	if f.HasTag(analyze.TagUnassigned) {
		tags = append(tags, "unassigned")
	}
	if f.HasTag(analyze.TagBot) {
		tags = append(tags, "bot")
	}
	for _, t := range tags {
		subj += " [" + t + "]"
	}
	return subj
}

// compactEvidence drops the role name that the Subject column already shows.
func compactEvidence(f analyze.Finding) string {
	ev := f.DisplayEvidence()
	subj := f.Subject()
	if subj == "" {
		return ev
	}
	for _, prefix := range []string{"role " + subj + ": ", "role " + subj + " "} {
		if rest, ok := strings.CutPrefix(ev, prefix); ok {
			return strings.TrimPrefix(rest, "is ")
		}
	}
	if strings.HasPrefix(ev, subj+" gives ") {
		return strings.TrimPrefix(ev, subj+" ")
	}
	return ev
}

// FindingRowCompact builds Subject | Evidence cells for grouped risk tables.
func FindingRowCompact(f analyze.Finding) []string {
	return []string{findingSubjectTags(f), compactEvidence(f)}
}

// GrantRow builds cells for an access grant.
func GrantRow(g struct {
	User, Role, Kind, Resource, Access string
}) []string {
	return []string{g.User, g.Role, g.Kind, g.Resource, g.Access}
}

// CountSeverities tallies findings by severity.
func CountSeverities(findings []analyze.Finding) map[analyze.Severity]int {
	m := make(map[analyze.Severity]int)
	for _, f := range findings {
		m[f.Severity]++
	}
	return m
}
