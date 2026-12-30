package output

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

const (
	boxH  = "─"
	boxV  = "│"
	boxTL = "┌"
	boxTR = "┐"
	boxBL = "└"
	boxBR = "┘"
	boxT  = "┬"
	boxB  = "┴"
	boxL  = "├"
	boxR  = "┤"
	boxX  = "┼"
)

var borderedHeaderStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
var borderedAltRowStyle = lipgloss.NewStyle().Background(lipgloss.Color("236"))

// PrintBorderedTable renders a Unicode box-drawing table.
// When stdout is a terminal, columns are truncated to fit the width.
func PrintBorderedTable(o Options, header []string, rows [][]string) {
	w := o.writer()
	color := o.ColorEnabled()
	fittedRows := truncateRowsToTerminal(header, rows)
	widths := columnWidthsDisplay(header, fittedRows)

	top := boxTL + strings.Join(repeatEach(boxH, widths), boxT) + boxTR
	sep := boxL + strings.Join(repeatEach(boxH, widths), boxX) + boxR
	bottom := boxBL + strings.Join(repeatEach(boxH, widths), boxB) + boxBR

	_, _ = fmt.Fprintln(w, top)
	_, _ = fmt.Fprintln(w, borderedRow(header, widths, color, true))
	_, _ = fmt.Fprintln(w, sep)
	for i, row := range fittedRows {
		alt := color && i%2 == 1
		_, _ = fmt.Fprintln(w, borderedRow(row, widths, color, false, alt))
	}
	_, _ = fmt.Fprintln(w, bottom)
}

func terminalWidth() int {
	fd := int(os.Stdout.Fd())
	if !term.IsTerminal(fd) {
		return 0
	}
	width, _, err := term.GetSize(fd)
	if err != nil || width < 40 {
		return 0
	}
	return width
}

func truncateRowsToTerminal(header []string, rows [][]string) [][]string {
	maxW := terminalWidth()
	if maxW <= 0 {
		return rows
	}
	widths := columnWidthsDisplay(header, rows)
	// box overhead: left+right borders + 3 spaces padding per column + separators
	overhead := 2 + len(widths)*3 + (len(widths)-1)*1
	budget := maxW - overhead
	if budget < len(widths)*4 {
		budget = len(widths) * 4
	}
	total := 0
	for _, w := range widths {
		total += w
	}
	if total <= budget {
		return rows
	}
	// Shrink from the last column backward, keeping earlier columns preferred.
	shrink := total - budget
	for i := len(widths) - 1; i >= 0 && shrink > 0; i-- {
		minW := displayWidth(header[i])
		if minW < 6 {
			minW = 6
		}
		can := widths[i] - minW
		if can <= 0 {
			continue
		}
		if can > shrink {
			widths[i] -= shrink
			shrink = 0
		} else {
			widths[i] -= can
			shrink -= can
		}
	}
	out := make([][]string, len(rows))
	for i, row := range rows {
		nr := make([]string, len(header))
		for j := range header {
			cell := ""
			if j < len(row) {
				cell = row[j]
			}
			nr[j] = truncateDisplay(cell, widths[j])
		}
		out[i] = nr
	}
	return out
}

func truncateDisplay(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if displayWidth(s) <= max {
		return s
	}
	if max <= 1 {
		return "…"
	}
	// Walk runes until width fits with ellipsis.
	var b strings.Builder
	width := 0
	for _, r := range s {
		rw := 1
		if r == '\t' {
			rw = 4
		}
		if width+rw > max-1 {
			break
		}
		b.WriteRune(r)
		width += rw
	}
	b.WriteRune('…')
	return b.String()
}

func repeatEach(s string, widths []int) []string {
	out := make([]string, len(widths))
	for i, w := range widths {
		out[i] = strings.Repeat(s, w+2)
	}
	return out
}

func columnWidthsDisplay(header []string, rows [][]string) []int {
	w := make([]int, len(header))
	for i, h := range header {
		w[i] = displayWidth(h)
	}
	for _, row := range rows {
		for i, c := range row {
			if i >= len(w) {
				continue
			}
			dw := displayWidth(c)
			if dw > w[i] {
				w[i] = dw
			}
		}
	}
	return w
}

func displayWidth(s string) int {
	// lipgloss width handles ANSI; for plain cells use rune count approximation
	if !strings.Contains(s, "\x1b") {
		return utf8.RuneCountInString(s)
	}
	return lipgloss.Width(s)
}

func borderedRow(cells []string, widths []int, color, isHeader bool, alt ...bool) string {
	parts := make([]string, len(widths))
	for i, width := range widths {
		cell := ""
		if i < len(cells) {
			cell = cells[i]
		}
		padded := padDisplay(cell, width)
		if color && isHeader {
			padded = borderedHeaderStyle.Render(padded)
		} else if len(alt) > 0 && alt[0] && color {
			padded = borderedAltRowStyle.Render(padded)
		}
		parts[i] = " " + padded + " "
	}
	return boxV + strings.Join(parts, boxV) + boxV
}

func padDisplay(s string, width int) string {
	cur := displayWidth(s)
	if cur >= width {
		return s
	}
	return s + strings.Repeat(" ", width-cur)
}
