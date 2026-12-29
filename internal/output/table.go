package output

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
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
func PrintBorderedTable(o Options, header []string, rows [][]string) {
	w := o.writer()
	color := o.ColorEnabled()
	widths := columnWidthsDisplay(header, rows)

	top := boxTL + strings.Join(repeatEach(boxH, widths), boxT) + boxTR
	sep := boxL + strings.Join(repeatEach(boxH, widths), boxX) + boxR
	bottom := boxBL + strings.Join(repeatEach(boxH, widths), boxB) + boxBR

	_, _ = fmt.Fprintln(w, top)
	_, _ = fmt.Fprintln(w, borderedRow(header, widths, color, true))
	_, _ = fmt.Fprintln(w, sep)
	for i, row := range rows {
		alt := color && i%2 == 1
		_, _ = fmt.Fprintln(w, borderedRow(row, widths, color, false, alt))
	}
	_, _ = fmt.Fprintln(w, bottom)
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
