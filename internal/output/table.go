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
// Cells are wrapped or shortened to the terminal width (fallback 120) unless Options.Wide is set.
func PrintBorderedTable(o Options, header []string, rows [][]string) {
	w := o.writer()
	color := o.ColorEnabled()
	fittedRows := fitRowsToTerminal(header, rows, o.Wide)
	widths := columnWidthsDisplay(header, fittedRows)

	top := boxTL + strings.Join(repeatEach(boxH, widths), boxT) + boxTR
	sep := boxL + strings.Join(repeatEach(boxH, widths), boxX) + boxR
	bottom := boxBL + strings.Join(repeatEach(boxH, widths), boxB) + boxBR

	_, _ = fmt.Fprintln(w, top)
	_, _ = fmt.Fprintln(w, borderedRow(header, widths, color, true))
	_, _ = fmt.Fprintln(w, sep)
	for i, row := range fittedRows {
		alt := color && i%2 == 1
		for _, line := range splitRowLines(row) {
			_, _ = fmt.Fprintln(w, borderedRow(line, widths, color, false, alt))
		}
	}
	_, _ = fmt.Fprintln(w, bottom)
}

const fallbackTerminalWidth = 120

func terminalWidth() int {
	fd := int(os.Stdout.Fd())
	if !term.IsTerminal(fd) {
		return fallbackTerminalWidth
	}
	width, _, err := term.GetSize(fd)
	if err != nil || width < 40 {
		return fallbackTerminalWidth
	}
	return width
}

func fitRowsToTerminal(header []string, rows [][]string, wide bool) [][]string {
	if wide {
		return rows
	}
	maxW := terminalWidth()
	widths := columnWidthsDisplay(header, rows)
	// Each column costs two padding spaces and a border, plus the closing border.
	budget := maxW - (len(widths)*3 + 1)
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
		can := widths[i] - minColumnWidth(header, rows, i)
		if can <= 0 {
			continue
		}
		can = min(can, shrink)
		widths[i] -= can
		shrink -= can
	}
	out := make([][]string, len(rows))
	for i, row := range rows {
		nr := make([]string, len(header))
		for j := range header {
			if j < len(row) {
				nr[j] = fitCell(row[j], widths[j])
			}
		}
		out[i] = nr
	}
	return out
}

// minColumnWidth keeps a column wide enough for its longest unbreakable token.
func minColumnWidth(header []string, rows [][]string, col int) int {
	const floor, ceiling = 20, 40
	longest := 0
	for _, row := range rows {
		if col < len(row) {
			longest = max(longest, longestToken(row[col]))
		}
	}
	natural := columnWidthsDisplay(header, rows)[col]
	return max(displayWidth(header[col]), min(natural, floor), min(longest, ceiling))
}

func splitRowLines(row []string) [][]string {
	cells := make([][]string, len(row))
	height := 1
	for i, c := range row {
		cells[i] = strings.Split(c, "\n")
		height = max(height, len(cells[i]))
	}
	out := make([][]string, height)
	for n := range out {
		line := make([]string, len(row))
		for i := range cells {
			if n < len(cells[i]) {
				line[i] = cells[i][n]
			}
		}
		out[n] = line
	}
	return out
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
			for _, line := range strings.Split(c, "\n") {
				w[i] = max(w[i], displayWidth(line))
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
