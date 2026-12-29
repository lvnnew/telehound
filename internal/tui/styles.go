package tui

import "github.com/charmbracelet/lipgloss"

var (
	colorTeal  = lipgloss.Color("37")
	colorCyan  = lipgloss.Color("73")
	colorSlate = lipgloss.Color("245")
	colorDim   = lipgloss.Color("240")
	colorBg    = lipgloss.Color("236")
	colorPanel = lipgloss.Color("235")

	tabActiveStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(colorTeal).
			Background(colorPanel).
			Padding(0, 1)

	tabInactiveStyle = lipgloss.NewStyle().
				Foreground(colorSlate).
				Padding(0, 1)

	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(colorCyan)

	statusStyle = lipgloss.NewStyle().
			Foreground(colorSlate).
			Background(colorBg).
			Padding(0, 1)

	detailTitleStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(colorTeal).
				MarginBottom(1)

	panelStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorDim).
			Padding(0, 1)

	helpOverlayStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(colorTeal).
				Padding(1, 2).
				Background(colorPanel)
)

func severityBadge(sev string) string {
	switch sev {
	case "critical":
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("196")).Padding(0, 1).Render("CRITICAL")
	case "high":
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("208")).Padding(0, 1).Render("HIGH")
	case "medium":
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("16")).Background(lipgloss.Color("214")).Padding(0, 1).Render("MEDIUM")
	case "low":
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("32")).Padding(0, 1).Render("LOW")
	default:
		return lipgloss.NewStyle().Foreground(colorSlate).Background(lipgloss.Color("238")).Padding(0, 1).Render("INFO")
	}
}
