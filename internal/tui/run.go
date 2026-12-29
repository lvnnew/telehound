package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/snapshot"
)

// Run starts the interactive TUI for the given snapshot.
func Run(snap *snapshot.Snapshot, riskCfg config.Config) error {
	if snap == nil {
		return nil
	}
	p := tea.NewProgram(New(snap, riskCfg), tea.WithAltScreen())
	_, err := p.Run()
	return err
}
