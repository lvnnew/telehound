package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

// Model is the telehound TUI state.
type Model struct {
	snap    *snapshot.Snapshot
	eval    *rbac.Evaluator
	risks   []analyze.Finding
	orphans []analyze.Finding

	active pane
	list   list.Model
	detail viewport.Model
	help   help.Model
	keys   keyMap

	width  int
	height int

	showHelp    bool
	detailFocus bool
	quitting    bool
}

// New builds a TUI model from a snapshot and risk configuration.
func New(snap *snapshot.Snapshot, riskCfg config.Config) Model {
	eval := &rbac.Evaluator{Snap: snap}
	risks := analyze.FindRisks(snap, riskCfg.Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)

	delegate := list.NewDefaultDelegate()
	delegate.ShowDescription = true
	delegate.Styles.SelectedTitle = delegate.Styles.SelectedTitle.Foreground(colorTeal)
	delegate.Styles.SelectedDesc = delegate.Styles.SelectedDesc.Foreground(colorCyan)

	l := list.New(buildUserItems(snap), delegate, 0, 0)
	l.Title = "Users"
	l.SetShowFilter(true)
	l.SetFilteringEnabled(true)
	l.SetShowStatusBar(true)
	l.SetShowHelp(false)
	l.DisableQuitKeybindings()
	l.Styles.Title = titleStyle
	l.Styles.PaginationStyle = lipgloss.NewStyle().Foreground(colorSlate)
	l.Styles.HelpStyle = lipgloss.NewStyle().Foreground(colorDim)

	vp := viewport.New(0, 0)
	vp.Style = lipgloss.NewStyle().Padding(0, 1)

	m := Model{
		snap:    snap,
		eval:    eval,
		risks:   risks,
		orphans: orphans,
		active:  paneUsers,
		list:    l,
		detail:  vp,
		help:    help.New(),
		keys:    defaultKeyMap(),
	}
	m.refreshDetail()
	return m
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	return nil
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if m.showHelp {
			if key.Matches(msg, m.keys.Help) || key.Matches(msg, m.keys.Quit) {
				m.showHelp = false
				return m, nil
			}
			return m, nil
		}

		if m.list.FilterState() == list.Filtering {
			var cmd tea.Cmd
			m.list, cmd = m.list.Update(msg)
			return m, cmd
		}

		if m.detailFocus {
			switch msg.String() {
			case "esc", "enter":
				m.detailFocus = false
				return m, nil
			case "up", "k", "pgup":
				m.detail.ScrollUp(1)
				return m, nil
			case "down", "j", "pgdown":
				m.detail.ScrollDown(1)
				return m, nil
			}
		}

		switch {
		case key.Matches(msg, m.keys.Quit):
			m.quitting = true
			return m, tea.Quit
		case key.Matches(msg, m.keys.Help):
			m.showHelp = true
			return m, nil
		case key.Matches(msg, m.keys.TabNext):
			m.switchPane((m.active + 1) % 4)
			return m, nil
		case key.Matches(msg, m.keys.Tab1):
			m.switchPane(paneUsers)
			return m, nil
		case key.Matches(msg, m.keys.Tab2):
			m.switchPane(paneResources)
			return m, nil
		case key.Matches(msg, m.keys.Tab3):
			m.switchPane(paneRisks)
			return m, nil
		case key.Matches(msg, m.keys.Tab4):
			m.switchPane(paneOrphans)
			return m, nil
		case key.Matches(msg, m.keys.Filter):
			m.detailFocus = false
			var cmd tea.Cmd
			m.list, cmd = m.list.Update(msg)
			return m, cmd
		case key.Matches(msg, m.keys.Enter):
			m.detailFocus = true
			return m, nil
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.layout()
		return m, nil
	}

	var cmd tea.Cmd
	prev := m.selectedIndex()
	if !m.detailFocus {
		m.list, cmd = m.list.Update(msg)
		if m.selectedIndex() != prev {
			m.refreshDetail()
			m.detail.GotoTop()
		}
	}
	return m, cmd
}

// View implements tea.Model.
func (m Model) View() string {
	if m.quitting {
		return ""
	}
	if m.width == 0 {
		return "Initializing…\n"
	}

	tabs := m.renderTabs()
	main := lipgloss.JoinHorizontal(lipgloss.Top, m.renderList(), m.renderDetail())
	status := m.renderStatus()

	body := lipgloss.JoinVertical(lipgloss.Left, tabs, main, status)
	if m.showHelp {
		overlay := m.renderHelp()
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, overlay)
	}
	return body
}

func (m *Model) switchPane(p pane) {
	if m.active == p {
		return
	}
	m.active = p
	m.detailFocus = false
	var items []list.Item
	var title string
	switch p {
	case paneUsers:
		items = buildUserItems(m.snap)
		title = "Users"
	case paneResources:
		items = buildResourceItems(m.snap)
		title = "Resources"
	case paneRisks:
		items = buildRiskItems(m.risks)
		title = "Risks"
	case paneOrphans:
		items = buildOrphanItems(m.orphans)
		title = "Orphans"
	}
	cmd := m.list.SetItems(items)
	_ = cmd
	m.list.Title = title
	m.list.ResetSelected()
	m.refreshDetail()
	m.layout()
}

func buildRiskItems(findings []analyze.Finding) []list.Item {
	items := buildFindingItems(paneRisks, findings)
	for i, it := range items {
		li := it.(listItem)
		if li.finding != nil {
			li.title = severityBadge(string(li.finding.Severity)) + " " + li.finding.Title
			items[i] = li
		}
	}
	return items
}

func buildOrphanItems(findings []analyze.Finding) []list.Item {
	items := buildFindingItems(paneOrphans, findings)
	for i, it := range items {
		li := it.(listItem)
		if li.finding != nil {
			li.title = severityBadge(string(li.finding.Severity)) + " " + li.finding.Title
			items[i] = li
		}
	}
	return items
}

func (m *Model) layout() {
	if m.width < 40 || m.height < 8 {
		return
	}
	const tabH, statusH = 1, 1
	mainH := m.height - tabH - statusH
	listW := m.width / 3
	if listW < 28 {
		listW = 28
	}
	if listW > m.width-20 {
		listW = m.width - 20
	}
	detailW := m.width - listW
	m.list.SetSize(listW, mainH)
	m.detail.Width = detailW - 2
	m.detail.Height = mainH - 2
	m.detail.SetContent(m.detailContent())
}

func (m Model) renderTabs() string {
	labels := []string{"Users", "Resources", "Risks", "Orphans"}
	var parts []string
	for i, label := range labels {
		style := tabInactiveStyle
		if pane(i) == m.active {
			style = tabActiveStyle
		}
		parts = append(parts, style.Render(fmt.Sprintf("%d %s", i+1, label)))
	}
	return lipgloss.JoinHorizontal(lipgloss.Left, parts...)
}

func (m Model) renderList() string {
	return panelStyle.Width(m.list.Width() + 2).Height(m.list.Height() + 2).Render(m.list.View())
}

func (m Model) renderDetail() string {
	content := m.detail.View()
	w := m.detail.Width + 2
	h := m.detail.Height + 2
	border := colorDim
	if m.detailFocus {
		border = colorTeal
	}
	style := panelStyle.BorderForeground(border)
	return style.Width(w).Height(h).Render(content)
}

func (m Model) renderStatus() string {
	cluster := m.snap.Meta.ClusterName
	if cluster == "" {
		cluster = "cluster"
	}
	edges := len(m.eval.AccessMatrixDisplay())
	counts := strings.Join([]string{
		output.Plural(len(m.snap.Users), "user", "users"),
		output.Plural(len(m.snap.Roles), "role", "roles"),
		output.Plural(resourceCount(m.snap), "resource", "resources"),
		output.Plural(edges, "grant", "grants"),
		output.Plural(len(m.risks), "risk", "risks"),
		output.Plural(len(m.orphans), "orphan", "orphans"),
	}, " · ")
	hint := "↑↓ select · enter drill · / filter · tab/1-4 panes · ? help · q quit"
	line := fmt.Sprintf(" %s │ %s │ %s", cluster, counts, hint)
	if lipgloss.Width(line) > m.width && m.width > 0 {
		line = lipgloss.NewStyle().Width(m.width).Render(line)
	}
	return statusStyle.Width(m.width).Render(line)
}

func (m Model) renderHelp() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("telehound UI"))
	b.WriteString("\n\n")
	b.WriteString(m.help.View(m.keys))
	b.WriteString("\n\n")
	b.WriteString("↑/↓ or j/k     move selection\n")
	b.WriteString("enter          focus detail pane (↑↓/jk scroll; esc back to list)\n")
	b.WriteString("/              filter list\n")
	b.WriteString("esc            clear filter\n")
	b.WriteString("tab / 1-4      switch panes\n")
	b.WriteString("?              toggle this help\n")
	b.WriteString("q / ctrl+c     quit\n")
	return helpOverlayStyle.Render(b.String())
}

func (m *Model) refreshDetail() {
	m.detail.SetContent(m.detailContent())
}

func (m Model) detailContent() string {
	it, ok := m.list.SelectedItem().(listItem)
	if !ok {
		return ""
	}
	switch it.pane {
	case paneUsers:
		return renderUserDetail(m.snap, m.eval, it.user)
	case paneResources:
		return renderResourceDetail(m.eval, it.resKind, it.resName)
	case paneRisks, paneOrphans:
		return renderFindingDetail(it.finding)
	default:
		return ""
	}
}

func (m Model) selectedIndex() int {
	return m.list.Index()
}

func resourceCount(snap *snapshot.Snapshot) int {
	return len(snap.Nodes) + len(snap.KubeClusters) + len(snap.Databases) +
		len(snap.Apps) + len(snap.WindowsDesktops)
}
