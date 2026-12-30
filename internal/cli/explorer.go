package cli

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"github.com/lvnnew/telehound/internal/snapshot"
	"github.com/lvnnew/telehound/internal/tui"
)

// explorerDeps is the injectable seam for Explorer double-click detection.
type explorerDeps struct {
	GOOS         string
	Args         []string
	ConsoleAlone func() bool
}

// shouldShowExplorerWelcome reports whether telehound was likely started by
// double-clicking the .exe in Windows Explorer (own console, no args).
func shouldShowExplorerWelcome(d explorerDeps) bool {
	if d.GOOS != "windows" {
		return false
	}
	if len(d.Args) != 1 {
		return false
	}
	if d.ConsoleAlone == nil {
		return false
	}
	return d.ConsoleAlone()
}

func defaultExplorerDeps() explorerDeps {
	return explorerDeps{
		GOOS:         runtime.GOOS,
		Args:         os.Args,
		ConsoleAlone: consoleOwnedByThisProcess,
	}
}

// maybeRunExplorerWelcome intercepts a Windows Explorer double-click launch.
// Returns (handled, err). When handled is false, the normal CLI should run.
func maybeRunExplorerWelcome() (bool, error) {
	if !shouldShowExplorerWelcome(defaultExplorerDeps()) {
		return false, nil
	}
	return true, runExplorerWelcome(os.Stdout, os.Stdin)
}

func runExplorerWelcome(out io.Writer, in *os.File) error {
	color := term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("NO_COLOR") == ""
	RenderExplorerWelcome(out, color)

	choice, err := readExplorerChoice(in)
	if err != nil {
		return err
	}
	if choice != explorerLaunchDemo {
		_, _ = fmt.Fprintln(out)
		return nil
	}
	_, _ = fmt.Fprintln(out)
	return launchEmbeddedDemoUI()
}

type explorerChoice int

const (
	explorerExit explorerChoice = iota
	explorerLaunchDemo
)

func readExplorerChoice(in *os.File) (explorerChoice, error) {
	fd := int(in.Fd())
	if !term.IsTerminal(fd) {
		// Non-interactive: don't hang; treat as exit.
		return explorerExit, nil
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		return explorerExit, err
	}
	defer func() { _ = term.Restore(fd, old) }()

	buf := make([]byte, 8)
	n, err := in.Read(buf)
	if err != nil || n == 0 {
		return explorerExit, err
	}
	b := buf[0]
	// Enter is CR (Windows) or LF.
	if b == '\r' || b == '\n' {
		return explorerLaunchDemo, nil
	}
	return explorerExit, nil
}

func launchEmbeddedDemoUI() error {
	snap, err := snapshot.LoadDemo()
	if err != nil {
		return err
	}
	cfg, err := loadRiskConfig()
	if err != nil {
		return err
	}
	return tui.Run(snap, cfg)
}

// RenderExplorerWelcome writes the Explorer double-click help screen.
func RenderExplorerWelcome(w io.Writer, color bool) {
	titleStyle := lipgloss.NewStyle().Bold(true)
	accentStyle := lipgloss.NewStyle().Bold(true)
	mutedStyle := lipgloss.NewStyle()
	boxStyle := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(1, 2)
	if color {
		titleStyle = titleStyle.Foreground(lipgloss.Color("86"))
		accentStyle = accentStyle.Foreground(lipgloss.Color("86"))
		mutedStyle = mutedStyle.Foreground(lipgloss.Color("245"))
		boxStyle = boxStyle.BorderForeground(lipgloss.Color("238"))
	}

	var b strings.Builder
	b.WriteString(titleStyle.Render("telehound"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("Open-source access audit for Teleport — who can access what."))
	b.WriteString("\n\n")
	b.WriteString("This is a ")
	b.WriteString(accentStyle.Render("command-line tool"))
	b.WriteString(". Open a terminal (PowerShell or cmd) and run it from there.\n\n")
	b.WriteString(accentStyle.Render("Examples"))
	b.WriteString("\n")
	b.WriteString("  telehound demo\n")
	b.WriteString("  telehound demo --ui\n")
	b.WriteString("  telehound scan --identity <file> --proxy <host:443> -o snapshot.json\n\n")
	b.WriteString(mutedStyle.Render("Docs: https://lvnnew.github.io/telehound/"))
	b.WriteString("\n\n")
	b.WriteString("Press ")
	b.WriteString(accentStyle.Render("Enter"))
	b.WriteString(" to launch the interactive demo  ·  any other key / Esc to exit")

	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, boxStyle.Render(b.String()))
	_, _ = fmt.Fprintln(w)
}
