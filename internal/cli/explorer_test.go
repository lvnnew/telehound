package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestShouldShowExplorerWelcome(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		deps explorerDeps
		want bool
	}{
		{
			name: "windows explorer double-click",
			deps: explorerDeps{
				GOOS:         "windows",
				Args:         []string{`C:\Users\me\Downloads\telehound.exe`},
				ConsoleAlone: func() bool { return true },
			},
			want: true,
		},
		{
			name: "windows with subcommand",
			deps: explorerDeps{
				GOOS:         "windows",
				Args:         []string{`telehound.exe`, "demo"},
				ConsoleAlone: func() bool { return true },
			},
			want: false,
		},
		{
			name: "windows from existing terminal",
			deps: explorerDeps{
				GOOS:         "windows",
				Args:         []string{`telehound.exe`},
				ConsoleAlone: func() bool { return false },
			},
			want: false,
		},
		{
			name: "linux never",
			deps: explorerDeps{
				GOOS:         "linux",
				Args:         []string{"telehound"},
				ConsoleAlone: func() bool { return true },
			},
			want: false,
		},
		{
			name: "darwin never",
			deps: explorerDeps{
				GOOS:         "darwin",
				Args:         []string{"telehound"},
				ConsoleAlone: func() bool { return true },
			},
			want: false,
		},
		{
			name: "windows nil ConsoleAlone",
			deps: explorerDeps{
				GOOS: "windows",
				Args: []string{`telehound.exe`},
			},
			want: false,
		},
		{
			name: "windows empty args",
			deps: explorerDeps{
				GOOS:         "windows",
				Args:         nil,
				ConsoleAlone: func() bool { return true },
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := shouldShowExplorerWelcome(tt.deps); got != tt.want {
				t.Fatalf("shouldShowExplorerWelcome() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRenderExplorerWelcome(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	RenderExplorerWelcome(&buf, false)
	out := buf.String()
	for _, want := range []string{
		"telehound",
		"command-line tool",
		"telehound demo",
		"telehound demo --ui",
		"telehound scan --identity <file> --proxy <host:443> -o snapshot.json",
		"https://lvnnew.github.io/telehound/",
		"Enter",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("welcome screen missing %q\n%s", want, out)
		}
	}
}
