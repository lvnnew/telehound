// Renders the Windows Explorer double-click welcome screen (for screenshots).
package main

import (
	"os"

	"github.com/lvnnew/telehound/internal/cli"
)

func main() {
	color := os.Getenv("NO_COLOR") == ""
	cli.RenderExplorerWelcome(os.Stdout, color)
}
