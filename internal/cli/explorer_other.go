//go:build !windows

package cli

// consoleOwnedByThisProcess is never true outside Windows.
func consoleOwnedByThisProcess() bool {
	return false
}
