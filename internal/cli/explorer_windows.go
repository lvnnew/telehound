//go:build windows

package cli

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleProcessList = modKernel32.NewProc("GetConsoleProcessList")
)

// consoleOwnedByThisProcess is true when this process is the only one attached
// to the console — typical of a double-click launch from Explorer.
func consoleOwnedByThisProcess() bool {
	n, err := getConsoleProcessCount()
	if err != nil {
		return false
	}
	return n == 1
}

func getConsoleProcessCount() (uint32, error) {
	// Start with a small buffer; grow if Windows reports a larger required size.
	buf := make([]uint32, 8)
	for {
		r1, _, callErr := procGetConsoleProcessList.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		n := uint32(r1)
		if n == 0 {
			if errno, ok := callErr.(windows.Errno); ok && errno != 0 {
				return 0, errno
			}
			return 0, windows.ERROR_INVALID_HANDLE
		}
		if n <= uint32(len(buf)) {
			return n, nil
		}
		buf = make([]uint32, n)
	}
}
