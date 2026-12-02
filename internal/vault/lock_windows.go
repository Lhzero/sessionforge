//go:build windows

package vault

import "os"

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	// On Windows, os.FindProcess always succeeds; conservatively rely on age threshold unless current PID.
	return pid == os.Getpid()
}
