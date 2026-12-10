//go:build !windows

package main

import (
	"syscall"
)

func relaunchUpdated(exePath string, args []string) error {
	argv := append([]string{exePath}, args...)
	return syscall.Exec(exePath, argv, envWithSkipUpdate())
}
