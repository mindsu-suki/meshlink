//go:build windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// relaunchUpdated starts the replaced build as a detached process that waits
// for this one to exit, then returns so the caller can exit right away.
func relaunchUpdated(exePath string, args []string) error {
	cmd := exec.Command(exePath, append([]string{relaunchFlag, strconv.Itoa(os.Getpid())}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = envWithSkipUpdate()
	return cmd.Start()
}
