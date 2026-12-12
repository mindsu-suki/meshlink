package main

import (
	"context"
	"fmt"
	"strconv"

	"github.com/mindsu-suki/meshlink/internal/peer"
)

const (
	logFileName  = "p2p-peer.log"
	relaunchFlag = "-relaunch-pid"
)

// takeRelaunchPID reads the hidden flag a replaced build passes to its
// successor. The successor waits for that process to exit before it touches
// the config, the log or the local ports.
func takeRelaunchPID(args []string) (int, []string) {
	if len(args) >= 2 && args[0] == relaunchFlag {
		if pid, err := strconv.Atoi(args[1]); err == nil && pid > 0 {
			return pid, args[2:]
		}
	}
	return 0, args
}

func statusText(connected bool, onlinePeers int) string {
	if !connected {
		return "未连接 · 正在重试"
	}
	return fmt.Sprintf("已连接 · %d 台对端在线", onlinePeers)
}

type platformOptions struct {
	Settings     clientSettings
	SettingsPath string
	SelfExe      string
	Args         []string
	Connect      func() (*peer.App, error)
	CheckUpdate  func(context.Context) (bool, error)
	Restart      func() error
}
