package main

import (
	"context"
	"fmt"
	"strconv"

	"github.com/mindsu-suki/meshlink/internal/peer"
	"github.com/mindsu-suki/meshlink/internal/proto"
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

func deviceRoleLabel(role string) string {
	switch proto.NormalizeDeviceRole(role) {
	case proto.RoleConnector:
		return "连接端"
	case proto.RoleTarget:
		return "被连接端"
	default:
		return ""
	}
}

func trayStatusText(snapshot peer.AppSnapshot) string {
	if !snapshot.Connected {
		return "未连接 · 正在重试"
	}
	rolePrefix := ""
	if label := deviceRoleLabel(snapshot.Role); label != "" {
		rolePrefix = label + " · "
	}
	if snapshot.DisconnectAll {
		return fmt.Sprintf("已连接 · %s已关闭所有连接", rolePrefix)
	}
	online := 0
	closed := 0
	for _, p := range snapshot.Peers {
		if !p.LinkAllowed {
			continue
		}
		if p.Disconnected {
			closed++
		} else if p.Online {
			online++
		}
	}
	if closed > 0 {
		return fmt.Sprintf("已连接 · %s%d 台在线（%d 台已关闭）", rolePrefix, online, closed)
	}
	return fmt.Sprintf("已连接 · %s%d 台对端在线", rolePrefix, online)
}

type trayPeerMenuEntry struct {
	PeerID       string
	Title        string
	Tooltip      string
	Disconnected bool
}

type trayCloseMenuState struct {
	AllTitle       string
	AllTooltip     string
	AllChecked     bool
	AllDisabled    bool
	AllIsReconnect bool
	EmptyVisible   bool
	EmptyTitle     string
	Peers          []trayPeerMenuEntry
}

func buildTrayCloseMenuState(hasApp bool, snapshot peer.AppSnapshot) trayCloseMenuState {
	if !hasApp {
		return trayCloseMenuState{
			AllTitle:     "所有电脑",
			AllTooltip:   "当前未启动连接引擎",
			AllDisabled:  true,
			EmptyVisible: true,
			EmptyTitle:   "自动连接已关闭",
		}
	}
	if !snapshot.Connected {
		return trayCloseMenuState{
			AllTitle:     "所有电脑",
			AllTooltip:   "正在连接组网服务器",
			AllDisabled:  true,
			EmptyVisible: true,
			EmptyTitle:   "正在连接服务器…",
		}
	}

	peers := make([]trayPeerMenuEntry, 0, len(snapshot.Peers))
	allDisconnected := true
	for _, p := range snapshot.Peers {
		if !p.LinkAllowed {
			continue
		}
		name := p.Name
		if name == "" {
			name = p.ID
		}
		if !p.Disconnected {
			allDisconnected = false
		}
		var title, tip string
		switch {
		case p.Disconnected && p.DisconnectedBySelf:
			title = fmt.Sprintf("%s（已关闭 · 点击恢复）", name)
			tip = fmt.Sprintf("点击恢复与 %s 的连接", name)
		case p.Disconnected:
			title = fmt.Sprintf("%s（对端已关闭 · 点击恢复）", name)
			tip = fmt.Sprintf("点击恢复与 %s 的连接", name)
		case !p.Online:
			title = fmt.Sprintf("%s（离线）", name)
			tip = fmt.Sprintf("点击预先关闭与 %s 的连接", name)
		case p.Mode == "p2p":
			if p.RTTMs > 0 {
				title = fmt.Sprintf("%s（P2P %dms）", name, p.RTTMs)
			} else {
				title = fmt.Sprintf("%s（P2P 直连）", name)
			}
			tip = fmt.Sprintf("点击关闭与 %s 的连接", name)
		case p.Mode == "relay":
			if p.RTTMs > 0 {
				title = fmt.Sprintf("%s（443中转 %dms）", name, p.RTTMs)
			} else {
				title = fmt.Sprintf("%s（443中转）", name)
			}
			tip = fmt.Sprintf("点击关闭与 %s 的连接", name)
		case p.Mode == "connecting":
			title = fmt.Sprintf("%s（连接中）", name)
			tip = fmt.Sprintf("点击关闭与 %s 的连接", name)
		default:
			title = fmt.Sprintf("%s（在线）", name)
			tip = fmt.Sprintf("点击关闭与 %s 的连接", name)
		}
		peers = append(peers, trayPeerMenuEntry{
			PeerID:       p.ID,
			Title:        title,
			Tooltip:      tip,
			Disconnected: p.Disconnected,
		})
	}

	if len(peers) == 0 {
		state := trayCloseMenuState{
			AllTitle:     "所有电脑",
			AllTooltip:   "关闭本机与所有电脑的连接",
			AllDisabled:  !snapshot.DisconnectAll,
			EmptyVisible: true,
			EmptyTitle:   "暂无可互联的电脑",
		}
		if snapshot.DisconnectAll {
			state.AllTitle = "所有电脑（已关闭 · 点击恢复）"
			state.AllTooltip = "点击恢复本机与所有电脑的连接"
			state.AllChecked = true
			state.AllDisabled = false
			state.AllIsReconnect = true
		}
		return state
	}

	if snapshot.DisconnectAll || allDisconnected {
		return trayCloseMenuState{
			AllTitle:       "所有电脑（已关闭 · 点击恢复）",
			AllTooltip:     "点击恢复本机与所有电脑的连接",
			AllChecked:     true,
			AllDisabled:    false,
			AllIsReconnect: true,
			Peers:          peers,
		}
	}

	return trayCloseMenuState{
		AllTitle:       "所有电脑",
		AllTooltip:     "关闭本机与所有电脑的连接",
		AllChecked:     false,
		AllDisabled:    false,
		AllIsReconnect: false,
		Peers:          peers,
	}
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
