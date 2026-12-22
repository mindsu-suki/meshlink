package peer

import (
	"context"
	"log"
	"sort"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"
)

type Options struct {
	STUNs          []string
	PunchTimeout   time.Duration
	RebindCooldown time.Duration
	DisableUDP     bool
	ConfigPath     string
}

type App = peerApp

func NewApp(cfg *PeerConfig, opts Options) (*App, error) {
	return newPeerApp(cfg, peerOptions{
		stuns:          opts.STUNs,
		punchTimeout:   opts.PunchTimeout,
		rebindCooldown: opts.RebindCooldown,
		disableUDP:     opts.DisableUDP,
		configPath:     opts.ConfigPath,
	})
}

type PeerSnapshot struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	OS                 string `json:"os"`
	Arch               string `json:"arch"`
	Role               string `json:"role,omitempty"`
	Online             bool   `json:"online"`
	Mode               string `json:"mode"`
	RTTMs              int    `json:"rtt_ms"`
	RemoteUDP          string `json:"remote_udp,omitempty"`
	RemoteIPv6         string `json:"remote_ipv6,omitempty"`
	ConnectedSince     int64  `json:"connected_since,omitempty"`
	LinkAllowed        bool   `json:"link_allowed"`
	Disconnected       bool   `json:"disconnected"`
	DisconnectedBySelf bool   `json:"disconnected_by_self"`
	DisconnectedByPeer bool   `json:"disconnected_by_peer"`
}

type EntrySnapshot struct {
	LocalAddr        string `json:"local_addr"`
	TargetDeviceID   string `json:"target_device_id"`
	TargetDeviceName string `json:"target_device_name"`
	Service          string `json:"service"`
	Auto             bool   `json:"auto"`
	RuleID           string `json:"rule_id,omitempty"`
	Mode             string `json:"mode"`
	RTTMs            int    `json:"rtt_ms"`
	Online           bool   `json:"online"`
}

type AppSnapshot struct {
	Connected     bool            `json:"connected"`
	Server        string          `json:"server"`
	DeviceID      string          `json:"device_id"`
	DeviceName    string          `json:"device_name"`
	Role          string          `json:"role,omitempty"`
	DisconnectAll bool            `json:"disconnect_all"`
	Username      string          `json:"username,omitempty"`
	NATType       string          `json:"nat_type,omitempty"`
	LocalUDP      string          `json:"local_udp,omitempty"`
	LocalIPv6     string          `json:"local_ipv6,omitempty"`
	Peers         []PeerSnapshot  `json:"peers"`
	Entries       []EntrySnapshot `json:"entries"`
}

func (a *peerApp) Snapshot() AppSnapshot {
	a.ctrlMu.Lock()
	connected := a.ctrlWS != nil
	a.ctrlMu.Unlock()

	a.meshMu.RLock()
	selfName := a.selfName
	selfRole := proto.NormalizeDeviceRole(a.selfRole)
	disconnectAll := a.disconnectAll
	natType := a.natType
	localUDP := a.localUDP
	localIPv6 := a.localUDP6
	peers := make([]PeerSnapshot, 0, len(a.peers))
	peerMap := make(map[string]PeerSnapshot, len(a.peers))
	for id, pl := range a.peers {
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		pl.mu.Lock()
		info := pl.info
		pl.mu.Unlock()
		st := pl.statusSnapshot()
		mode := st.Mode
		rtt := st.RTTMs
		remUDP := st.RemoteUDP
		since := st.ConnectedSince
		if discSelf || discPeer {
			mode = "disconnected"
			rtt = 0
			remUDP = ""
			since = 0
		}
		ps := PeerSnapshot{
			ID:                 id,
			Name:               info.Name,
			OS:                 info.OS,
			Arch:               info.Arch,
			Role:               proto.NormalizeDeviceRole(info.Role),
			Online:             info.Online,
			Mode:               mode,
			RTTMs:              rtt,
			RemoteUDP:          remUDP,
			RemoteIPv6:         info.IPv6Addr,
			ConnectedSince:     since,
			LinkAllowed:        roleOK,
			Disconnected:       discSelf || discPeer,
			DisconnectedBySelf: discSelf,
			DisconnectedByPeer: discPeer,
		}
		peers = append(peers, ps)
		peerMap[id] = ps
	}
	a.meshMu.RUnlock()

	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Online != peers[j].Online {
			return peers[i].Online
		}
		return peers[i].Name < peers[j].Name
	})

	a.listenMu.Lock()
	entries := make([]EntrySnapshot, 0, len(a.listeners))
	for _, h := range a.listeners {
		ps, ok := peerMap[h.spec.TargetDeviceID]
		mode := "idle"
		rtt := 0
		online := false
		if ok {
			mode = ps.Mode
			rtt = ps.RTTMs
			online = ps.Online
		}
		entries = append(entries, EntrySnapshot{
			LocalAddr:        h.spec.LocalAddr,
			TargetDeviceID:   h.spec.TargetDeviceID,
			TargetDeviceName: h.spec.TargetDeviceName,
			Service:          h.spec.ServiceName,
			Auto:             h.spec.Auto,
			RuleID:           h.spec.RuleID,
			Mode:             mode,
			RTTMs:            rtt,
			Online:           online,
		})
	}
	a.listenMu.Unlock()

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].TargetDeviceName != entries[j].TargetDeviceName {
			return entries[i].TargetDeviceName < entries[j].TargetDeviceName
		}
		return entries[i].LocalAddr < entries[j].LocalAddr
	})

	return AppSnapshot{
		Connected:     connected,
		Server:        a.cfg.Server,
		DeviceID:      a.cfg.DeviceID,
		DeviceName:    selfName,
		Role:          selfRole,
		DisconnectAll: disconnectAll,
		Username:      a.cfg.Username,
		NATType:       natType,
		LocalUDP:      localUDP,
		LocalIPv6:     localIPv6,
		Peers:         peers,
		Entries:       entries,
	}
}

// DisconnectPeer closes and pauses the link to a specific peer until reconnected.
func (a *peerApp) DisconnectPeer(peerID string) {
	if a.isClosed() || peerID == "" {
		return
	}
	go a.applyLocalLinkControl("disconnect", peerID, false)
}

// ReconnectPeer restores a previously closed peer link.
func (a *peerApp) ReconnectPeer(peerID string) {
	if a.isClosed() || peerID == "" {
		return
	}
	go a.applyLocalLinkControl("reconnect", peerID, false)
}

// DisconnectAll closes and pauses all peer links while keeping the server control channel connected.
func (a *peerApp) DisconnectAll() {
	if a.isClosed() {
		return
	}
	go a.applyLocalLinkControl("disconnect", "", true)
}

// ReconnectAll restores all paused peer links.
func (a *peerApp) ReconnectAll() {
	if a.isClosed() {
		return
	}
	go a.applyLocalLinkControl("reconnect", "", true)
}

// TriggerRepunch retries online peers without a direct connection.
func (a *peerApp) TriggerRepunch() {
	if a.isClosed() {
		return
	}
	go a.handleRepunchRequest()
}

// NotifyNetworkChanged refreshes UDP/STUN and reconnects signaling when mobile network switches.
func (a *peerApp) NotifyNetworkChanged() {
	if a.isClosed() {
		return
	}
	go func() {
		log.Printf("[net] 检测到移动网络切换，正在重建 UDP 与信令连接...")
		ctx := a.runCtxOr(context.Background())
		if oldLocal, newLocal, didRebind, err := a.rebindUDP(ctx, false); err == nil && didRebind {
			log.Printf("[net] 网络切换已重建 UDP (%s -> %s)", oldLocal, newLocal)
		}
		a.ctrlMu.Lock()
		ws := a.ctrlWS
		a.ctrlMu.Unlock()
		if ws != nil {
			_ = ws.Close()
		}
	}()
}
