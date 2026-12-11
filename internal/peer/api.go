package peer

import (
	"context"
	"log"
	"sort"
	"time"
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
	ID             string `json:"id"`
	Name           string `json:"name"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Online         bool   `json:"online"`
	Mode           string `json:"mode"`
	RTTMs          int    `json:"rtt_ms"`
	RemoteUDP      string `json:"remote_udp,omitempty"`
	RemoteIPv6     string `json:"remote_ipv6,omitempty"`
	ConnectedSince int64  `json:"connected_since,omitempty"`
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
	Connected  bool            `json:"connected"`
	Server     string          `json:"server"`
	DeviceID   string          `json:"device_id"`
	DeviceName string          `json:"device_name"`
	Username   string          `json:"username,omitempty"`
	NATType    string          `json:"nat_type,omitempty"`
	LocalUDP   string          `json:"local_udp,omitempty"`
	LocalIPv6  string          `json:"local_ipv6,omitempty"`
	Peers      []PeerSnapshot  `json:"peers"`
	Entries    []EntrySnapshot `json:"entries"`
}

func (a *peerApp) Snapshot() AppSnapshot {
	a.ctrlMu.Lock()
	connected := a.ctrlWS != nil
	a.ctrlMu.Unlock()

	a.meshMu.RLock()
	selfName := a.selfName
	natType := a.natType
	localUDP := a.localUDP
	localIPv6 := a.localUDP6
	peers := make([]PeerSnapshot, 0, len(a.peers))
	peerMap := make(map[string]PeerSnapshot, len(a.peers))
	for id, pl := range a.peers {
		pl.mu.Lock()
		info := pl.info
		pl.mu.Unlock()
		st := pl.statusSnapshot()
		ps := PeerSnapshot{
			ID:             id,
			Name:           info.Name,
			OS:             info.OS,
			Arch:           info.Arch,
			Online:         info.Online,
			Mode:           st.Mode,
			RTTMs:          st.RTTMs,
			RemoteUDP:      st.RemoteUDP,
			RemoteIPv6:     info.IPv6Addr,
			ConnectedSince: st.ConnectedSince,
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
		Connected:  connected,
		Server:     a.cfg.Server,
		DeviceID:   a.cfg.DeviceID,
		DeviceName: selfName,
		Username:   a.cfg.Username,
		NATType:    natType,
		LocalUDP:   localUDP,
		LocalIPv6:  localIPv6,
		Peers:      peers,
		Entries:    entries,
	}
}

// TriggerRepunch resets P2P backoff, rebinds UDP, probes STUN, and retries P2P punching.
func (a *peerApp) TriggerRepunch() {
	if a.isClosed() {
		return
	}
	go a.handleRepunchRequest(a.runCtxOr(context.Background()))
}

// NotifyNetworkChanged refreshes UDP/STUN and reconnects signaling when mobile network switches.
func (a *peerApp) NotifyNetworkChanged() {
	if a.isClosed() {
		return
	}
	go func() {
		log.Printf("[net] 检测到移动网络切换，正在重建 UDP 与信令连接...")
		ctx := a.runCtxOr(context.Background())
		if oldLocal, newLocal, didRebind, err := a.rebindUDP(ctx, true); err == nil && didRebind {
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
