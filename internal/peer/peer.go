package peer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/mindsu-suki/meshlink/internal/proto"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

type peerOptions struct {
	stuns          []string
	punchTimeout   time.Duration
	rebindCooldown time.Duration
	disableUDP     bool
	configPath     string
}

const (
	punchBurstCount      = 16
	punchBurstInterval   = 75 * time.Millisecond
	punchEchoCount       = 4
	punchEchoInterval    = 75 * time.Millisecond
	punchCandidateBursts = 4
	punchSelectALPN      = "meshlink-p2p-select-v1"
	punchSelectService   = "__meshlink_select"
	punchSelectTimeout   = time.Second
	punchSelectAck       = 1
)

func defaultPeerQUICConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod:                8 * time.Second,
		MaxIdleTimeout:                 20 * time.Second,
		InitialPacketSize:              1200,
		DisablePathMTUDiscovery:        true,
		InitialStreamReceiveWindow:     512 * 1024,
		MaxStreamReceiveWindow:         2 * 1024 * 1024,
		InitialConnectionReceiveWindow: 1024 * 1024,
		MaxConnectionReceiveWindow:     4 * 1024 * 1024,
	}
}

type udpStack struct {
	rawUDP   *net.UDPConn
	muxConn  *proto.MuxPacketConn
	tr       *quic.Transport
	ql       *quic.Listener
	cancel   context.CancelFunc
	retiring atomic.Bool
}

func (u *udpStack) close() {
	if u == nil {
		return
	}
	u.retiring.Store(true)
	if u.cancel != nil {
		u.cancel()
	}
	if u.ql != nil {
		_ = u.ql.Close()
	}
	if u.tr != nil {
		_ = u.tr.Close()
	}
	if u.muxConn != nil {
		_ = u.muxConn.Close()
	}
}

type peerLink struct {
	mu            sync.Mutex
	info          proto.PeerInfo
	quicConn      quic.Connection
	quicRTTMs     int
	quicRemote    string
	quicStack     *udpStack
	quicSince     time.Time
	quicPingFails int
	relaySess     *yamux.Session
	relayWS       *websocket.Conn
	relayRTTMs    int
	relaySince    time.Time
	failCount     int
	respFailCount int
	nextAttempt   time.Time
	lastPunchReq  time.Time
	punching      bool
	quicNotify    chan struct{}
	// attempts is the candidate log of the last hole punch this side ran.
	attempts   []proto.PathAttempt
	attemptsAt time.Time
	// rttHistory holds recent RTT samples of the active link, oldest first.
	rttHistory    []int
	rttHistoryFor string

	relayOpMu sync.Mutex
}

func newPeerLink(info proto.PeerInfo) *peerLink {
	return &peerLink{
		info:       info,
		quicNotify: make(chan struct{}),
	}
}

func (pl *peerLink) getQUIC() quic.Connection {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if pl.quicConn != nil {
		select {
		case <-pl.quicConn.Context().Done():
			pl.quicConn = nil
			pl.quicStack = nil
			pl.quicSince = time.Time{}
			pl.quicPingFails = 0
			pl.quicRTTMs = 0
			pl.quicRemote = ""
		default:
			return pl.quicConn
		}
	}
	return nil
}

func (pl *peerLink) setQUIC(qc quic.Connection, rttMs int, remote string, stack *udpStack) {
	pl.mu.Lock()
	old := pl.quicConn
	pl.quicConn = qc
	pl.quicRTTMs = rttMs
	pl.quicRemote = remote
	pl.quicStack = stack
	pl.quicSince = time.Now()
	pl.quicPingFails = 0
	pl.failCount = 0
	pl.respFailCount = 0
	pl.nextAttempt = time.Time{}
	pl.resetRTTHistoryLocked("p2p")
	close(pl.quicNotify)
	pl.quicNotify = make(chan struct{})
	pl.mu.Unlock()
	if old != nil && old != qc {
		_ = old.CloseWithError(0, "replaced")
	}
}

func (pl *peerLink) clearQUIC(match quic.Connection, reason string) bool {
	pl.mu.Lock()
	var old quic.Connection
	if pl.quicConn != nil && (match == nil || pl.quicConn == match) {
		old = pl.quicConn
		pl.quicConn = nil
		pl.quicRTTMs = 0
		pl.quicRemote = ""
		pl.quicStack = nil
		pl.quicSince = time.Time{}
		pl.quicPingFails = 0
	}
	pl.mu.Unlock()
	if old != nil {
		_ = old.CloseWithError(0, reason)
		return true
	}
	return false
}

func (pl *peerLink) clearQUICForStack(stack *udpStack, reason string) bool {
	pl.mu.Lock()
	var old quic.Connection
	if pl.quicConn != nil && pl.quicStack == stack {
		old = pl.quicConn
		pl.quicConn = nil
		pl.quicRTTMs = 0
		pl.quicRemote = ""
		pl.quicStack = nil
		pl.quicSince = time.Time{}
		pl.quicPingFails = 0
	}
	pl.mu.Unlock()
	if old != nil {
		_ = old.CloseWithError(0, reason)
		return true
	}
	return false
}

func (pl *peerLink) quicAge() time.Duration {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if pl.quicConn == nil || pl.quicSince.IsZero() {
		return 0
	}
	return time.Since(pl.quicSince)
}

func (pl *peerLink) recordQUICPingFail(match quic.Connection) int {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if pl.quicConn == nil || pl.quicConn != match {
		return 0
	}
	pl.quicPingFails++
	return pl.quicPingFails
}

func (pl *peerLink) resetQUICPingFails(match quic.Connection) {
	pl.mu.Lock()
	if pl.quicConn == match {
		pl.quicPingFails = 0
	}
	pl.mu.Unlock()
}

func (pl *peerLink) waitQUICChan() <-chan struct{} {
	pl.mu.Lock()
	ch := pl.quicNotify
	pl.mu.Unlock()
	return ch
}

func (pl *peerLink) getRelay() *yamux.Session {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if pl.relaySess != nil && pl.relaySess.IsClosed() {
		pl.relaySess = nil
		pl.relayWS = nil
		pl.relaySince = time.Time{}
	}
	return pl.relaySess
}

func (pl *peerLink) setRelay(sess *yamux.Session, ws *websocket.Conn) {
	pl.mu.Lock()
	oldSess := pl.relaySess
	oldWS := pl.relayWS
	pl.relaySess = sess
	pl.relayWS = ws
	pl.relaySince = time.Now()
	pl.resetRTTHistoryLocked("relay")
	pl.mu.Unlock()
	if oldSess != nil && oldSess != sess {
		_ = oldSess.Close()
	}
	if oldWS != nil && oldWS != ws {
		_ = oldWS.Close()
	}
}

func (pl *peerLink) clearRelay(match *yamux.Session) {
	pl.mu.Lock()
	var oldSess *yamux.Session
	var oldWS *websocket.Conn
	if pl.relaySess != nil && (match == nil || pl.relaySess == match) {
		oldSess = pl.relaySess
		oldWS = pl.relayWS
		pl.relaySess = nil
		pl.relayWS = nil
		pl.relayRTTMs = 0
		pl.relaySince = time.Time{}
	}
	pl.mu.Unlock()
	if oldSess != nil {
		_ = oldSess.Close()
	}
	if oldWS != nil {
		_ = oldWS.Close()
	}
}

func (pl *peerLink) setLiveRTT(mode string, ms int) bool {
	if ms < 1 {
		ms = 1
	}
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if mode == "p2p" {
		changed := pl.quicRTTMs != ms
		pl.quicRTTMs = ms
		pl.appendRTTLocked("p2p", ms)
		return changed
	}
	changed := pl.relayRTTMs != ms
	pl.relayRTTMs = ms
	pl.appendRTTLocked("relay", ms)
	return changed
}

const maxRTTHistory = 24

// resetRTTHistoryLocked drops samples that belong to a previous link, because
// direct and relayed samples describe different paths and must not be mixed.
func (pl *peerLink) resetRTTHistoryLocked(mode string) {
	pl.rttHistory = nil
	pl.rttHistoryFor = mode
}

func (pl *peerLink) appendRTTLocked(mode string, ms int) {
	if pl.rttHistoryFor != mode {
		pl.resetRTTHistoryLocked(mode)
	}
	pl.rttHistory = append(pl.rttHistory, ms)
	if len(pl.rttHistory) > maxRTTHistory {
		pl.rttHistory = append([]int(nil), pl.rttHistory[len(pl.rttHistory)-maxRTTHistory:]...)
	}
}

func (pl *peerLink) recordPunchFailure() (time.Duration, int) {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	pl.failCount++
	var d time.Duration
	switch pl.failCount {
	case 1:
		d = 10 * time.Second
	case 2:
		d = 30 * time.Second
	case 3:
		d = 60 * time.Second
	default:
		d = 120 * time.Second
	}
	pl.nextAttempt = time.Now().Add(d)
	return d, pl.failCount
}

func (pl *peerLink) recordRespPunchFailure() int {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	pl.respFailCount++
	return pl.respFailCount
}

func (pl *peerLink) clearNextAttempt() {
	pl.mu.Lock()
	pl.nextAttempt = time.Time{}
	pl.mu.Unlock()
}

func (pl *peerLink) resetBackoff() {
	pl.mu.Lock()
	pl.failCount = 0
	pl.respFailCount = 0
	pl.nextAttempt = time.Time{}
	pl.mu.Unlock()
}

func (pl *peerLink) statusSnapshot() proto.LinkStatus {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	mode := "idle"
	rtt := 0
	rem := ""
	var since int64
	if pl.quicConn != nil {
		select {
		case <-pl.quicConn.Context().Done():
			pl.quicConn = nil
			pl.quicStack = nil
			pl.quicSince = time.Time{}
		default:
			mode = "p2p"
			rtt = pl.quicRTTMs
			rem = pl.quicRemote
			if !pl.quicSince.IsZero() {
				since = pl.quicSince.Unix()
			}
		}
	}
	if mode == "idle" && pl.relaySess != nil && !pl.relaySess.IsClosed() {
		mode = "relay"
		rtt = pl.relayRTTMs
		if !pl.relaySince.IsZero() {
			since = pl.relaySince.Unix()
		}
	} else if mode == "idle" && pl.punching {
		mode = "connecting"
	}
	out := proto.LinkStatus{
		PeerID:         pl.info.ID,
		Mode:           mode,
		RTTMs:          rtt,
		RemoteUDP:      rem,
		ConnectedSince: since,
		UpdatedAt:      time.Now().Unix(),
	}
	if len(pl.attempts) > 0 {
		out.Attempts = append([]proto.PathAttempt(nil), pl.attempts...)
		if !pl.attemptsAt.IsZero() {
			out.AttemptsAt = pl.attemptsAt.Unix()
		}
	}
	if len(pl.rttHistory) > 0 && pl.rttHistoryFor == mode {
		out.RTTHistory = append([]int(nil), pl.rttHistory...)
	}
	return out
}

// recordPunchAttempts stores the candidate log of the punch that just
// finished, whether it succeeded or timed out.
func (pl *peerLink) recordPunchAttempts(attempts []proto.PathAttempt) {
	pl.mu.Lock()
	pl.attempts = append([]proto.PathAttempt(nil), attempts...)
	pl.attemptsAt = time.Now()
	pl.mu.Unlock()
}

type desiredForward struct {
	LocalAddr        string
	TargetDeviceID   string
	TargetDeviceName string
	ServiceName      string
	Auto             bool
	RuleID           string
}

type activeListenerHandle struct {
	spec desiredForward
	ln   net.Listener
}

var autoPortMu sync.Mutex

type peerApp struct {
	cfg        *PeerConfig
	opts       peerOptions
	wsBaseURL  string
	exposedMap map[string]string // serviceName -> target, plus target -> target

	cert    tls.Certificate
	certHex string

	udpMu  sync.RWMutex
	udp    *udpStack
	udp6   *udpStack
	runCtx context.Context

	rebindMu   sync.Mutex
	lastRebind time.Time

	stunMu         sync.Mutex
	lastMapped     string
	lastSTUNStack  *udpStack
	lastMapped6    string
	lastSTUNStack6 *udpStack

	ctrlMu sync.Mutex
	ctrlWS *websocket.Conn

	meshMu            sync.RWMutex
	selfName          string
	selfRole          string
	autoMap           bool
	disconnectAll     bool
	disconnectedPeers map[string]bool
	accountKey        string
	stunDone          bool
	localUDP          string
	localUDP6         string
	localCandidates   []proto.Candidate
	natType           string
	peers             map[string]*peerLink
	certToPeer        map[string]string
	rules             []proto.ForwardRuleDTO

	listenMu      sync.Mutex
	listeners     map[string]*activeListenerHandle // localAddr -> handle
	autoPortCache map[string]string                // "peerID/service" -> localAddr
	cfgMu         sync.Mutex

	punchMu    sync.Mutex
	punchChans map[string]chan proto.PunchEvent

	statusWake chan struct{}
	revokedCh  chan string
	closeOnce  sync.Once
	closedCh   chan struct{}
}

func newPeerApp(cfg *PeerConfig, opts peerOptions) (*peerApp, error) {
	if opts.punchTimeout <= 0 {
		opts.punchTimeout = 2500 * time.Millisecond
	}
	httpBase := NormalizeServerHTTP(cfg.Server)
	wsBase := HTTPToWS(httpBase)

	cert, certHex, err := proto.GenerateSelfSignedCert()
	if err != nil {
		return nil, fmt.Errorf("generate cert: %w", err)
	}

	expMap := make(map[string]string)
	for _, s := range cfg.Expose {
		expMap[s.Name] = s.Target
		expMap[s.Target] = s.Target
	}

	autoPortCache := make(map[string]string)
	for key, addr := range cfg.AutoPorts {
		if isValidAutoPortAddr(addr) {
			autoPortCache[key] = addr
		}
	}

	app := &peerApp{
		cfg:           cfg,
		opts:          opts,
		wsBaseURL:     wsBase,
		exposedMap:    expMap,
		cert:              cert,
		certHex:           certHex,
		selfName:          cfg.DeviceName,
		selfRole:          proto.RoleBoth,
		autoMap:           cfg.AutoMap,
		disconnectedPeers: make(map[string]bool),
		accountKey:        cfg.AccountKey,
		peers:         make(map[string]*peerLink),
		certToPeer:    make(map[string]string),
		listeners:     make(map[string]*activeListenerHandle),
		autoPortCache: autoPortCache,
		punchChans:    make(map[string]chan proto.PunchEvent),
		statusWake:    make(chan struct{}, 4),
		revokedCh:     make(chan string, 1),
		closedCh:      make(chan struct{}),
	}

	if !opts.disableUDP {
		u, err := app.createUDPStack("udp4")
		if err != nil {
			return nil, err
		}
		app.udp = u
		// Binding IPv6 is opportunistic; STUN decides whether this address is
		// actually routable and therefore safe to advertise to other devices.
		if u6, err6 := app.createUDPStack("udp6"); err6 == nil {
			app.udp6 = u6
		} else {
			log.Printf("[ipv6] UDP/QUIC IPv6 不可用，将只使用 IPv4: %v", err6)
		}
	}
	return app, nil
}

func (a *peerApp) createUDPStack(network string) (*udpStack, error) {
	var listenAddr *net.UDPAddr
	if network == "udp6" {
		listenAddr = &net.UDPAddr{IP: net.IPv6zero, Port: 0}
	} else {
		network = "udp4"
		listenAddr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}
	rawUDP, err := net.ListenUDP(network, listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", network, err)
	}
	_ = rawUDP.SetReadBuffer(4 * 1024 * 1024)
	_ = rawUDP.SetWriteBuffer(4 * 1024 * 1024)
	muxConn := proto.NewMuxPacketConn(rawUDP, a.getAccountKey())
	tr := &quic.Transport{Conn: muxConn}
	tlsCfg := proto.ServerTLSConfigMulti(a.cert, a.isAllowedPeerCert)
	tlsCfg.NextProtos = []string{punchSelectALPN, proto.ALPNProtocol}
	ql, err := tr.Listen(tlsCfg, defaultPeerQUICConfig())
	if err != nil {
		_ = tr.Close()
		_ = muxConn.Close()
		return nil, fmt.Errorf("quic listen: %w", err)
	}
	return &udpStack{
		rawUDP:  rawUDP,
		muxConn: muxConn,
		tr:      tr,
		ql:      ql,
	}, nil
}

func (a *peerApp) startUDPStackLocked(parentCtx context.Context, u *udpStack) {
	if u == nil || u.cancel != nil {
		return
	}
	stackCtx, cancel := context.WithCancel(parentCtx)
	u.cancel = cancel
	go a.acceptQUIC(stackCtx, u)
	go a.dispatchPunchEvents(stackCtx, u)
}

func (a *peerApp) getUDP() *udpStack {
	a.udpMu.RLock()
	u := a.udp
	a.udpMu.RUnlock()
	return u
}

func (a *peerApp) getUDP6() *udpStack {
	a.udpMu.RLock()
	u := a.udp6
	a.udpMu.RUnlock()
	return u
}

func (a *peerApp) isClosed() bool {
	select {
	case <-a.closedCh:
		return true
	default:
		return false
	}
}

func (a *peerApp) rebindUDP(ctx context.Context, preserveDirect bool) (string, string, bool, error) {
	if a.opts.disableUDP || a.isClosed() {
		return "", "", false, nil
	}
	a.rebindMu.Lock()
	defer a.rebindMu.Unlock()

	if a.isClosed() {
		return "", "", false, nil
	}
	cooldown := a.opts.rebindCooldown
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	if !a.lastRebind.IsZero() && time.Since(a.lastRebind) < cooldown {
		return "", "", false, nil
	}
	if preserveDirect {
		a.meshMu.RLock()
		hasDirect := false
		for _, link := range a.peers {
			if link.getQUIC() != nil {
				hasDirect = true
				break
			}
		}
		a.meshMu.RUnlock()
		if hasDirect {
			return "", "", false, nil
		}
	}

	newStack, err := a.createUDPStack("udp4")
	if err != nil {
		return "", "", false, err
	}
	newStack6, err6 := a.createUDPStack("udp6")
	if err6 != nil {
		log.Printf("[ipv6] 重建 IPv6 UDP 端口失败，将保留 IPv4: %v", err6)
	}

	a.udpMu.Lock()
	if a.isClosed() {
		a.udpMu.Unlock()
		newStack.close()
		newStack6.close()
		return "", "", false, net.ErrClosed
	}
	baseCtx := a.runCtx
	if baseCtx == nil {
		baseCtx = ctx
	}
	oldStack := a.udp
	oldStack6 := a.udp6
	if oldStack != nil {
		oldStack.retiring.Store(true)
	}
	if oldStack6 != nil {
		oldStack6.retiring.Store(true)
	}
	a.startUDPStackLocked(baseCtx, newStack)
	a.startUDPStackLocked(baseCtx, newStack6)
	a.udp = newStack
	a.udp6 = newStack6
	a.udpMu.Unlock()

	a.lastRebind = time.Now()
	oldAddr := ""
	if oldStack != nil && oldStack.rawUDP != nil {
		oldAddr = oldStack.rawUDP.LocalAddr().String()
	}
	newAddr := ""
	if newStack.rawUDP != nil {
		newAddr = newStack.rawUDP.LocalAddr().String()
	}
	if oldStack != nil {
		oldStack.close()
	}
	if oldStack6 != nil {
		oldStack6.close()
	}
	if oldStack != nil || oldStack6 != nil {
		a.meshMu.RLock()
		oldPeers := make([]*peerLink, 0, len(a.peers))
		for _, pl := range a.peers {
			oldPeers = append(oldPeers, pl)
		}
		a.meshMu.RUnlock()
		for _, pl := range oldPeers {
			if oldStack != nil {
				pl.clearQUICForStack(oldStack, "udp stack replaced")
			}
			if oldStack6 != nil {
				pl.clearQUICForStack(oldStack6, "udp6 stack replaced")
			}
		}
	}
	return oldAddr, newAddr, true, nil
}

func (a *peerApp) maybeRebindUDP(ctx context.Context, peerID string, failCount int, retryImmediate bool) {
	oldLocal, newLocal, didRebind, err := a.rebindUDP(ctx, true)
	if err != nil {
		log.Printf("[p2p] 重建 UDP 端口失败: %v", err)
		return
	}
	if !didRebind {
		return
	}
	log.Printf("[p2p] 连续 %d 次打洞失败，自动重建本地 UDP 端口 (%s -> %s) 突破旧五元组黑洞", failCount, oldLocal, newLocal)
	_, _, _ = a.probeAndReportSTUN(true, true)
	_, _, _ = a.probeAndReportSTUN6(true, true)
	if retryImmediate && peerID != "" {
		a.meshMu.RLock()
		pl := a.peers[peerID]
		ready := len(a.localCandidates) > 0
		a.meshMu.RUnlock()
		if pl == nil || !ready {
			return
		}
		pl.clearNextAttempt()
		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			return
		case <-a.closedCh:
			return
		}
		a.requestPunch(peerID, true)
	}
}

func (a *peerApp) peerPolicyLocked(pl *peerLink) (roleAllowed bool, disconnectedBySelf bool, disconnectedByPeer bool) {
	if pl == nil {
		return false, false, false
	}
	pl.mu.Lock()
	peerRole := proto.NormalizeDeviceRole(pl.info.Role)
	peerDiscAll := pl.info.DisconnectAll
	peerDiscList := pl.info.DisconnectedPeers
	peerID := pl.info.ID
	pl.mu.Unlock()

	selfRole := proto.NormalizeDeviceRole(a.selfRole)
	roleAllowed = proto.CanDevicesLink(selfRole, peerRole)
	disconnectedBySelf = a.disconnectAll || a.disconnectedPeers[peerID]
	disconnectedByPeer = peerDiscAll
	if !disconnectedByPeer {
		for _, id := range peerDiscList {
			if id == a.cfg.DeviceID {
				disconnectedByPeer = true
				break
			}
		}
	}
	return roleAllowed, disconnectedBySelf, disconnectedByPeer
}

func (a *peerApp) canLinkPeer(peerID string) bool {
	a.meshMu.RLock()
	pl := a.peers[peerID]
	roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
	a.meshMu.RUnlock()
	return pl != nil && roleOK && !discSelf && !discPeer
}

func (a *peerApp) adoptQUIC(u *udpStack, peerID, peerCert string, qc quic.Connection, rttMs int) *peerLink {
	a.rebindMu.Lock()
	defer a.rebindMu.Unlock()
	if u == nil || u.retiring.Load() || (a.getUDP() != u && a.getUDP6() != u) || a.isClosed() || qc.Context().Err() != nil {
		return nil
	}
	a.meshMu.RLock()
	defer a.meshMu.RUnlock()
	pl := a.peers[peerID]
	if pl == nil || !pl.info.Online || pl.info.CertSHA256 != peerCert {
		return nil
	}
	roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
	if !roleOK || discSelf || discPeer {
		return nil
	}
	pl.setQUIC(qc, rttMs, qc.RemoteAddr().String(), u)
	return pl
}

func (a *peerApp) Close() {
	a.closeOnce.Do(func() {
		close(a.closedCh)
		a.ctrlMu.Lock()
		if a.ctrlWS != nil {
			_ = a.ctrlWS.Close()
			a.ctrlWS = nil
		}
		a.ctrlMu.Unlock()

		a.listenMu.Lock()
		for addr, h := range a.listeners {
			_ = h.ln.Close()
			delete(a.listeners, addr)
		}
		a.listenMu.Unlock()

		a.meshMu.Lock()
		for _, pl := range a.peers {
			pl.clearQUIC(nil, "shutdown")
			pl.clearRelay(nil)
		}
		a.meshMu.Unlock()

		a.udpMu.Lock()
		u := a.udp
		u6 := a.udp6
		a.udp = nil
		a.udp6 = nil
		a.udpMu.Unlock()
		u.close()
		if u6 != u {
			u6.close()
		}
	})
}

func (a *peerApp) isAllowedPeerCert(certHex string) bool {
	if certHex == "" {
		return false
	}
	a.meshMu.RLock()
	_, ok := a.certToPeer[certHex]
	a.meshMu.RUnlock()
	return ok
}

func (a *peerApp) peerIDForCert(certHex string) string {
	a.meshMu.RLock()
	id := a.certToPeer[certHex]
	a.meshMu.RUnlock()
	return id
}

func (a *peerApp) getAccountKey() string {
	a.meshMu.RLock()
	k := a.accountKey
	a.meshMu.RUnlock()
	return k
}

func (a *peerApp) Run(ctx context.Context) error {
	a.udpMu.Lock()
	a.runCtx = ctx
	if a.udp != nil {
		a.startUDPStackLocked(ctx, a.udp)
	}
	if a.udp6 != nil {
		a.startUDPStackLocked(ctx, a.udp6)
	}
	a.udpMu.Unlock()
	go a.statusReportLoop(ctx)

	return a.runControlLoop(ctx)
}

func (a *peerApp) dispatchPunchEvents(ctx context.Context, u *udpStack) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.closedCh:
			return
		case ev, ok := <-u.muxConn.PunchEvents():
			if !ok {
				return
			}
			a.punchMu.Lock()
			ch := a.punchChans[ev.Nonce]
			a.punchMu.Unlock()
			if ch != nil {
				select {
				case ch <- ev:
				default:
				}
			}
		}
	}
}

func (a *peerApp) registerPunchChan(u *udpStack, nonce string) (chan proto.PunchEvent, func()) {
	return a.registerPunchChans(nonce, u)
}

func (a *peerApp) registerPunchChans(nonce string, stacks ...*udpStack) (chan proto.PunchEvent, func()) {
	ch := make(chan proto.PunchEvent, 16)
	seen := make(map[*udpStack]struct{}, len(stacks))
	for _, u := range stacks {
		if u == nil {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		u.muxConn.AddPunchNonce(nonce, 90*time.Second)
	}
	a.punchMu.Lock()
	a.punchChans[nonce] = ch
	a.punchMu.Unlock()
	return ch, func() {
		a.punchMu.Lock()
		if a.punchChans[nonce] == ch {
			delete(a.punchChans, nonce)
		}
		a.punchMu.Unlock()
		for u := range seen {
			u.muxConn.RemovePunchNonce(nonce)
		}
	}
}

func (a *peerApp) acceptQUIC(ctx context.Context, u *udpStack) {
	for {
		conn, err := u.ql.Accept(ctx)
		if err != nil {
			return
		}
		cs := conn.ConnectionState().TLS
		if len(cs.PeerCertificates) == 0 {
			_ = conn.CloseWithError(0, "no peer cert")
			continue
		}
		peerCert := proto.CertFingerprintHex(cs.PeerCertificates[0].Raw)
		peerID := a.peerIDForCert(peerCert)
		if peerID == "" {
			_ = conn.CloseWithError(0, "unknown peer")
			continue
		}
		if !a.canLinkPeer(peerID) {
			_ = conn.CloseWithError(0, "link disabled")
			continue
		}
		if cs.NegotiatedProtocol == punchSelectALPN {
			go a.acceptSelectedQUIC(ctx, u, peerID, peerCert, conn)
			continue
		}
		if a.adoptQUIC(u, peerID, peerCert, conn, 0) == nil {
			_ = conn.CloseWithError(0, "peer or UDP stack changed")
			continue
		}
		a.triggerStatusReport()
		go a.serveQUICStreams(a.runCtxOr(ctx), peerID, conn)
	}
}

func (a *peerApp) acceptSelectedQUIC(ctx context.Context, stack *udpStack, peerID, peerCert string, conn quic.Connection) {
	selection, cancel := context.WithTimeout(ctx, a.opts.punchTimeout+punchSelectTimeout)
	defer cancel()
	stream, err := conn.AcceptStream(selection)
	if err != nil {
		_ = conn.CloseWithError(0, "candidate not selected")
		return
	}
	deadline, _ := selection.Deadline()
	_ = stream.SetDeadline(deadline)
	service, err := proto.ReadStreamHeader(stream, a.getAccountKey())
	if err != nil || service != punchSelectService || selection.Err() != nil {
		_ = conn.CloseWithError(0, "invalid candidate selection")
		return
	}
	pl := a.adoptQUIC(stack, peerID, peerCert, conn, 0)
	if pl == nil {
		_ = conn.CloseWithError(0, "peer or UDP stack changed")
		return
	}
	if _, err := stream.Write([]byte{punchSelectAck}); err != nil {
		pl.clearQUIC(conn, "candidate acknowledgement failed")
		a.triggerStatusReport()
		return
	}
	_ = stream.Close()
	a.triggerStatusReport()
	a.serveQUICStreams(a.runCtxOr(ctx), peerID, conn)
}

func (a *peerApp) confirmQUICCandidate(ctx context.Context, conn quic.Connection) error {
	selection, cancel := context.WithTimeout(ctx, punchSelectTimeout)
	defer cancel()
	stream, err := conn.OpenStreamSync(selection)
	if err != nil {
		return err
	}
	defer stream.Close()
	deadline, _ := selection.Deadline()
	_ = stream.SetDeadline(deadline)
	if err := proto.WriteStreamHeader(stream, a.getAccountKey(), punchSelectService); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(stream, ack[:]); err != nil {
		return err
	}
	if ack[0] != punchSelectAck {
		return errors.New("invalid candidate acknowledgement")
	}
	return nil
}

func (a *peerApp) runCtxOr(fallback context.Context) context.Context {
	a.udpMu.RLock()
	c := a.runCtx
	a.udpMu.RUnlock()
	if c != nil {
		return c
	}
	return fallback
}

func (a *peerApp) serveQUICStreams(ctx context.Context, peerID string, conn quic.Connection) {
	for {
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			a.meshMu.RLock()
			pl := a.peers[peerID]
			a.meshMu.RUnlock()
			if pl != nil {
				pl.mu.Lock()
				peerName := pl.info.Name
				peerOnline := pl.info.Online
				pl.mu.Unlock()
				if peerName == "" {
					peerName = peerID
				}
				if pl.clearQUIC(conn, "closed") {
					log.Printf("[p2p] 与 %s (%s) P2P 直连断开: %v", peerName, conn.RemoteAddr(), err)
					if peerOnline && ctx.Err() == nil && !a.isClosed() && a.canLinkPeer(peerID) {
						go a.requestPunch(peerID, false)
					}
				}
			}
			a.triggerStatusReport()
			return
		}
		go a.handleIncomingStream(st, peerID, "P2P")
	}
}

func (a *peerApp) serveYamuxStreams(peerID string, sess *yamux.Session) {
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			a.meshMu.RLock()
			pl := a.peers[peerID]
			a.meshMu.RUnlock()
			if pl != nil {
				pl.clearRelay(sess)
			}
			a.triggerStatusReport()
			return
		}
		go a.handleIncomingStream(st, peerID, "443中转")
	}
}

func (a *peerApp) handleIncomingStream(rwc io.ReadWriteCloser, peerID, mode string) {
	svcOrTarget, err := proto.ReadStreamHeader(rwc, a.getAccountKey())
	if err != nil {
		log.Printf("[%s] 流鉴权失败 (peer=%s): %v", mode, peerID, err)
		_ = rwc.Close()
		return
	}
	if !a.canLinkPeer(peerID) {
		log.Printf("[%s] 拒绝来自已关闭或不可互联设备 %s 的流请求: %s", mode, peerID, svcOrTarget)
		_ = rwc.Close()
		return
	}
	if svcOrTarget == proto.ServiceBuiltinPing {
		proto.ServePingStream(rwc)
		return
	}
	if svcOrTarget == proto.ServiceBuiltinSpeed {
		log.Printf("[%s] 接受来自 %s 的实时链路测速请求", mode, peerID)
		proto.ServeSpeedStream(rwc)
		return
	}
	a.meshMu.RLock()
	selfRole := proto.NormalizeDeviceRole(a.selfRole)
	var peerRole string
	if pl := a.peers[peerID]; pl != nil {
		pl.mu.Lock()
		peerRole = proto.NormalizeDeviceRole(pl.info.Role)
		pl.mu.Unlock()
	}
	a.meshMu.RUnlock()
	if !proto.CanDeviceAccess(peerRole, selfRole) {
		log.Printf("[%s] 拒绝角色受限的入站服务请求: %s (self=%s peer=%s/%s)", mode, svcOrTarget, selfRole, peerID, peerRole)
		_ = rwc.Close()
		return
	}
	localTarget, ok := a.exposedMap[svcOrTarget]
	if !ok {
		log.Printf("[%s] 拒绝未在本地白名单的服务请求: %s (peer=%s)", mode, svcOrTarget, peerID)
		_ = rwc.Close()
		return
	}
	dst, err := net.DialTimeout("tcp", localTarget, 5*time.Second)
	if err != nil {
		log.Printf("[%s] 连接本地服务 %s(%s) 失败: %v", mode, svcOrTarget, localTarget, err)
		_ = rwc.Close()
		return
	}
	log.Printf("[%s] 转发入站会话: %s -> %s (%s)", mode, svcOrTarget, localTarget, peerID)
	proto.PipeBoth(rwc, dst)
}

func (a *peerApp) sendControl(msg proto.MeshMsg) error {
	a.ctrlMu.Lock()
	defer a.ctrlMu.Unlock()
	if a.ctrlWS == nil {
		return errors.New("control ws not connected")
	}
	_ = a.ctrlWS.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return a.ctrlWS.WriteJSON(msg)
}

func (a *peerApp) triggerStatusReport() {
	select {
	case a.statusWake <- struct{}{}:
	default:
	}
}

func (a *peerApp) statusReportLoop(ctx context.Context) {
	tk := time.NewTicker(12 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.closedCh:
			return
		case <-a.statusWake:
			a.sendStatusReport()
		case <-tk.C:
			a.sendStatusReport()
		}
	}
}

func (a *peerApp) sendStatusReport() {
	a.meshMu.RLock()
	links := make([]proto.LinkStatus, 0, len(a.peers))
	modeByPeer := make(map[string]string, len(a.peers))
	for id, pl := range a.peers {
		pl.mu.Lock()
		online := pl.info.Online
		pl.mu.Unlock()
		if !online {
			continue
		}
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		if !roleOK {
			continue
		}
		st := pl.statusSnapshot()
		if discSelf || discPeer {
			st.Mode = "disconnected"
			st.RTTMs = 0
			st.RemoteUDP = ""
			st.ConnectedSince = 0
			st.RTTHistory = nil
		}
		links = append(links, st)
		modeByPeer[id] = st.Mode
	}
	a.meshMu.RUnlock()

	sort.Slice(links, func(i, j int) bool { return links[i].PeerID < links[j].PeerID })

	a.listenMu.Lock()
	listeners := make([]proto.ActiveListener, 0, len(a.listeners))
	for _, h := range a.listeners {
		mode := modeByPeer[h.spec.TargetDeviceID]
		if mode == "" {
			mode = "idle"
		}
		listeners = append(listeners, proto.ActiveListener{
			LocalAddr:        h.spec.LocalAddr,
			TargetDeviceID:   h.spec.TargetDeviceID,
			TargetDeviceName: h.spec.TargetDeviceName,
			ServiceName:      h.spec.ServiceName,
			Mode:             mode,
			Auto:             h.spec.Auto,
			RuleID:           h.spec.RuleID,
		})
	}
	a.listenMu.Unlock()
	sort.Slice(listeners, func(i, j int) bool { return listeners[i].LocalAddr < listeners[j].LocalAddr })

	_ = a.sendControl(proto.MeshMsg{
		Type:      "status_report",
		Links:     links,
		Listeners: listeners,
	})
}

func (a *peerApp) runControlLoop(ctx context.Context) error {
	hdr := http.Header{"Authorization": []string{"Bearer " + a.cfg.DeviceToken}}
	u := a.wsBaseURL + "/api/mesh/ws"

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.closedCh:
			return nil
		default:
		}

		ws, resp, err := websocket.DefaultDialer.DialContext(ctx, u, hdr)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusUnauthorized {
				return errors.New("设备令牌已失效或已被控制台解绑，请重新登录绑定")
			}
			log.Printf("[ctrl] 连接服务器失败: %v (3秒后重试)", err)
			select {
			case <-time.After(3 * time.Second):
			case <-ctx.Done():
				return ctx.Err()
			case <-a.closedCh:
				return nil
			}
			continue
		}

		a.ctrlMu.Lock()
		a.ctrlWS = ws
		a.ctrlMu.Unlock()
		log.Printf("[ctrl] 已连接组网服务器 (%s)", a.cfg.Server)

		_ = a.sendControl(proto.MeshMsg{
			Type:        "hello",
			OS:          runtime.GOOS,
			Arch:        runtime.GOARCH,
			CertSHA256:  a.certHex,
			Exposed:     a.cfg.Expose,
			RepunchSafe: true,
		})

		stopCh := make(chan struct{})
		go a.runSTUNLoop(stopCh)
		go a.runPingAndMaintainLoop(ctx, stopCh)

		var revokedReason string
		for {
			_ = ws.SetReadDeadline(time.Now().Add(60 * time.Second))
			var msg proto.MeshMsg
			if err := ws.ReadJSON(&msg); err != nil {
				log.Printf("[ctrl] 信令连接断开: %v", err)
				break
			}
			switch msg.Type {
			case "pong":
			case "mesh_state":
				a.handleMeshState(ctx, msg)
			case "punch_go":
				go a.handlePunchGo(ctx, msg)
			case "relay_accept":
				go a.handleRelayAccept(ctx, msg)
			case "repunch":
				go a.handleRepunchRequest()
			case "speed_test_start":
				go a.runSpeedTest(ctx, msg.SpeedTestID, msg.TargetDeviceID, msg.DurationMs)
			case "revoked":
				revokedReason = msg.Reason
				if revokedReason == "" {
					revokedReason = "设备已被解绑"
				}
			}
			if revokedReason != "" {
				break
			}
		}

		close(stopCh)
		a.ctrlMu.Lock()
		if a.ctrlWS == ws {
			a.ctrlWS = nil
		}
		a.ctrlMu.Unlock()
		_ = ws.Close()

		if revokedReason != "" {
			return fmt.Errorf("设备已解绑: %s", revokedReason)
		}
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		case <-a.closedCh:
			return nil
		}
	}
}

func (a *peerApp) runSTUNLoop(stopCh <-chan struct{}) {
	if a.opts.disableUDP || a.getUDP() == nil {
		a.meshMu.Lock()
		a.stunDone = true
		a.localUDP = ""
		a.localUDP6 = ""
		a.localCandidates = nil
		a.natType = "UDP已禁用"
		a.meshMu.Unlock()
		_ = a.sendControl(proto.MeshMsg{
			Type:          "stun_update",
			UDPAddrSet:    true,
			IPv6AddrSet:   true,
			CandidatesSet: true,
			NATType:       "UDP已禁用",
			CertSHA256:    a.certHex,
		})
		return
	}

	first := true
	report := func() {
		_, changed, err := a.probeAndReportSTUN(first, first)
		if err == nil && changed {
			a.triggerInitialPunches()
		}
		if u6 := a.getUDP6(); u6 != nil {
			_, changed6, err6 := a.probeAndReportSTUN6(first, first)
			if err6 == nil && changed6 {
				a.triggerInitialPunches()
			}
		}
		first = false
	}

	report()
	tk := time.NewTicker(25 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-tk.C:
			report()
		case <-stopCh:
			return
		}
	}
}

func (a *peerApp) probeAndReportSTUN(forceProbeNAT, alwaysReport bool) (string, bool, error) {
	a.stunMu.Lock()
	defer a.stunMu.Unlock()

	u := a.getUDP()
	if a.opts.disableUDP || u == nil {
		return "", false, errors.New("udp disabled")
	}

	stackChanged := u != a.lastSTUNStack
	needFullProbe := forceProbeNAT || stackChanged || a.lastMapped == ""
	var (
		mapped  string
		summary string
		err     error
	)
	if needFullProbe {
		mapped, summary, err = u.muxConn.ProbeNATMapping(a.opts.stuns, 2500*time.Millisecond)
	} else {
		mapped, err = u.muxConn.DiscoverPublicUDP(a.opts.stuns, 2500*time.Millisecond)
	}
	if err != nil {
		prev := a.lastMapped
		a.meshMu.Lock()
		a.stunDone = true
		a.localUDP = ""
		a.natType = "UDP受限"
		a.meshMu.Unlock()
		report := false
		if alwaysReport || prev != "" || stackChanged {
			log.Printf("[stun] 探测失败(将自动走 443 WSS 中转): %v", err)
			a.lastMapped = ""
			a.lastSTUNStack = u
			report = true
		}
		return "", a.reportCandidates(report), err
	}

	prev := a.lastMapped
	changed := alwaysReport || stackChanged || mapped != prev
	a.meshMu.Lock()
	a.stunDone = true
	a.localUDP = mapped
	if summary != "" {
		a.natType = summary
	}
	nat := a.natType
	a.meshMu.Unlock()

	if prev == "" {
		log.Printf("[stun] 本地公网 UDP: %s [%s]", mapped, nat)
	} else if mapped != prev {
		log.Printf("[stun] 本地公网 UDP 变更: %s -> %s [%s]", prev, mapped, nat)
	}

	a.lastMapped = mapped
	a.lastSTUNStack = u
	candidateChanged := a.reportCandidates(changed)
	changed = changed || candidateChanged
	return mapped, changed, nil
}

func (a *peerApp) probeAndReportSTUN6(forceProbeNAT, alwaysReport bool) (string, bool, error) {
	a.stunMu.Lock()
	defer a.stunMu.Unlock()

	u := a.getUDP6()
	if a.opts.disableUDP || u == nil {
		return "", false, errors.New("ipv6 udp disabled")
	}

	stackChanged := u != a.lastSTUNStack6
	needFullProbe := forceProbeNAT || stackChanged || a.lastMapped6 == ""
	var (
		mapped  string
		summary string
		err     error
	)
	if needFullProbe {
		mapped, summary, err = u.muxConn.ProbeNATMapping6(a.opts.stuns, 2500*time.Millisecond)
	} else {
		mapped, err = u.muxConn.DiscoverPublicUDP6(a.opts.stuns, 2500*time.Millisecond)
	}
	if err == nil && !isGlobalIPv6Endpoint(mapped) {
		err = fmt.Errorf("STUN 返回的 IPv6 地址不可路由: %s", mapped)
	}
	if err != nil {
		prev := a.lastMapped6
		a.meshMu.Lock()
		a.localUDP6 = ""
		a.meshMu.Unlock()
		report := false
		if alwaysReport || prev != "" || stackChanged {
			log.Printf("[stun6] IPv6 探测失败(将回退 IPv4/443 中转): %v", err)
			a.lastMapped6 = ""
			a.lastSTUNStack6 = u
			report = true
		}
		return "", a.reportCandidates(report), err
	}

	prev := a.lastMapped6
	changed := alwaysReport || stackChanged || mapped != prev
	a.meshMu.Lock()
	a.localUDP6 = mapped
	a.meshMu.Unlock()
	if prev == "" {
		log.Printf("[stun6] 本地公网 IPv6 UDP: %s [%s]", mapped, summary)
	} else if mapped != prev {
		log.Printf("[stun6] 本地公网 IPv6 UDP 变更: %s -> %s [%s]", prev, mapped, summary)
	}
	a.lastMapped6 = mapped
	a.lastSTUNStack6 = u
	candidateChanged := a.reportCandidates(changed)
	changed = changed || candidateChanged
	return mapped, changed, nil
}

const maxSignaledCandidates = 24

func isLikelyVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"docker", "br-", "veth", "virbr", "vboxnet", "vmnet", "hyper-v", "cni", "flannel", "calico"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func interfaceIP(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

func collectHostCandidates(network string, port int) []proto.Candidate {
	if port <= 0 {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	portText := strconv.Itoa(port)
	seen := make(map[string]bool)
	var out []proto.Candidate
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isLikelyVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip := interfaceIP(addr)
			if ip == nil {
				continue
			}
			var candidateIP net.IP
			var priority uint32
			switch network {
			case "udp4":
				candidateIP = ip.To4()
				if candidateIP == nil || !candidateIP.IsPrivate() || candidateIP.IsLoopback() || candidateIP.IsLinkLocalUnicast() {
					continue
				}
				priority = 300
			case "udp6":
				candidateIP = ip.To16()
				if candidateIP == nil || ip.To4() != nil || !candidateIP.IsGlobalUnicast() || candidateIP.IsPrivate() || candidateIP.IsLinkLocalUnicast() {
					continue
				}
				priority = 220
			default:
				continue
			}
			addrText := net.JoinHostPort(candidateIP.String(), portText)
			key := network + "\x00" + addrText
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, proto.Candidate{Type: "host", Network: network, Addr: addrText, Priority: priority})
		}
	}
	return out
}

func candidateListsEqual(a, b []proto.Candidate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func candidateNetwork(c proto.Candidate) string {
	if c.Network == "udp4" || c.Network == "udp6" {
		return c.Network
	}
	if host, _, err := net.SplitHostPort(c.Addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			return "udp6"
		}
	}
	return "udp4"
}

func (a *peerApp) collectLocalCandidates() []proto.Candidate {
	a.meshMu.RLock()
	mapped4 := a.localUDP
	mapped6 := a.localUDP6
	a.meshMu.RUnlock()
	a.udpMu.RLock()
	u4 := a.udp
	u6 := a.udp6
	a.udpMu.RUnlock()

	var out []proto.Candidate
	if u4 != nil && u4.rawUDP != nil {
		if local, ok := u4.rawUDP.LocalAddr().(*net.UDPAddr); ok {
			out = append(out, collectHostCandidates("udp4", local.Port)...)
		}
	}
	if u6 != nil && u6.rawUDP != nil {
		if local, ok := u6.rawUDP.LocalAddr().(*net.UDPAddr); ok {
			out = append(out, collectHostCandidates("udp6", local.Port)...)
		}
	}
	if mapped4 != "" {
		out = append(out, proto.Candidate{Type: "srflx", Network: "udp4", Addr: mapped4, Priority: 100})
	}
	if mapped6 != "" {
		out = append(out, proto.Candidate{Type: "srflx", Network: "udp6", Addr: mapped6, Priority: 210})
	}

	seen := make(map[string]bool, len(out))
	deduped := out[:0]
	for _, candidate := range out {
		if candidate.Addr == "" {
			continue
		}
		candidate.Network = candidateNetwork(candidate)
		key := candidate.Network + "\x00" + candidate.Addr
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, candidate)
	}
	if len(deduped) > maxSignaledCandidates {
		var hosts, reflected []proto.Candidate
		for _, candidate := range deduped {
			if candidate.Type == "srflx" {
				reflected = append(reflected, candidate)
			} else {
				hosts = append(hosts, candidate)
			}
		}
		if len(reflected) > maxSignaledCandidates {
			reflected = reflected[:maxSignaledCandidates]
		}
		hostLimit := maxSignaledCandidates - len(reflected)
		if len(hosts) > hostLimit {
			hosts = hosts[:hostLimit]
		}
		deduped = append(hosts, reflected...)
	}
	sort.SliceStable(deduped, func(i, j int) bool {
		if deduped[i].Priority != deduped[j].Priority {
			return deduped[i].Priority > deduped[j].Priority
		}
		return deduped[i].Addr < deduped[j].Addr
	})
	return deduped
}

func (a *peerApp) reportCandidates(force bool) bool {
	candidates := a.collectLocalCandidates()
	a.meshMu.Lock()
	previous := a.localCandidates
	a.localCandidates = append([]proto.Candidate(nil), candidates...)
	udp4 := a.localUDP
	ipv6 := a.localUDP6
	nat := a.natType
	a.meshMu.Unlock()
	changed := force || !candidateListsEqual(previous, candidates)
	if !changed {
		return false
	}
	_ = a.sendControl(proto.MeshMsg{
		Type:          "stun_update",
		UDPAddr:       udp4,
		UDPAddrSet:    true,
		IPv6Addr:      ipv6,
		IPv6AddrSet:   true,
		Candidates:    candidates,
		CandidatesSet: true,
		NATType:       nat,
		CertSHA256:    a.certHex,
	})
	return true
}

func (a *peerApp) probeQUICOnce(ctx context.Context, qc quic.Connection, timeout time.Duration) (time.Duration, error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, err := qc.OpenStreamSync(pctx)
	if err != nil {
		return 0, err
	}
	_ = st.SetDeadline(time.Now().Add(timeout))
	if err := proto.WriteStreamHeader(st, a.getAccountKey(), proto.ServiceBuiltinPing); err != nil {
		_ = st.Close()
		return 0, err
	}
	return proto.MeasureStreamPing(st)
}

func (a *peerApp) requestPunch(peerID string, force bool) bool {
	a.meshMu.RLock()
	pl := a.peers[peerID]
	roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
	a.meshMu.RUnlock()
	if pl == nil || !roleOK || discSelf || discPeer {
		return false
	}
	pl.mu.Lock()
	if !force && (pl.punching || time.Since(pl.lastPunchReq) < 2*time.Second) {
		pl.mu.Unlock()
		return false
	}
	pl.lastPunchReq = time.Now()
	pl.mu.Unlock()
	return a.sendControl(proto.MeshMsg{Type: "punch_req", TargetDeviceID: peerID}) == nil
}

func (a *peerApp) runPingAndMaintainLoop(ctx context.Context, stopCh <-chan struct{}) {
	pingTk := time.NewTicker(20 * time.Second)
	maintTk := time.NewTicker(15 * time.Second)
	rttTk := time.NewTicker(8 * time.Second)
	defer pingTk.Stop()
	defer maintTk.Stop()
	defer rttTk.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ctx.Done():
			return
		case <-pingTk.C:
			if err := a.sendControl(proto.MeshMsg{Type: "ping", TS: time.Now().UnixMilli()}); err != nil {
				return
			}
		case <-maintTk.C:
			a.maintainLinks(ctx)
		case <-rttTk.C:
			go a.probeActiveLinksRTT(ctx)
		}
	}
}

func (a *peerApp) probeActiveLinksRTT(ctx context.Context) {
	a.meshMu.RLock()
	var peers []*peerLink
	for id, pl := range a.peers {
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		if a.cfg.DeviceID < id && roleOK && !discSelf && !discPeer {
			peers = append(peers, pl)
		}
	}
	a.meshMu.RUnlock()

	anyChanged := false
	for _, pl := range peers {
		if ctx.Err() != nil {
			return
		}
		if qc := pl.getQUIC(); qc != nil {
			d, err := a.probeQUICOnce(ctx, qc, 4*time.Second)
			if err == nil {
				pl.resetQUICPingFails(qc)
				ms := int(math.Round(float64(d.Microseconds()) / 1000.0))
				if pl.setLiveRTT("p2p", ms) {
					anyChanged = true
				}
			} else if ctx.Err() == nil {
				fails := pl.recordQUICPingFail(qc)
				if fails >= 2 {
					pl.mu.Lock()
					peerName := pl.info.Name
					peerID := pl.info.ID
					online := pl.info.Online
					pl.mu.Unlock()
					if pl.clearQUIC(qc, "ping timeout") {
						log.Printf("[p2p] 与 %s 直连探活连续失败 %d 次 (%v)，判定断链并触发重打洞", peerName, fails, err)
						anyChanged = true
						if online {
							go a.requestPunch(peerID, false)
						}
					}
				}
			}
			continue
		}
		if sess := pl.getRelay(); sess != nil {
			st, err := sess.OpenStream()
			if err == nil {
				_ = st.SetDeadline(time.Now().Add(3 * time.Second))
				if err := proto.WriteStreamHeader(st, a.getAccountKey(), proto.ServiceBuiltinPing); err == nil {
					if d, err := proto.MeasureStreamPing(st); err == nil {
						ms := int(math.Round(float64(d.Microseconds()) / 1000.0))
						if pl.setLiveRTT("relay", ms) {
							anyChanged = true
						}
					}
				} else {
					_ = st.Close()
				}
			}
		}
	}
	if anyChanged {
		a.triggerStatusReport()
	}
}

func candidatesHaveNetwork(candidates []proto.Candidate, network string) bool {
	for _, candidate := range candidates {
		if candidateNetwork(candidate) == network && candidate.Addr != "" {
			return true
		}
	}
	return false
}

func peerHasCandidate(info proto.PeerInfo, network string) bool {
	if candidatesHaveNetwork(info.Candidates, network) {
		return true
	}
	if network == "udp6" {
		return info.IPv6Addr != ""
	}
	return info.UDPAddr != ""
}

func (a *peerApp) runSpeedTest(ctx context.Context, testID, targetID string, durationMs int) {
	if testID == "" || targetID == "" {
		return
	}
	if durationMs <= 0 {
		durationMs = 3000
	}
	emit := func(u proto.SpeedTestUpdate) {
		_ = a.sendControl(proto.MeshMsg{
			Type:        "speed_test_update",
			SpeedUpdate: &u,
		})
	}

	st, modeLabel, err := a.openStreamToPeer(targetID, proto.ServiceBuiltinSpeed)
	if err != nil {
		emit(proto.SpeedTestUpdate{
			TestID:   testID,
			SourceID: a.cfg.DeviceID,
			TargetID: targetID,
			Phase:    "error",
			Error:    err.Error(),
			TS:       time.Now().UnixMilli(),
		})
		return
	}
	modeCode := "relay"
	if strings.Contains(modeLabel, "P2P") {
		modeCode = "p2p"
	}

	log.Printf("[speedtest] 开始测速 -> %s [%s] (%dms/阶段)", targetID, modeLabel, durationMs)
	tctx, cancel := context.WithTimeout(ctx, time.Duration(durationMs*2+12000)*time.Millisecond)
	defer cancel()
	final := proto.RunSpeedTestClient(
		tctx,
		st,
		testID,
		a.cfg.DeviceID,
		targetID,
		modeCode,
		time.Duration(durationMs)*time.Millisecond,
		emit,
	)
	if final.Phase == "done" {
		log.Printf("[speedtest] 测速完成 -> %s [%s] RTT=%.1fms(抖动%.1fms) 上传=%.2fMbps 下载=%.2fMbps",
			targetID, modeLabel, final.RTTMs, final.JitterMs, final.UploadMbps, final.DownloadMbps)
		a.meshMu.RLock()
		pl := a.peers[targetID]
		a.meshMu.RUnlock()
		if pl != nil && final.RTTMs > 0 {
			pl.setLiveRTT(modeCode, int(math.Round(final.RTTMs)))
			a.triggerStatusReport()
		}
	}
}

func (a *peerApp) handleMeshState(ctx context.Context, msg proto.MeshMsg) {
	var toPunch []string
	var toWarmRelay []string

	a.meshMu.Lock()
	prevAllowed := make(map[string]bool, len(a.peers))
	for id, pl := range a.peers {
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		prevAllowed[id] = roleOK && !discSelf && !discPeer
	}

	if msg.SelfName != "" {
		a.selfName = msg.SelfName
	}
	a.selfRole = proto.NormalizeDeviceRole(msg.SelfRole)
	a.autoMap = msg.AutoMap
	a.disconnectAll = msg.DisconnectAll
	newDisc := make(map[string]bool, len(msg.DisconnectedPeers))
	for _, pid := range msg.DisconnectedPeers {
		if pid != "" && pid != a.cfg.DeviceID {
			newDisc[pid] = true
		}
	}
	a.disconnectedPeers = newDisc
	if msg.AccountKey != "" {
		a.accountKey = msg.AccountKey
		if u := a.getUDP(); u != nil {
			u.muxConn.SetToken(msg.AccountKey)
		}
		if u6 := a.getUDP6(); u6 != nil {
			u6.muxConn.SetToken(msg.AccountKey)
		}
	}
	a.rules = msg.Rules

	newCertMap := make(map[string]string)
	seenPeers := make(map[string]bool)

	for _, p := range msg.Peers {
		if p.ID == a.cfg.DeviceID {
			continue
		}
		p.Role = proto.NormalizeDeviceRole(p.Role)
		seenPeers[p.ID] = true
		if p.Online && p.CertSHA256 != "" {
			newCertMap[p.CertSHA256] = p.ID
		}
		pl, exists := a.peers[p.ID]
		if !exists {
			pl = newPeerLink(p)
			a.peers[p.ID] = pl
		} else {
			pl.mu.Lock()
			prevOnline := pl.info.Online
			prevCert := pl.info.CertSHA256
			prevUDP := pl.info.UDPAddr
			prevIPv6 := pl.info.IPv6Addr
			prevCandidates := append([]proto.Candidate(nil), pl.info.Candidates...)
			pl.info = p
			restarted := prevOnline && p.Online && prevCert != "" && p.CertSHA256 != "" && prevCert != p.CertSHA256
			wentOffline := prevOnline && !p.Online
			udpChanged := prevOnline && p.Online && !restarted && (prevUDP != p.UDPAddr || prevIPv6 != p.IPv6Addr || !candidateListsEqual(prevCandidates, p.Candidates))
			pl.mu.Unlock()

			if wentOffline {
				log.Printf("[mesh] 同账号设备离线: %s", p.Name)
				pl.clearQUIC(nil, "peer offline")
				pl.clearRelay(nil)
				pl.resetBackoff()
			} else if restarted {
				log.Printf("[mesh] 同账号设备重启: %s，清理旧连接", p.Name)
				pl.clearQUIC(nil, "peer restarted")
				pl.clearRelay(nil)
				pl.resetBackoff()
			} else if udpChanged {
				log.Printf("[mesh] 同账号设备 %s 公网候选变更 (v4 %s -> %s, v6 %s -> %s)，保留可用直连并刷新重连状态", p.Name, prevUDP, p.UDPAddr, prevIPv6, p.IPv6Addr)
				active := pl.getQUIC() != nil
				pl.mu.Lock()
				pl.respFailCount = 0
				if !active || pl.failCount <= 3 {
					pl.nextAttempt = time.Time{}
				}
				pl.mu.Unlock()
				if !active {
					pl.clearQUIC(nil, "peer udp changed")
				}
			} else if !prevOnline && p.Online {
				log.Printf("[mesh] 发现同账号在线设备: %s (%s/%s) udp=%s", p.Name, p.OS, p.Arch, p.UDPAddr)
				pl.resetBackoff()
			}
		}

		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		linkAllowed := roleOK && !discSelf && !discPeer
		if !linkAllowed {
			reason := "role policy"
			if discSelf || discPeer {
				reason = "disconnected by policy"
			}
			closedQ := pl.clearQUIC(nil, reason)
			hadRelay := pl.getRelay() != nil
			pl.clearRelay(nil)
			if closedQ || hadRelay {
				log.Printf("[mesh] 已按策略断开与 %s 的连接 (%s)", p.Name, reason)
			}
			continue
		}
		if exists && !prevAllowed[p.ID] {
			pl.resetBackoff()
		}

		if p.Online && a.cfg.DeviceID < p.ID {
			v4Candidate := (a.localUDP != "" || candidatesHaveNetwork(a.localCandidates, "udp4")) && peerHasCandidate(p, "udp4")
			v6Candidate := (a.localUDP6 != "" || candidatesHaveNetwork(a.localCandidates, "udp6")) && peerHasCandidate(p, "udp6")
			if a.stunDone && (v4Candidate || v6Candidate) && p.CertSHA256 != "" && pl.getQUIC() == nil {
				pl.mu.Lock()
				due := !pl.punching && (pl.nextAttempt.IsZero() || !time.Now().Before(pl.nextAttempt))
				pl.mu.Unlock()
				if due {
					toPunch = append(toPunch, p.ID)
				}
			} else if (a.opts.disableUDP || (a.stunDone && !v4Candidate && !v6Candidate)) && pl.getRelay() == nil {
				toWarmRelay = append(toWarmRelay, p.ID)
			}
		}
	}

	for id, pl := range a.peers {
		if !seenPeers[id] {
			pl.clearQUIC(nil, "removed")
			pl.clearRelay(nil)
			delete(a.peers, id)
		}
	}
	a.certToPeer = newCertMap
	a.meshMu.Unlock()

	a.reconcileListeners()

	for _, peerID := range toPunch {
		a.requestPunch(peerID, false)
	}
	for _, peerID := range toWarmRelay {
		go func(pid string) {
			_, _ = a.ensureRelay(ctx, pid)
		}(peerID)
	}
	a.triggerStatusReport()
}

func (a *peerApp) applyLocalLinkControl(action, peerID string, all bool) {
	if a.isClosed() {
		return
	}
	if action != "disconnect" && action != "reconnect" {
		return
	}
	var toClose []*peerLink
	var toReconnect []string

	a.meshMu.Lock()
	if all {
		if action == "disconnect" {
			a.disconnectAll = true
			a.disconnectedPeers = make(map[string]bool)
			for _, pl := range a.peers {
				toClose = append(toClose, pl)
			}
		} else {
			a.disconnectAll = false
			a.disconnectedPeers = make(map[string]bool)
			for id, pl := range a.peers {
				pl.mu.Lock()
				var filtered []string
				for _, pid := range pl.info.DisconnectedPeers {
					if pid != a.cfg.DeviceID {
						filtered = append(filtered, pid)
					}
				}
				pl.info.DisconnectedPeers = filtered
				online := pl.info.Online
				pl.mu.Unlock()
				pl.resetBackoff()
				roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
				if online && roleOK && !discSelf && !discPeer {
					toReconnect = append(toReconnect, id)
				}
			}
		}
	} else if peerID != "" {
		if action == "disconnect" {
			if !a.disconnectAll {
				a.disconnectedPeers[peerID] = true
			}
			if pl := a.peers[peerID]; pl != nil {
				toClose = append(toClose, pl)
			}
		} else {
			if a.disconnectAll {
				a.disconnectAll = false
				a.disconnectedPeers = make(map[string]bool)
				for id := range a.peers {
					if id != peerID {
						a.disconnectedPeers[id] = true
					}
				}
			} else {
				delete(a.disconnectedPeers, peerID)
			}
			if pl := a.peers[peerID]; pl != nil {
				pl.mu.Lock()
				pl.info.DisconnectAll = false
				var filtered []string
				for _, pid := range pl.info.DisconnectedPeers {
					if pid != a.cfg.DeviceID {
						filtered = append(filtered, pid)
					}
				}
				pl.info.DisconnectedPeers = filtered
				online := pl.info.Online
				pl.mu.Unlock()
				pl.resetBackoff()
				roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
				if online && roleOK && !discSelf && !discPeer {
					toReconnect = append(toReconnect, peerID)
				}
			}
		}
	}
	a.meshMu.Unlock()

	log.Printf("[link] 本地执行连接控制: action=%s all=%v peer=%s", action, all, peerID)
	for _, pl := range toClose {
		pl.clearQUIC(nil, "disconnected by user")
		pl.clearRelay(nil)
	}
	a.reconcileListeners()
	a.triggerStatusReport()

	_ = a.sendControl(proto.MeshMsg{
		Type:         "link_control",
		Action:       action,
		PeerDeviceID: peerID,
		All:          all,
	})

	for _, id := range toReconnect {
		go a.requestPunch(id, true)
	}
}

func (a *peerApp) triggerInitialPunches() {
	a.meshMu.RLock()
	var targets []string
	for id, pl := range a.peers {
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		if !roleOK || discSelf || discPeer {
			continue
		}
		pl.mu.Lock()
		ok := pl.info.Online && pl.info.CertSHA256 != "" && !pl.punching &&
			(((a.localUDP != "" || candidatesHaveNetwork(a.localCandidates, "udp4")) && peerHasCandidate(pl.info, "udp4")) ||
				((a.localUDP6 != "" || candidatesHaveNetwork(a.localCandidates, "udp6")) && peerHasCandidate(pl.info, "udp6")))
		pl.mu.Unlock()
		if ok && a.cfg.DeviceID < id && pl.getQUIC() == nil {
			targets = append(targets, id)
		}
	}
	a.meshMu.RUnlock()
	for _, pid := range targets {
		a.requestPunch(pid, false)
	}
}

func (a *peerApp) handleRepunchRequest() {
	if a.opts.disableUDP || a.isClosed() {
		return
	}
	log.Printf("[p2p] 收到重打指令：重试尚未直连的在线设备")
	a.meshMu.RLock()
	var targets []string
	for id, pl := range a.peers {
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		if !roleOK || discSelf || discPeer {
			continue
		}
		pl.mu.Lock()
		ready := pl.info.Online && !pl.punching
		pl.mu.Unlock()
		if ready && pl.getQUIC() == nil {
			pl.resetBackoff()
			targets = append(targets, id)
		}
	}
	a.meshMu.RUnlock()
	for _, pid := range targets {
		a.requestPunch(pid, true)
	}
}

func (a *peerApp) maintainLinks(ctx context.Context) {
	a.meshMu.RLock()
	localReady := a.stunDone && len(a.localCandidates) > 0
	var toPunch []string
	var toRelay []string
	for id, pl := range a.peers {
		if a.cfg.DeviceID >= id {
			continue
		}
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		if !roleOK || discSelf || discPeer {
			continue
		}
		pl.mu.Lock()
		online := pl.info.Online
		udpReady := pl.info.CertSHA256 != "" &&
			(((a.localUDP != "" || candidatesHaveNetwork(a.localCandidates, "udp4")) && peerHasCandidate(pl.info, "udp4")) ||
				((a.localUDP6 != "" || candidatesHaveNetwork(a.localCandidates, "udp6")) && peerHasCandidate(pl.info, "udp6")))
		due := !pl.punching && (pl.nextAttempt.IsZero() || !time.Now().Before(pl.nextAttempt))
		pl.mu.Unlock()
		if !online {
			continue
		}
		if pl.getQUIC() != nil {
			continue
		}
		if localReady && udpReady && due {
			toPunch = append(toPunch, id)
		} else if pl.getRelay() == nil {
			toRelay = append(toRelay, id)
		}
	}
	a.meshMu.RUnlock()

	for _, pid := range toPunch {
		a.requestPunch(pid, false)
	}
	for _, pid := range toRelay {
		go func(id string) {
			_, _ = a.ensureRelay(ctx, id)
		}(pid)
	}
}

type punchCandidate struct {
	stack    *udpStack
	addr     *net.UDPAddr
	label    string
	kind     string
	priority uint32
}

func punchAttemptKind(candidateType string) string {
	switch candidateType {
	case "host", "srflx", "learned":
		return candidateType
	default:
		return "other"
	}
}

func punchAttemptNetwork(addr *net.UDPAddr) string {
	if addr != nil && addr.IP.To4() == nil {
		return "udp6"
	}
	return "udp4"
}

func truncateAttemptError(err error) string {
	if err == nil {
		return ""
	}
	const maxRunes = 120
	text := err.Error()
	if utf8.RuneCountInString(text) > maxRunes {
		runes := []rune(text)
		text = string(runes[:maxRunes])
	}
	return text
}

func isGlobalIPv6Endpoint(raw string) bool {
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}

func (a *peerApp) punchCandidates(msg proto.MeshMsg) []punchCandidate {
	var out []punchCandidate
	seen := make(map[string]bool)
	appendCandidate := func(candidate proto.Candidate) {
		network := candidateNetwork(candidate)
		var stack *udpStack
		if network == "udp6" {
			stack = a.getUDP6()
		} else {
			stack = a.getUDP()
		}
		if stack == nil || candidate.Addr == "" {
			return
		}
		addr, err := net.ResolveUDPAddr(network, candidate.Addr)
		if err != nil || addr == nil {
			return
		}
		key := network + "\x00" + addr.String()
		if seen[key] {
			return
		}
		seen[key] = true
		priority := candidate.Priority
		if priority == 0 {
			if network == "udp6" {
				priority = 200
			} else {
				priority = 100
			}
		}
		label := candidate.Type
		if label == "" {
			label = "candidate"
		}
		out = append(out, punchCandidate{
			stack:    stack,
			addr:     addr,
			label:    label + "/" + network,
			kind:     punchAttemptKind(candidate.Type),
			priority: priority,
		})
	}
	for _, candidate := range msg.PeerCandidates {
		appendCandidate(candidate)
	}
	// These fields keep older peers and older relay servers interoperable.
	if len(out) == 0 && msg.PeerIPv6Addr != "" {
		appendCandidate(proto.Candidate{Type: "srflx", Network: "udp6", Addr: msg.PeerIPv6Addr, Priority: 200})
	}
	if len(out) == 0 && msg.PeerUDPAddr != "" {
		appendCandidate(proto.Candidate{Type: "srflx", Network: "udp4", Addr: msg.PeerUDPAddr, Priority: 100})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].priority != out[j].priority {
			return out[i].priority > out[j].priority
		}
		return out[i].addr.String() < out[j].addr.String()
	})
	return out
}

func (a *peerApp) stackForAddr(addr *net.UDPAddr) *udpStack {
	if addr == nil {
		return nil
	}
	if addr.IP.To4() == nil {
		return a.getUDP6()
	}
	return a.getUDP()
}

func candidateAddrSet(candidates []punchCandidate, addr *net.UDPAddr) bool {
	if addr == nil {
		return false
	}
	for _, candidate := range candidates {
		if candidate.addr != nil && candidate.addr.String() == addr.String() {
			return true
		}
	}
	return false
}

func (a *peerApp) handlePunchGo(ctx context.Context, msg proto.MeshMsg) {
	if a.opts.disableUDP || msg.PeerDeviceID == "" || msg.Nonce == "" {
		return
	}
	if !a.canLinkPeer(msg.PeerDeviceID) {
		return
	}
	candidates := a.punchCandidates(msg)
	if len(candidates) == 0 {
		if msg.InitiatorID == a.cfg.DeviceID {
			_, _ = a.ensureRelay(ctx, msg.PeerDeviceID)
		}
		return
	}
	a.meshMu.RLock()
	pl := a.peers[msg.PeerDeviceID]
	a.meshMu.RUnlock()
	if pl == nil {
		return
	}
	pl.mu.Lock()
	peerName := pl.info.Name
	pl.mu.Unlock()
	if peerName == "" {
		peerName = msg.PeerDeviceID
	}

	pkt := proto.MakePunchPacket(a.getAccountKey(), msg.Nonce)

	isInitiator := msg.InitiatorID == a.cfg.DeviceID
	if !isInitiator {
		if pl.getQUIC() != nil && pl.quicAge() < 3*time.Second {
			return
		}
		pl.mu.Lock()
		if pl.punching {
			pl.mu.Unlock()
			return
		}
		pl.punching = true
		pl.mu.Unlock()
		defer func() {
			pl.mu.Lock()
			pl.punching = false
			pl.mu.Unlock()
			a.triggerStatusReport()
		}()
		a.triggerStatusReport()
		stacks := make([]*udpStack, 0, len(candidates))
		for _, candidate := range candidates {
			stacks = append(stacks, candidate.stack)
		}
		punchCh, cleanup := a.registerPunchChans(msg.Nonce, stacks...)
		defer cleanup()
		// Responder: send punch burst and echo back to any learned real source addr
		for _, candidate := range candidates {
			candidate := candidate
			log.Printf("[punch] 向 %s (%s/%s) 发送打洞包", peerName, candidate.label, candidate.addr)
			go func() {
				for i := 0; i < punchBurstCount; i++ {
					_, _ = candidate.stack.muxConn.WriteUDP(pkt, candidate.addr)
					time.Sleep(punchBurstInterval)
				}
			}()
		}
		seen := make(map[string]bool)
		timer := time.NewTimer(a.opts.punchTimeout + 500*time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case ev := <-punchCh:
				if ev.Addr == nil {
					continue
				}
				k := ev.Addr.String()
				if seen[k] {
					continue
				}
				seen[k] = true
				log.Printf("[punch] 收到 %s 打洞包 <- %s (上报=%s)", peerName, k, msg.PeerUDPAddr)
				stack := a.stackForAddr(ev.Addr)
				if stack == nil {
					continue
				}
				if !candidateAddrSet(candidates, ev.Addr) {
					go func(dst *net.UDPAddr) {
						for i := 0; i < punchEchoCount; i++ {
							_, _ = stack.muxConn.WriteUDP(pkt, dst)
							time.Sleep(punchEchoInterval)
						}
					}(ev.Addr)
				}
			case <-timer.C:
				if pl.getQUIC() == nil {
					rf := pl.recordRespPunchFailure()
					if rf == 3 || (rf > 3 && rf%4 == 0) {
						go a.maybeRebindUDP(ctx, msg.PeerDeviceID, rf, false)
					}
				}
				return
			case <-ctx.Done():
				return
			}
		}
	}

	if qc := pl.getQUIC(); qc != nil {
		if pl.quicAge() < 3*time.Second {
			return
		}
		if _, err := a.probeQUICOnce(ctx, qc, 600*time.Millisecond); err == nil {
			return
		} else if pl.clearQUIC(qc, "peer repunch probe failed") {
			log.Printf("[p2p] 收到 %s 重打信号且旧直连探活失败 (%v)，清理旧连接并重打洞", peerName, err)
			a.triggerStatusReport()
		}
	}

	stacks := make([]*udpStack, 0, len(candidates))
	for _, candidate := range candidates {
		stacks = append(stacks, candidate.stack)
	}
	punchCh, cleanup := a.registerPunchChans(msg.Nonce, stacks...)
	defer cleanup()

	// Initiator: serialize punch per peer and race reported UDP + learned real UDP
	pl.mu.Lock()
	if pl.punching {
		pl.mu.Unlock()
		return
	}
	pl.punching = true
	pl.mu.Unlock()
	a.triggerStatusReport()

	rebindFailCount := 0
	defer func() {
		pl.mu.Lock()
		pl.punching = false
		pl.mu.Unlock()
		a.triggerStatusReport()
		if rebindFailCount > 0 {
			go a.maybeRebindUDP(ctx, msg.PeerDeviceID, rebindFailCount, true)
		}
	}()

	if msg.PeerCert == "" {
		_, _ = pl.recordPunchFailure()
		_, _ = a.ensureRelay(ctx, msg.PeerDeviceID)
		return
	}

	start := time.Now()
	log.Printf("[p2p] 开始向 %s (候选优先级竞速, %d 个候选) 打洞直连 (超时 %s)", peerName, len(candidates), a.opts.punchTimeout)
	qc, stack, attempts, err := a.dialWithPunchCandidates(ctx, peerName, candidates, msg.Nonce, msg.PeerCert, punchCh)
	pl.recordPunchAttempts(attempts)
	if err != nil {
		d, failCount := pl.recordPunchFailure()
		log.Printf("[p2p] 与 %s P2P 打洞超时 (%v)，自动预热 443 WSS 中转 (连续失败 %d 次，%s 后后台重试)", peerName, err, failCount, d)
		_, _ = a.ensureRelay(ctx, msg.PeerDeviceID)
		if failCount >= 2 && failCount%2 == 0 {
			rebindFailCount = failCount
		}
		return
	}

	rttMs := int(time.Since(start).Milliseconds())
	if rttMs < 1 {
		rttMs = 1
	}
	if a.adoptQUIC(stack, msg.PeerDeviceID, msg.PeerCert, qc, rttMs) == nil {
		_ = qc.CloseWithError(0, "peer or UDP stack changed")
		return
	}
	log.Printf("[p2p] 与 %s P2P 直连建立成功(mTLS已验) -> %s (握手 %dms)", peerName, qc.RemoteAddr(), rttMs)
	go a.serveQUICStreams(a.runCtxOr(ctx), msg.PeerDeviceID, qc)
}

// dialWithPunchCandidates races the candidates and returns the winning
// connection together with a log of what happened to every candidate.
func (a *peerApp) dialWithPunchCandidates(parentCtx context.Context, peerName string, candidates []punchCandidate, nonce, peerCert string, punchCh <-chan proto.PunchEvent) (quic.Connection, *udpStack, []proto.PathAttempt, error) {
	ctx, cancel := context.WithTimeout(parentCtx, a.opts.punchTimeout)
	defer cancel()

	pkt := proto.MakePunchPacket(a.getAccountKey(), nonce)
	if len(candidates) == 0 {
		return nil, nil, nil, errors.New("no UDP punch candidates")
	}

	type dialResult struct {
		conn    quic.Connection
		stack   *udpStack
		attempt *proto.PathAttempt
		err     error
	}
	resCh := make(chan dialResult, len(candidates)+8)
	dialed := make(map[string]bool)
	var dialedMu sync.Mutex
	var dialWg sync.WaitGroup
	// raceOver stops new dials once the race is decided, so no Add can race
	// with the Wait in drainLateResults.
	var raceOver bool

	var attemptsMu sync.Mutex
	attempts := make(map[string]*proto.PathAttempt, len(candidates)+8)
	attemptOrder := make([]string, 0, len(candidates)+8)

	// noteAttempt registers a candidate as skipped until its dial reports.
	// Registering every candidate up front keeps candidates that were never
	// launched visible in the log.
	noteAttempt := func(dst *net.UDPAddr, kind string) *proto.PathAttempt {
		if dst == nil {
			return nil
		}
		key := dst.String()
		attemptsMu.Lock()
		defer attemptsMu.Unlock()
		if at, ok := attempts[key]; ok {
			return at
		}
		at := &proto.PathAttempt{
			Kind:    punchAttemptKind(kind),
			Network: punchAttemptNetwork(dst),
			Addr:    key,
			Result:  "skipped",
		}
		attempts[key] = at
		attemptOrder = append(attemptOrder, key)
		return at
	}

	finishAttempt := func(at *proto.PathAttempt, conn quic.Connection, err error) {
		if at == nil {
			return
		}
		attemptsMu.Lock()
		defer attemptsMu.Unlock()
		switch {
		case err == nil && conn != nil:
			at.Result = "ok"
			at.Error = ""
		case ctx.Err() == context.Canceled:
			// Another candidate won the race, so this dial was cancelled
			// before it could say anything about its own path.
			at.Result = "skipped"
			at.Error = ""
		default:
			at.Result = "failed"
			at.Error = truncateAttemptError(err)
		}
	}

	snapshotAttempts := func() []proto.PathAttempt {
		attemptsMu.Lock()
		defer attemptsMu.Unlock()
		out := make([]proto.PathAttempt, 0, len(attemptOrder))
		for _, key := range attemptOrder {
			out = append(out, *attempts[key])
		}
		return out
	}

	for _, candidate := range candidates {
		noteAttempt(candidate.addr, candidate.kind)
	}

	startDial := func(candidate punchCandidate, dst *net.UDPAddr) {
		if candidate.stack == nil || dst == nil {
			return
		}
		at := noteAttempt(dst, candidate.kind)
		key := dst.String()
		dialedMu.Lock()
		if raceOver || dialed[key] {
			dialedMu.Unlock()
			return
		}
		dialed[key] = true
		dialWg.Add(1)
		dialedMu.Unlock()

		go func(target *net.UDPAddr) {
			defer dialWg.Done()
			if candidate.stack.retiring.Load() {
				finishAttempt(at, nil, net.ErrClosed)
				resCh <- dialResult{err: net.ErrClosed}
				return
			}
			tlsCfg := proto.ClientTLSConfig(a.cert, peerCert)
			tlsCfg.NextProtos = []string{punchSelectALPN, proto.ALPNProtocol}
			conn, err := candidate.stack.tr.Dial(ctx, target, tlsCfg, defaultPeerQUICConfig())
			finishAttempt(at, conn, err)
			resCh <- dialResult{conn: conn, stack: candidate.stack, attempt: at, err: err}
		}(dst)
	}

	launchCandidate := func(candidate punchCandidate) {
		if candidate.stack == nil || candidate.addr == nil {
			return
		}
		go func() {
			for i := 0; i < punchBurstCount; i++ {
				select {
				case <-ctx.Done():
					return
				default:
					if candidate.stack.retiring.Load() {
						return
					}
					_, _ = candidate.stack.muxConn.WriteUDP(pkt, candidate.addr)
					time.Sleep(punchBurstInterval)
				}
			}
		}()
		startDial(candidate, candidate.addr)
	}

	// Candidates are sorted by policy priority. Candidates in one tier race
	// together, while lower tiers get a small head start window for LAN paths.
	launchCandidate(candidates[0])
	delay := time.Duration(0)
	for i := 1; i < len(candidates); i++ {
		candidate := candidates[i]
		if candidate.priority < candidates[i-1].priority {
			delay += 50 * time.Millisecond
		}
		candidateDelay := delay
		go func() {
			t := time.NewTimer(candidateDelay)
			defer t.Stop()
			select {
			case <-t.C:
				launchCandidate(candidate)
			case <-ctx.Done():
			}
		}()
	}

	go func() {
		seen := make(map[string]bool)
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-punchCh:
				if ev.Addr == nil {
					continue
				}
				k := ev.Addr.String()
				if seen[k] {
					continue
				}
				seen[k] = true
				log.Printf("[p2p] 收到 %s 打洞包 <- %s", peerName, k)
				stack := a.stackForAddr(ev.Addr)
				if stack == nil {
					continue
				}
				if !candidateAddrSet(candidates, ev.Addr) {
					go func(dst *net.UDPAddr) {
						for i := 0; i < punchCandidateBursts; i++ {
							select {
							case <-ctx.Done():
								return
							default:
								if stack.retiring.Load() {
									return
								}
								_, _ = stack.muxConn.WriteUDP(pkt, dst)
								time.Sleep(punchEchoInterval)
							}
						}
					}(ev.Addr)
					startDial(punchCandidate{stack: stack, addr: ev.Addr, label: "learned", kind: "learned"}, ev.Addr)
				}
			}
		}
	}()

	decideRace := func() {
		dialedMu.Lock()
		raceOver = true
		dialedMu.Unlock()
	}

	// drainLateResults consumes results until every dial has reported, so no
	// goroutine is left blocked on a full channel, and closes any connection
	// that lost the race.
	drainLateResults := func() {
		done := make(chan struct{})
		go func() {
			dialWg.Wait()
			close(done)
		}()
		for {
			select {
			case extra := <-resCh:
				if extra.conn != nil {
					_ = extra.conn.CloseWithError(0, "duplicate")
				}
			case <-done:
				for {
					select {
					case extra := <-resCh:
						if extra.conn != nil {
							_ = extra.conn.CloseWithError(0, "duplicate")
						}
					default:
						return
					}
				}
			}
		}
	}

	var lastErr error
	for {
		select {
		case res := <-resCh:
			if res.err == nil && res.conn != nil {
				if res.conn.ConnectionState().TLS.NegotiatedProtocol == punchSelectALPN {
					if err := a.confirmQUICCandidate(ctx, res.conn); err != nil {
						finishAttempt(res.attempt, nil, err)
						_ = res.conn.CloseWithError(0, "candidate confirmation failed")
						lastErr = err
						continue
					}
				}
				decideRace()
				cancel()
				go drainLateResults()
				return res.conn, res.stack, snapshotAttempts(), nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			decideRace()
			// Let in-flight dials report so their outcome is not lost.
			settled := make(chan struct{})
			go func() {
				drainLateResults()
				close(settled)
			}()
			select {
			case <-settled:
			case <-time.After(150 * time.Millisecond):
			}
			return nil, nil, snapshotAttempts(), lastErr
		}
	}
}

func randomHex16() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func waitForTunnelReady(ws *websocket.Conn, timeout time.Duration) error {
	_ = ws.SetReadDeadline(time.Now().Add(timeout))
	for {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			return err
		}
		if mt == websocket.TextMessage && string(data) == proto.TunnelReady {
			_ = ws.SetReadDeadline(time.Time{})
			return nil
		}
	}
}

func (a *peerApp) ensureRelay(ctx context.Context, peerID string) (*yamux.Session, error) {
	a.meshMu.RLock()
	pl := a.peers[peerID]
	roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
	if pl == nil {
		a.meshMu.RUnlock()
		return nil, fmt.Errorf("目标设备 %s 不存在", peerID)
	}
	peerName := pl.info.Name
	a.meshMu.RUnlock()
	if discSelf || discPeer {
		return nil, fmt.Errorf("与 %s 的连接已关闭", peerName)
	}
	if !roleOK {
		return nil, fmt.Errorf("与 %s 的角色配置不允许互联", peerName)
	}
	if sess := pl.getRelay(); sess != nil {
		return sess, nil
	}

	pl.relayOpMu.Lock()
	defer pl.relayOpMu.Unlock()
	if sess := pl.getRelay(); sess != nil {
		return sess, nil
	}

	sid := randomHex16()
	hdr := http.Header{"Authorization": []string{"Bearer " + a.cfg.DeviceToken}}
	u := a.wsBaseURL + "/api/mesh/relay?sid=" + url.QueryEscape(sid) + "&target=" + url.QueryEscape(peerID)
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ws, _, err := websocket.DefaultDialer.DialContext(dialCtx, u, hdr)
	if err != nil {
		return nil, fmt.Errorf("dial relay ws: %w", err)
	}
	if err := waitForTunnelReady(ws, 12*time.Second); err != nil {
		_ = ws.Close()
		return nil, fmt.Errorf("wait relay ready: %w", err)
	}

	ycfg := yamux.DefaultConfig()
	ycfg.KeepAliveInterval = 20 * time.Second
	sess, err := yamux.Client(proto.NewWSConn(ws), ycfg)
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	pl.setRelay(sess, ws)
	log.Printf("[relay] 与 %s 的 443 WSS 中转通道已就绪", peerName)
	a.triggerStatusReport()
	go a.serveYamuxStreams(peerID, sess)
	return sess, nil
}

func (a *peerApp) handleRelayAccept(ctx context.Context, msg proto.MeshMsg) {
	if msg.FromDeviceID == "" || msg.SessionID == "" {
		return
	}
	if !a.canLinkPeer(msg.FromDeviceID) {
		return
	}
	a.meshMu.RLock()
	pl := a.peers[msg.FromDeviceID]
	if pl == nil {
		a.meshMu.RUnlock()
		return
	}
	peerName := pl.info.Name
	a.meshMu.RUnlock()

	hdr := http.Header{"Authorization": []string{"Bearer " + a.cfg.DeviceToken}}
	u := a.wsBaseURL + "/api/mesh/relay?sid=" + url.QueryEscape(msg.SessionID)
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ws, _, err := websocket.DefaultDialer.DialContext(dialCtx, u, hdr)
	if err != nil {
		log.Printf("[relay] 接入 %s 中转通道失败: %v", peerName, err)
		return
	}
	if err := waitForTunnelReady(ws, 12*time.Second); err != nil {
		_ = ws.Close()
		return
	}

	ycfg := yamux.DefaultConfig()
	ycfg.KeepAliveInterval = 20 * time.Second
	sess, err := yamux.Server(proto.NewWSConn(ws), ycfg)
	if err != nil {
		_ = ws.Close()
		return
	}
	pl.setRelay(sess, ws)
	log.Printf("[relay] 已接受 %s 的 443 WSS 中转通道", peerName)
	a.triggerStatusReport()
	go a.serveYamuxStreams(msg.FromDeviceID, sess)
}

func (a *peerApp) openStreamToPeer(peerID, serviceName string) (io.ReadWriteCloser, string, error) {
	a.meshMu.RLock()
	pl := a.peers[peerID]
	selfRole := proto.NormalizeDeviceRole(a.selfRole)
	roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
	var peerRole string
	if pl != nil {
		pl.mu.Lock()
		peerRole = proto.NormalizeDeviceRole(pl.info.Role)
		pl.mu.Unlock()
	}
	localV4Ready := a.stunDone && (a.localUDP != "" || candidatesHaveNetwork(a.localCandidates, "udp4"))
	localV6Ready := a.stunDone && (a.localUDP6 != "" || candidatesHaveNetwork(a.localCandidates, "udp6"))
	a.meshMu.RUnlock()
	if pl == nil {
		return nil, "", fmt.Errorf("目标设备不存在或未在线")
	}
	if discSelf || discPeer {
		return nil, "", fmt.Errorf("与目标设备的连接已手动关闭")
	}
	if !roleOK {
		return nil, "", fmt.Errorf("两端设备角色不允许互联")
	}
	if serviceName != proto.ServiceBuiltinPing && serviceName != proto.ServiceBuiltinSpeed && !proto.CanDeviceAccess(selfRole, peerRole) {
		return nil, "", fmt.Errorf("当前设备角色不允许访问目标设备的服务")
	}

	if qc := pl.getQUIC(); qc != nil {
		if _, err := a.probeQUICOnce(context.Background(), qc, 2*time.Second); err == nil {
			sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			st, err := qc.OpenStreamSync(sctx)
			cancel()
			if err == nil {
				_ = st.SetDeadline(time.Now().Add(3 * time.Second))
				if err := proto.WriteStreamHeader(st, a.getAccountKey(), serviceName); err == nil {
					_ = st.SetDeadline(time.Time{})
					return st, "P2P 直连", nil
				}
				_ = st.Close()
			}
		}
		pl.clearQUIC(qc, "open stream failed")
	}

	// Try P2P synchronously only if NOT currently in backoff
	pl.mu.Lock()
	canPunch := pl.info.Online && pl.info.CertSHA256 != "" &&
		((localV4Ready && peerHasCandidate(pl.info, "udp4")) ||
			(localV6Ready && peerHasCandidate(pl.info, "udp6")))
	inBackoff := pl.failCount > 0
	due := pl.nextAttempt.IsZero() || !time.Now().Before(pl.nextAttempt)
	pl.mu.Unlock()

	if canPunch && !inBackoff && due {
		waitCh := pl.waitQUICChan()
		a.requestPunch(peerID, false)
		select {
		case <-waitCh:
		case <-time.After(a.opts.punchTimeout + 400*time.Millisecond):
		}
		if qc := pl.getQUIC(); qc != nil {
			if _, err := a.probeQUICOnce(context.Background(), qc, 2*time.Second); err == nil {
				sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				st, err := qc.OpenStreamSync(sctx)
				cancel()
				if err == nil {
					_ = st.SetDeadline(time.Now().Add(3 * time.Second))
					if err := proto.WriteStreamHeader(st, a.getAccountKey(), serviceName); err == nil {
						_ = st.SetDeadline(time.Time{})
						return st, "P2P 直连", nil
					}
					_ = st.Close()
				}
			}
			pl.clearQUIC(qc, "open stream failed")
		}
	} else if canPunch && inBackoff && due {
		a.requestPunch(peerID, false)
	}

	sess := pl.getRelay()
	if sess == nil {
		var err error
		sess, err = a.ensureRelay(context.Background(), peerID)
		if err != nil {
			return nil, "", fmt.Errorf("P2P 未通且 443 WSS 中转建立失败: %w", err)
		}
	}
	st, err := sess.OpenStream()
	if err != nil {
		pl.clearRelay(sess)
		sess2, err2 := a.ensureRelay(context.Background(), peerID)
		if err2 != nil {
			return nil, "", err
		}
		st, err = sess2.OpenStream()
		if err != nil {
			return nil, "", err
		}
	}
	if err := proto.WriteStreamHeader(st, a.getAccountKey(), serviceName); err != nil {
		_ = st.Close()
		return nil, "", err
	}
	return st, "443 WSS 中转", nil
}

func (a *peerApp) reconcileListeners() {
	autoPortMu.Lock()
	defer autoPortMu.Unlock()

	a.meshMu.RLock()
	autoMap := a.autoMap
	selfRole := proto.NormalizeDeviceRole(a.selfRole)
	rules := append([]proto.ForwardRuleDTO(nil), a.rules...)
	peersCopy := make([]proto.PeerInfo, 0, len(a.peers))
	peerByID := make(map[string]proto.PeerInfo, len(a.peers))
	accessiblePeers := make(map[string]bool, len(a.peers))
	for _, pl := range a.peers {
		roleOK, discSelf, discPeer := a.peerPolicyLocked(pl)
		pl.mu.Lock()
		pi := pl.info
		pl.mu.Unlock()
		pi.Role = proto.NormalizeDeviceRole(pi.Role)
		peersCopy = append(peersCopy, pi)
		peerByID[pi.ID] = pi
		accessiblePeers[pi.ID] = roleOK && !discSelf && !discPeer && proto.CanDeviceAccess(selfRole, pi.Role)
	}
	a.meshMu.RUnlock()

	sort.Slice(peersCopy, func(i, j int) bool { return peersCopy[i].ID < peersCopy[j].ID })

	desired := make(map[string]desiredForward)
	covered := make(map[string]bool) // "peerID/service"

	if proto.RoleCanConnect(selfRole) {
		// 1. Explicit Web UI rules for this device
		for _, r := range rules {
			if !r.Enabled || r.SourceDeviceID != a.cfg.DeviceID {
				continue
			}
			tgt, ok := peerByID[r.TargetDeviceID]
			if !ok || !accessiblePeers[r.TargetDeviceID] {
				continue
			}
			desired[r.LocalAddr] = desiredForward{
				LocalAddr:        r.LocalAddr,
				TargetDeviceID:   r.TargetDeviceID,
				TargetDeviceName: tgt.Name,
				ServiceName:      r.ServiceName,
				Auto:             false,
				RuleID:           r.ID,
			}
			covered[r.TargetDeviceID+"/"+r.ServiceName] = true
		}

		// 2. Local config explicit maps
		for _, m := range a.cfg.Maps {
			if _, exists := desired[m.LocalAddr]; exists {
				continue
			}
			var matched *proto.PeerInfo
			for i := range peersCopy {
				if peersCopy[i].ID == m.TargetPeer || strings.EqualFold(peersCopy[i].Name, m.TargetPeer) {
					matched = &peersCopy[i]
					break
				}
			}
			if matched == nil || !accessiblePeers[matched.ID] {
				continue
			}
			desired[m.LocalAddr] = desiredForward{
				LocalAddr:        m.LocalAddr,
				TargetDeviceID:   matched.ID,
				TargetDeviceName: matched.Name,
				ServiceName:      m.Service,
				Auto:             false,
			}
			covered[matched.ID+"/"+m.Service] = true
		}
	}

	// 3. Auto-map online remote peers' exposed services
	a.listenMu.Lock()
	defer a.listenMu.Unlock()
	autoPortChanged := false
	newAutoSpecs := make(map[string]desiredForward)

	if autoMap && proto.RoleCanConnect(selfRole) {
		for _, p := range peersCopy {
			if !p.Online || len(p.Exposed) == 0 || !accessiblePeers[p.ID] {
				continue
			}
			svcs := append([]proto.ExposedService(nil), p.Exposed...)
			sort.Slice(svcs, func(i, j int) bool { return svcs[i].Name < svcs[j].Name })
			for _, s := range svcs {
				key := p.ID + "/" + s.Name
				if covered[key] {
					continue
				}
				var chosen string
				if prev, ok := a.autoPortCache[key]; ok {
					if a.autoPortAvailableLocked(prev, key, desired) {
						chosen = prev
					}
				}
				if chosen == "" {
					chosen = a.pickAutoAddrLocked(s.Name, desired)
				}
				if chosen != "" {
					if a.autoPortCache[key] != chosen {
						autoPortChanged = true
					}
					a.autoPortCache[key] = chosen
					spec := desiredForward{
						LocalAddr:        chosen,
						TargetDeviceID:   p.ID,
						TargetDeviceName: p.Name,
						ServiceName:      s.Name,
						Auto:             true,
					}
					desired[chosen] = spec
					newAutoSpecs[key] = spec
					covered[key] = true
				}
			}
		}
	}

	// Close listeners no longer desired or whose target changed
	for addr, h := range a.listeners {
		want, ok := desired[addr]
		if !ok || h.spec != want {
			_ = h.ln.Close()
			delete(a.listeners, addr)
			log.Printf("[map] 停止映射 %s", addr)
		}
	}

	// Start newly desired listeners
	for addr, spec := range desired {
		if _, ok := a.listeners[addr]; ok {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("[map] 监听 %s 失败: %v", addr, err)
			continue
		}
		h := &activeListenerHandle{spec: spec, ln: ln}
		a.listeners[addr] = h
		tag := "规则"
		if spec.Auto {
			tag = "自动映射"
		}
		log.Printf("[map] 本地入口就绪(%s): %s -> %s / %s", tag, addr, spec.TargetDeviceName, spec.ServiceName)
		go a.acceptLocalLoop(ln, spec)
	}
	if autoPortChanged {
		for key, spec := range newAutoSpecs {
			addr := a.autoPortCache[key]
			h, ok := a.listeners[addr]
			if ok && h.spec == spec {
				a.persistAutoPortCacheLocked()
				break
			}
		}
	}
}

func (a *peerApp) autoPortAvailableLocked(addr, key string, desired map[string]desiredForward) bool {
	if _, taken := desired[addr]; taken || !isValidAutoPortAddr(addr) {
		return false
	}
	if h, active := a.listeners[addr]; active {
		return h.spec.Auto && autoPortKey(h.spec) == key
	}
	probe, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = probe.Close()
	return true
}

func autoPortKey(spec desiredForward) string {
	return spec.TargetDeviceID + "/" + spec.ServiceName
}

func (a *peerApp) persistAutoPortCacheLocked() {
	if a.opts.configPath == "" {
		return
	}
	autoPorts := make(map[string]string, len(a.autoPortCache))
	for key, addr := range a.autoPortCache {
		autoPorts[key] = addr
	}
	a.cfgMu.Lock()
	a.cfg.AutoPorts = autoPorts
	cfgCopy := *a.cfg
	cfgCopy.AutoPorts = autoPorts
	configPath := a.opts.configPath
	a.cfgMu.Unlock()
	if err := SaveConfig(configPath, &cfgCopy); err != nil {
		log.Printf("[map] 保存自动映射端口失败: %v", err)
	}
}

func (a *peerApp) pickAutoAddrLocked(serviceName string, desired map[string]desiredForward) string {
	base := 20000
	low := strings.ToLower(serviceName)
	switch {
	case strings.Contains(low, "ssh"):
		base = 2222
	case strings.Contains(low, "rdp"):
		base = 13389
	}
	for offset := 0; offset < 200; offset++ {
		addr := fmt.Sprintf("127.0.0.1:%d", base+offset)
		if _, taken := desired[addr]; taken {
			continue
		}
		if _, active := a.listeners[addr]; active {
			continue
		}
		probe, err := net.Listen("tcp", addr)
		if err == nil {
			_ = probe.Close()
			return addr
		}
	}
	return ""
}

func (a *peerApp) acceptLocalLoop(ln net.Listener, spec desiredForward) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			st, mode, err := a.openStreamToPeer(spec.TargetDeviceID, spec.ServiceName)
			if err != nil {
				log.Printf("[conn] 访问 %s/%s 失败: %v", spec.TargetDeviceName, spec.ServiceName, err)
				_ = c.Close()
				return
			}
			log.Printf("[conn] %s -> %s/%s [%s]", spec.LocalAddr, spec.TargetDeviceName, spec.ServiceName, mode)
			proto.PipeBoth(c, st)
		}(conn)
	}
}
