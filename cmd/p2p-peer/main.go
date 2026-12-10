package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

type peerOptions struct {
	stuns        []string
	punchTimeout time.Duration
	disableUDP   bool
	configPath   string
}

type peerLink struct {
	mu          sync.Mutex
	info        proto.PeerInfo
	quicConn    quic.Connection
	quicRTTMs   int
	quicRemote  string
	relaySess   *yamux.Session
	relayWS     *websocket.Conn
	relayRTTMs  int
	failCount   int
	nextAttempt time.Time
	punching    bool
	quicNotify  chan struct{}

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
			pl.quicRTTMs = 0
			pl.quicRemote = ""
		default:
			return pl.quicConn
		}
	}
	return nil
}

func (pl *peerLink) setQUIC(qc quic.Connection, rttMs int, remote string) {
	pl.mu.Lock()
	old := pl.quicConn
	pl.quicConn = qc
	pl.quicRTTMs = rttMs
	pl.quicRemote = remote
	pl.failCount = 0
	pl.nextAttempt = time.Time{}
	close(pl.quicNotify)
	pl.quicNotify = make(chan struct{})
	pl.mu.Unlock()
	if old != nil && old != qc {
		_ = old.CloseWithError(0, "replaced")
	}
}

func (pl *peerLink) clearQUIC(match quic.Connection, reason string) {
	pl.mu.Lock()
	var old quic.Connection
	if pl.quicConn != nil && (match == nil || pl.quicConn == match) {
		old = pl.quicConn
		pl.quicConn = nil
		pl.quicRTTMs = 0
		pl.quicRemote = ""
	}
	pl.mu.Unlock()
	if old != nil {
		_ = old.CloseWithError(0, reason)
	}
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
	}
	return pl.relaySess
}

func (pl *peerLink) setRelay(sess *yamux.Session, ws *websocket.Conn) {
	pl.mu.Lock()
	oldSess := pl.relaySess
	oldWS := pl.relayWS
	pl.relaySess = sess
	pl.relayWS = ws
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
		return changed
	}
	changed := pl.relayRTTMs != ms
	pl.relayRTTMs = ms
	return changed
}

func (pl *peerLink) recordPunchFailure() time.Duration {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	pl.failCount++
	var d time.Duration
	switch pl.failCount {
	case 1:
		d = 15 * time.Second
	case 2:
		d = 30 * time.Second
	case 3:
		d = 60 * time.Second
	default:
		d = 120 * time.Second
	}
	pl.nextAttempt = time.Now().Add(d)
	return d
}

func (pl *peerLink) resetBackoff() {
	pl.mu.Lock()
	pl.failCount = 0
	pl.nextAttempt = time.Time{}
	pl.mu.Unlock()
}

func (pl *peerLink) statusSnapshot() proto.LinkStatus {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	mode := "idle"
	rtt := 0
	rem := ""
	if pl.quicConn != nil {
		select {
		case <-pl.quicConn.Context().Done():
			pl.quicConn = nil
		default:
			mode = "p2p"
			rtt = pl.quicRTTMs
			rem = pl.quicRemote
		}
	}
	if mode == "idle" && pl.relaySess != nil && !pl.relaySess.IsClosed() {
		mode = "relay"
		rtt = pl.relayRTTMs
	} else if mode == "idle" && pl.punching {
		mode = "connecting"
	}
	return proto.LinkStatus{
		PeerID:    pl.info.ID,
		Mode:      mode,
		RTTMs:     rtt,
		RemoteUDP: rem,
		UpdatedAt: time.Now().Unix(),
	}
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

type peerApp struct {
	cfg        *PeerConfig
	opts       peerOptions
	wsBaseURL  string
	exposedMap map[string]string // serviceName -> target, plus target -> target

	cert    tls.Certificate
	certHex string

	rawUDP  *net.UDPConn
	muxConn *proto.MuxPacketConn
	tr      *quic.Transport
	ql      *quic.Listener

	ctrlMu sync.Mutex
	ctrlWS *websocket.Conn

	meshMu     sync.RWMutex
	selfName   string
	autoMap    bool
	accountKey string
	stunDone   bool
	localUDP   string
	natType    string
	peers      map[string]*peerLink
	certToPeer map[string]string
	rules      []proto.ForwardRuleDTO

	listenMu      sync.Mutex
	listeners     map[string]*activeListenerHandle // localAddr -> handle
	autoPortCache map[string]string                // "peerID/service" -> localAddr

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
	httpBase := normalizeServerHTTP(cfg.Server)
	wsBase := httpToWS(httpBase)

	cert, certHex, err := proto.GenerateSelfSignedCert()
	if err != nil {
		return nil, fmt.Errorf("generate cert: %w", err)
	}

	expMap := make(map[string]string)
	for _, s := range cfg.Expose {
		expMap[s.Name] = s.Target
		expMap[s.Target] = s.Target
	}

	app := &peerApp{
		cfg:           cfg,
		opts:          opts,
		wsBaseURL:     wsBase,
		exposedMap:    expMap,
		cert:          cert,
		certHex:       certHex,
		selfName:      cfg.DeviceName,
		autoMap:       cfg.AutoMap,
		accountKey:    cfg.AccountKey,
		peers:         make(map[string]*peerLink),
		certToPeer:    make(map[string]string),
		listeners:     make(map[string]*activeListenerHandle),
		autoPortCache: make(map[string]string),
		punchChans:    make(map[string]chan proto.PunchEvent),
		statusWake:    make(chan struct{}, 4),
		revokedCh:     make(chan string, 1),
		closedCh:      make(chan struct{}),
	}

	if !opts.disableUDP {
		rawUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, fmt.Errorf("listen udp: %w", err)
		}
		muxConn := proto.NewMuxPacketConn(rawUDP, cfg.AccountKey)
		tr := &quic.Transport{Conn: muxConn}
		tlsCfg := proto.ServerTLSConfigMulti(cert, app.isAllowedPeerCert)
		quicCfg := &quic.Config{
			KeepAlivePeriod: 10 * time.Second,
			MaxIdleTimeout:  30 * time.Second,
		}
		ql, err := tr.Listen(tlsCfg, quicCfg)
		if err != nil {
			_ = tr.Close()
			_ = muxConn.Close()
			return nil, fmt.Errorf("quic listen: %w", err)
		}
		app.rawUDP = rawUDP
		app.muxConn = muxConn
		app.tr = tr
		app.ql = ql
	}
	return app, nil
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

		if a.ql != nil {
			_ = a.ql.Close()
		}
		if a.tr != nil {
			_ = a.tr.Close()
		}
		if a.muxConn != nil {
			_ = a.muxConn.Close()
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
	if a.ql != nil {
		go a.acceptQUIC(ctx)
		go a.dispatchPunchEvents(ctx)
	}
	go a.statusReportLoop(ctx)

	return a.runControlLoop(ctx)
}

func (a *peerApp) dispatchPunchEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.closedCh:
			return
		case ev, ok := <-a.muxConn.PunchEvents():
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

func (a *peerApp) registerPunchChan(nonce string) (chan proto.PunchEvent, func()) {
	ch := make(chan proto.PunchEvent, 16)
	a.muxConn.AddPunchNonce(nonce, 90*time.Second)
	a.punchMu.Lock()
	a.punchChans[nonce] = ch
	a.punchMu.Unlock()
	return ch, func() {
		a.punchMu.Lock()
		if a.punchChans[nonce] == ch {
			delete(a.punchChans, nonce)
		}
		a.punchMu.Unlock()
		a.muxConn.RemovePunchNonce(nonce)
	}
}

func (a *peerApp) acceptQUIC(ctx context.Context) {
	for {
		conn, err := a.ql.Accept(ctx)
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
		a.meshMu.RLock()
		pl := a.peers[peerID]
		a.meshMu.RUnlock()
		if pl == nil {
			_ = conn.CloseWithError(0, "peer not in mesh")
			continue
		}
		log.Printf("[p2p] 收到对端直连(mTLS已验): %s <- %s", pl.info.Name, conn.RemoteAddr())
		pl.setQUIC(conn, 0, conn.RemoteAddr().String())
		a.triggerStatusReport()
		go a.serveQUICStreams(ctx, peerID, conn)
	}
}

func (a *peerApp) serveQUICStreams(ctx context.Context, peerID string, conn quic.Connection) {
	for {
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			a.meshMu.RLock()
			pl := a.peers[peerID]
			a.meshMu.RUnlock()
			if pl != nil {
				pl.clearQUIC(conn, "closed")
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
	if svcOrTarget == proto.ServiceBuiltinPing {
		proto.ServePingStream(rwc)
		return
	}
	if svcOrTarget == proto.ServiceBuiltinSpeed {
		log.Printf("[%s] 接受来自 %s 的实时链路测速请求", mode, peerID)
		proto.ServeSpeedStream(rwc)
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
		if !pl.info.Online {
			continue
		}
		st := pl.statusSnapshot()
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
			Type:       "hello",
			OS:         runtime.GOOS,
			Arch:       runtime.GOARCH,
			CertSHA256: a.certHex,
			Exposed:    a.cfg.Expose,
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
				a.handleRepunchRequest()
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
	if a.opts.disableUDP || a.muxConn == nil {
		a.meshMu.Lock()
		a.stunDone = true
		a.localUDP = ""
		a.natType = "UDP已禁用"
		a.meshMu.Unlock()
		_ = a.sendControl(proto.MeshMsg{
			Type:       "stun_update",
			NATType:    "UDP已禁用",
			CertSHA256: a.certHex,
		})
		return
	}

	lastMapped := ""
	first := true
	report := func() {
		var (
			mapped  string
			summary string
			err     error
		)
		if first {
			mapped, summary, err = a.muxConn.ProbeNATMapping(a.opts.stuns, 2500*time.Millisecond)
		} else {
			mapped, err = a.muxConn.DiscoverPublicUDP(a.opts.stuns, 2500*time.Millisecond)
		}
		if err != nil {
			a.meshMu.Lock()
			a.stunDone = true
			a.localUDP = ""
			a.natType = "UDP受限"
			a.meshMu.Unlock()
			if first || lastMapped != "" {
				log.Printf("[stun] 探测失败(将自动走 443 WSS 中转): %v", err)
				lastMapped = ""
				first = false
				_ = a.sendControl(proto.MeshMsg{Type: "stun_update", NATType: "UDP受限", CertSHA256: a.certHex})
			}
			return
		}
		changed := first || mapped != lastMapped
		a.meshMu.Lock()
		a.stunDone = true
		a.localUDP = mapped
		if first && summary != "" {
			a.natType = summary
		}
		nat := a.natType
		a.meshMu.Unlock()

		if first {
			log.Printf("[stun] 本地公网 UDP: %s [%s]", mapped, summary)
		} else if mapped != lastMapped {
			log.Printf("[stun] 本地公网 UDP 变更: %s -> %s", lastMapped, mapped)
		}
		if changed {
			lastMapped = mapped
			first = false
			_ = a.sendControl(proto.MeshMsg{
				Type:       "stun_update",
				UDPAddr:    mapped,
				NATType:    nat,
				CertSHA256: a.certHex,
			})
			a.triggerInitialPunches()
		}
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
		if a.cfg.DeviceID < id {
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
			pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			st, err := qc.OpenStreamSync(pctx)
			cancel()
			if err == nil {
				_ = st.SetDeadline(time.Now().Add(3 * time.Second))
				if err := proto.WriteStreamHeader(st, a.getAccountKey(), proto.ServiceBuiltinPing); err == nil {
					if d, err := proto.MeasureStreamPing(st); err == nil {
						ms := int(math.Round(float64(d.Microseconds()) / 1000.0))
						if pl.setLiveRTT("p2p", ms) {
							anyChanged = true
						}
					}
				} else {
					_ = st.Close()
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
	if msg.SelfName != "" {
		a.selfName = msg.SelfName
	}
	a.autoMap = msg.AutoMap
	if msg.AccountKey != "" {
		a.accountKey = msg.AccountKey
	}
	a.rules = msg.Rules

	newCertMap := make(map[string]string)
	seenPeers := make(map[string]bool)

	for _, p := range msg.Peers {
		if p.ID == a.cfg.DeviceID {
			continue
		}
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
			pl.info = p
			restarted := prevOnline && p.Online && prevCert != "" && p.CertSHA256 != "" && prevCert != p.CertSHA256
			wentOffline := prevOnline && !p.Online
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
			} else if !prevOnline && p.Online {
				log.Printf("[mesh] 发现同账号在线设备: %s (%s/%s) udp=%s", p.Name, p.OS, p.Arch, p.UDPAddr)
				pl.resetBackoff()
			}
		}

		if p.Online && a.cfg.DeviceID < p.ID {
			if a.stunDone && a.localUDP != "" && p.UDPAddr != "" && p.CertSHA256 != "" && pl.getQUIC() == nil {
				pl.mu.Lock()
				due := !pl.punching && (pl.nextAttempt.IsZero() || !time.Now().Before(pl.nextAttempt))
				pl.mu.Unlock()
				if due {
					toPunch = append(toPunch, p.ID)
				}
			} else if (a.opts.disableUDP || (a.stunDone && (a.localUDP == "" || p.UDPAddr == ""))) && pl.getRelay() == nil {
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
		_ = a.sendControl(proto.MeshMsg{Type: "punch_req", TargetDeviceID: peerID})
	}
	for _, peerID := range toWarmRelay {
		go func(pid string) {
			_, _ = a.ensureRelay(ctx, pid)
		}(peerID)
	}
	a.triggerStatusReport()
}

func (a *peerApp) triggerInitialPunches() {
	a.meshMu.RLock()
	var targets []string
	for id, pl := range a.peers {
		pl.mu.Lock()
		ok := pl.info.Online && pl.info.UDPAddr != "" && pl.info.CertSHA256 != "" && !pl.punching
		pl.mu.Unlock()
		if ok && a.cfg.DeviceID < id && pl.getQUIC() == nil {
			targets = append(targets, id)
		}
	}
	a.meshMu.RUnlock()
	for _, pid := range targets {
		_ = a.sendControl(proto.MeshMsg{Type: "punch_req", TargetDeviceID: pid})
	}
}

func (a *peerApp) handleRepunchRequest() {
	log.Printf("[p2p] 收到控制台指令：重置退避并重新发起 P2P 打洞")
	a.meshMu.RLock()
	var targets []string
	for id, pl := range a.peers {
		pl.resetBackoff()
		pl.mu.Lock()
		online := pl.info.Online
		pl.mu.Unlock()
		if online && pl.getQUIC() == nil {
			targets = append(targets, id)
		}
	}
	a.meshMu.RUnlock()
	for _, pid := range targets {
		_ = a.sendControl(proto.MeshMsg{Type: "punch_req", TargetDeviceID: pid})
	}
}

func (a *peerApp) maintainLinks(ctx context.Context) {
	a.meshMu.RLock()
	localReady := a.stunDone && a.localUDP != ""
	var toPunch []string
	var toRelay []string
	for id, pl := range a.peers {
		if a.cfg.DeviceID >= id {
			continue
		}
		pl.mu.Lock()
		online := pl.info.Online
		udpReady := pl.info.UDPAddr != "" && pl.info.CertSHA256 != ""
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
		_ = a.sendControl(proto.MeshMsg{Type: "punch_req", TargetDeviceID: pid})
	}
	for _, pid := range toRelay {
		go func(id string) {
			_, _ = a.ensureRelay(ctx, id)
		}(pid)
	}
}

func (a *peerApp) handlePunchGo(ctx context.Context, msg proto.MeshMsg) {
	if a.opts.disableUDP || a.muxConn == nil || msg.PeerDeviceID == "" || msg.Nonce == "" {
		return
	}
	a.meshMu.RLock()
	pl := a.peers[msg.PeerDeviceID]
	a.meshMu.RUnlock()
	if pl == nil {
		return
	}
	if pl.getQUIC() != nil {
		return
	}

	punchCh, cleanup := a.registerPunchChan(msg.Nonce)
	defer cleanup()

	pkt := proto.MakePunchPacket(a.getAccountKey(), msg.Nonce)
	var raddr *net.UDPAddr
	if msg.PeerUDPAddr != "" {
		raddr, _ = net.ResolveUDPAddr("udp4", msg.PeerUDPAddr)
	}

	isInitiator := msg.InitiatorID == a.cfg.DeviceID
	if !isInitiator {
		// Responder: send punch burst and echo back to any learned real source addr
		if raddr != nil {
			log.Printf("[punch] 向 %s (%s) 发送打洞包", pl.info.Name, raddr)
			go func() {
				for i := 0; i < 24; i++ {
					_, _ = a.muxConn.WriteUDP(pkt, raddr)
					time.Sleep(50 * time.Millisecond)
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
				log.Printf("[punch] 收到 %s 打洞包 <- %s (上报=%s)", pl.info.Name, k, msg.PeerUDPAddr)
				if raddr == nil || k != raddr.String() {
					go func(dst *net.UDPAddr) {
						for i := 0; i < 8; i++ {
							_, _ = a.muxConn.WriteUDP(pkt, dst)
							time.Sleep(35 * time.Millisecond)
						}
					}(ev.Addr)
				}
			case <-timer.C:
				return
			case <-ctx.Done():
				return
			}
		}
	}

	// Initiator: serialize punch per peer and race reported UDP + learned real UDP
	pl.mu.Lock()
	if pl.punching {
		pl.mu.Unlock()
		return
	}
	pl.punching = true
	pl.mu.Unlock()
	a.triggerStatusReport()

	defer func() {
		pl.mu.Lock()
		pl.punching = false
		pl.mu.Unlock()
		a.triggerStatusReport()
	}()

	if raddr == nil || msg.PeerCert == "" {
		pl.recordPunchFailure()
		_, _ = a.ensureRelay(ctx, msg.PeerDeviceID)
		return
	}

	start := time.Now()
	log.Printf("[p2p] 开始向 %s (%s) 打洞直连 (超时 %s)", pl.info.Name, raddr, a.opts.punchTimeout)
	qc, connectedAddr, err := a.dialWithPunch(ctx, pl.info.Name, raddr, msg.Nonce, msg.PeerCert, punchCh)
	if err != nil {
		d := pl.recordPunchFailure()
		log.Printf("[p2p] 与 %s P2P 打洞超时 (%v)，自动预热 443 WSS 中转 (%s 后后台重试)", pl.info.Name, err, d)
		_, _ = a.ensureRelay(ctx, msg.PeerDeviceID)
		return
	}

	rttMs := int(time.Since(start).Milliseconds())
	if rttMs < 1 {
		rttMs = 1
	}
	log.Printf("[p2p] 与 %s P2P 直连建立成功(mTLS已验) -> %s (握手 %dms)", pl.info.Name, connectedAddr, rttMs)
	pl.setQUIC(qc, rttMs, connectedAddr.String())
	go a.serveQUICStreams(ctx, msg.PeerDeviceID, qc)
}

func (a *peerApp) dialWithPunch(parentCtx context.Context, peerName string, raddr *net.UDPAddr, nonce, peerCert string, punchCh <-chan proto.PunchEvent) (quic.Connection, *net.UDPAddr, error) {
	ctx, cancel := context.WithTimeout(parentCtx, a.opts.punchTimeout)
	defer cancel()

	pkt := proto.MakePunchPacket(a.getAccountKey(), nonce)
	go func() {
		for i := 0; i < 24; i++ {
			select {
			case <-ctx.Done():
				return
			default:
				_, _ = a.muxConn.WriteUDP(pkt, raddr)
				time.Sleep(50 * time.Millisecond)
			}
		}
	}()

	type dialResult struct {
		conn quic.Connection
		addr *net.UDPAddr
		err  error
	}
	resCh := make(chan dialResult, 8)
	dialed := make(map[string]bool)
	var dialedMu sync.Mutex
	var dialWg sync.WaitGroup

	startDial := func(dst *net.UDPAddr) {
		key := dst.String()
		dialedMu.Lock()
		if dialed[key] {
			dialedMu.Unlock()
			return
		}
		dialed[key] = true
		dialedMu.Unlock()

		dialWg.Add(1)
		go func(target *net.UDPAddr) {
			defer dialWg.Done()
			tlsCfg := proto.ClientTLSConfig(a.cert, peerCert)
			quicCfg := &quic.Config{
				KeepAlivePeriod: 10 * time.Second,
				MaxIdleTimeout:  30 * time.Second,
			}
			conn, err := a.tr.Dial(ctx, target, tlsCfg, quicCfg)
			resCh <- dialResult{conn: conn, addr: target, err: err}
		}(dst)
	}

	startDial(raddr)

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
				log.Printf("[p2p] 收到 %s 打洞包 <- %s (上报=%s)", peerName, k, raddr)
				if k != raddr.String() {
					go func(dst *net.UDPAddr) {
						for i := 0; i < 6; i++ {
							select {
							case <-ctx.Done():
								return
							default:
								_, _ = a.muxConn.WriteUDP(pkt, dst)
								time.Sleep(35 * time.Millisecond)
							}
						}
					}(ev.Addr)
					startDial(ev.Addr)
				}
			}
		}
	}()

	var lastErr error
	for {
		select {
		case res := <-resCh:
			if res.err == nil && res.conn != nil {
				cancel()
				go func() {
					dialWg.Wait()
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
				}()
				return res.conn, res.addr, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, nil, lastErr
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
	a.meshMu.RUnlock()
	if pl == nil {
		return nil, fmt.Errorf("目标设备 %s 不存在", peerID)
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
	log.Printf("[relay] 与 %s 的 443 WSS 中转通道已就绪", pl.info.Name)
	a.triggerStatusReport()
	go a.serveYamuxStreams(peerID, sess)
	return sess, nil
}

func (a *peerApp) handleRelayAccept(ctx context.Context, msg proto.MeshMsg) {
	if msg.FromDeviceID == "" || msg.SessionID == "" {
		return
	}
	a.meshMu.RLock()
	pl := a.peers[msg.FromDeviceID]
	a.meshMu.RUnlock()
	if pl == nil {
		return
	}

	hdr := http.Header{"Authorization": []string{"Bearer " + a.cfg.DeviceToken}}
	u := a.wsBaseURL + "/api/mesh/relay?sid=" + url.QueryEscape(msg.SessionID)
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ws, _, err := websocket.DefaultDialer.DialContext(dialCtx, u, hdr)
	if err != nil {
		log.Printf("[relay] 接入 %s 中转通道失败: %v", pl.info.Name, err)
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
	log.Printf("[relay] 已接受 %s 的 443 WSS 中转通道", pl.info.Name)
	a.triggerStatusReport()
	go a.serveYamuxStreams(msg.FromDeviceID, sess)
}

func (a *peerApp) openStreamToPeer(peerID, serviceName string) (io.ReadWriteCloser, string, error) {
	a.meshMu.RLock()
	pl := a.peers[peerID]
	localReady := a.stunDone && a.localUDP != ""
	a.meshMu.RUnlock()
	if pl == nil {
		return nil, "", fmt.Errorf("目标设备不存在或未在线")
	}

	if qc := pl.getQUIC(); qc != nil {
		st, err := qc.OpenStreamSync(context.Background())
		if err == nil {
			if err := proto.WriteStreamHeader(st, a.getAccountKey(), serviceName); err == nil {
				return st, "P2P 直连", nil
			}
			_ = st.Close()
		}
		pl.clearQUIC(qc, "open stream failed")
	}

	// Try P2P synchronously only if NOT currently in backoff
	pl.mu.Lock()
	canPunch := localReady && pl.info.Online && pl.info.UDPAddr != "" && pl.info.CertSHA256 != ""
	inBackoff := pl.failCount > 0
	due := pl.nextAttempt.IsZero() || !time.Now().Before(pl.nextAttempt)
	pl.mu.Unlock()

	if canPunch && !inBackoff && due {
		waitCh := pl.waitQUICChan()
		_ = a.sendControl(proto.MeshMsg{Type: "punch_req", TargetDeviceID: peerID})
		select {
		case <-waitCh:
		case <-time.After(a.opts.punchTimeout + 400*time.Millisecond):
		}
		if qc := pl.getQUIC(); qc != nil {
			st, err := qc.OpenStreamSync(context.Background())
			if err == nil {
				if err := proto.WriteStreamHeader(st, a.getAccountKey(), serviceName); err == nil {
					return st, "P2P 直连", nil
				}
				_ = st.Close()
			}
			pl.clearQUIC(qc, "open stream failed")
		}
	} else if canPunch && inBackoff && due {
		_ = a.sendControl(proto.MeshMsg{Type: "punch_req", TargetDeviceID: peerID})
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
	a.meshMu.RLock()
	autoMap := a.autoMap
	rules := append([]proto.ForwardRuleDTO(nil), a.rules...)
	peersCopy := make([]proto.PeerInfo, 0, len(a.peers))
	peerByID := make(map[string]proto.PeerInfo, len(a.peers))
	for _, pl := range a.peers {
		pl.mu.Lock()
		pi := pl.info
		pl.mu.Unlock()
		peersCopy = append(peersCopy, pi)
		peerByID[pi.ID] = pi
	}
	a.meshMu.RUnlock()

	sort.Slice(peersCopy, func(i, j int) bool { return peersCopy[i].ID < peersCopy[j].ID })

	desired := make(map[string]desiredForward)
	covered := make(map[string]bool) // "peerID/service"

	// 1. Explicit Web UI rules for this device
	for _, r := range rules {
		if !r.Enabled || r.SourceDeviceID != a.cfg.DeviceID {
			continue
		}
		tgt, ok := peerByID[r.TargetDeviceID]
		if !ok {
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
		if matched == nil {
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

	// 3. Auto-map online remote peers' exposed services
	a.listenMu.Lock()
	defer a.listenMu.Unlock()

	if autoMap {
		for _, p := range peersCopy {
			if !p.Online || len(p.Exposed) == 0 {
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
					if _, taken := desired[prev]; !taken {
						chosen = prev
					}
				}
				if chosen == "" {
					chosen = a.pickAutoAddrLocked(s.Name, desired)
				}
				if chosen != "" {
					a.autoPortCache[key] = chosen
					desired[chosen] = desiredForward{
						LocalAddr:        chosen,
						TargetDeviceID:   p.ID,
						TargetDeviceName: p.Name,
						ServiceName:      s.Name,
						Auto:             true,
					}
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
			return addr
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

func main() {
	serverFlag := flag.String("server", envOr("P2P_SERVER", ""), "Relay server URL (default "+DefaultServerURL+")")
	configFlag := flag.String("config", envOr("P2P_CONFIG", ""), "Config JSON path (default next to executable)")
	nameFlag := flag.String("name", envOr("P2P_NAME", ""), "Device display name on first login")
	userFlag := flag.String("user", envOr("P2P_USER", ""), "Username for headless first-time login")
	passFlag := flag.String("pass", envOr("P2P_PASS", ""), "Password for headless first-time login")
	exposeFlag := flag.String("expose", envOr("P2P_EXPOSE", ""), "Local exposed services, e.g. ssh=127.0.0.1:22,rdp=127.0.0.1:3389")
	noAutoExpose := flag.Bool("no-auto-expose", false, "Disable first-run auto-detection of local 22/3389 services")
	noBrowser := flag.Bool("no-browser", false, "Do not auto-open browser during first-time login")
	relogin := flag.Bool("relogin", false, "Force re-authentication and replace saved device token")
	stunList := flag.String("stun", "", "Comma-separated custom STUN servers")
	punchTimeout := flag.Duration("punch-timeout", 2500*time.Millisecond, "P2P UDP hole punch timeout")
	disableUDP := flag.Bool("disable-udp", false, "Disable UDP P2P and force 443 WSS relay")
	updateOnly := flag.Bool("update", false, "Check and apply client update from server, then exit")
	noAutoUpdate := flag.Bool("no-auto-update", strings.EqualFold(os.Getenv("P2P_NO_AUTO_UPDATE"), "true") || os.Getenv("P2P_NO_AUTO_UPDATE") == "1", "Disable automatic self-update check on startup")
	flag.Parse()

	interactive := flag.NFlag() == 0
	selfExe, _ := resolveSelfExecutable()
	cleanupOldBinary(selfExe)

	cfgPath := *configFlag
	if cfgPath == "" {
		cfgPath = defaultConfigPath()
	}

	cfg, exists, err := loadConfig(cfgPath)
	if err != nil {
		log.Printf("读取配置文件 %s 失败: %v", cfgPath, err)
		pauseBeforeExitIfWindows(interactive)
		os.Exit(1)
	}
	if !exists || cfg == nil {
		cfg = &PeerConfig{
			Server:     DefaultServerURL,
			DeviceName: defaultDeviceName(),
			AutoMap:    true,
		}
	}
	if *serverFlag != "" {
		cfg.Server = normalizeServerHTTP(*serverFlag)
	}
	if cfg.Server == "" {
		cfg.Server = DefaultServerURL
	} else {
		cfg.Server = normalizeServerHTTP(cfg.Server)
	}
	if *nameFlag != "" {
		cfg.DeviceName = *nameFlag
	}
	if cfg.DeviceName == "" {
		cfg.DeviceName = defaultDeviceName()
	}

	// Configure exposed local services
	if *exposeFlag != "" {
		parsed, err := parseExposeFlag(*exposeFlag)
		if err != nil {
			log.Printf("解析 -expose 失败: %v", err)
			pauseBeforeExitIfWindows(interactive)
			os.Exit(1)
		}
		cfg.Expose = parsed
	} else if !exists && !*noAutoExpose {
		detected := detectLocalServices()
		cfg.Expose = detected
		if len(detected) > 0 {
			log.Printf("[init] 已自动检测到本机可暴露服务: %v（可在 %s 中随时修改）", detected, cfgPath)
		}
	}

	// Authenticate if no saved device token yet
	if *updateOnly && (cfg.DeviceToken == "" || cfg.DeviceID == "") {
		log.Printf("[update] 尚未绑定设备，请先直接运行一次完成登录后再执行 -update")
		pauseBeforeExitIfWindows(interactive)
		os.Exit(1)
	}

	if cfg.DeviceToken == "" || cfg.DeviceID == "" || *relogin {
		var devID, devName, devTok, accKey, uname string
		if *userFlag != "" && *passFlag != "" {
			log.Printf("[auth] 正在使用账号 %s 绑定设备 %s ...", *userFlag, cfg.DeviceName)
			devID, devName, devTok, accKey, uname, err = loginDirect(cfg.Server, *userFlag, *passFlag, cfg.DeviceName)
		} else {
			devID, devName, devTok, accKey, uname, err = loginViaBrowserCode(cfg.Server, cfg.DeviceName, !*noBrowser)
		}
		if err != nil {
			log.Printf("[auth] 设备绑定失败: %v", err)
			pauseBeforeExitIfWindows(interactive)
			os.Exit(1)
		}
		cfg.DeviceID = devID
		cfg.DeviceName = devName
		cfg.DeviceToken = devTok
		cfg.AccountKey = accKey
		cfg.Username = uname
		if err := saveConfig(cfgPath, cfg); err != nil {
			log.Printf("[warn] 保存配置到 %s 失败: %v", cfgPath, err)
		} else {
			log.Printf("[auth] 绑定成功！账号=%s 设备=%s(%s)，配置已保存至 %s（下次打开将自动连接）", uname, devName, devID, cfgPath)
		}
	} else if *exposeFlag != "" || *serverFlag != "" {
		_ = saveConfig(cfgPath, cfg)
	}

	// Auto-update on startup (or explicit -update command)
	if selfExe != "" && (*updateOnly || (!*noAutoUpdate && os.Getenv("P2P_SKIP_UPDATE") != "1")) {
		updated, newSHA, uErr := checkAndSelfUpdate(cfg.Server, cfg.DeviceToken, selfExe, runtime.GOOS, runtime.GOARCH)
		if *updateOnly {
			if uErr != nil {
				log.Printf("[update] 更新失败: %v", uErr)
				pauseBeforeExitIfWindows(interactive)
				os.Exit(1)
			}
			if updated {
				log.Printf("[update] 已更新至最新版本 (SHA256 %s)", shortHash(newSHA))
			} else {
				log.Printf("[update] 当前已是最新版本 (SHA256 %s)", shortHash(newSHA))
			}
			return
		}
		if uErr != nil {
			log.Printf("[update] 检查/自动更新跳过: %v（将继续运行当前版本）", uErr)
		} else if updated {
			log.Printf("[update] 更新完成 (SHA256 %s)，正在自动拉起新版本...", shortHash(newSHA))
			if err := relaunchUpdated(selfExe, os.Args[1:]); err != nil {
				log.Printf("[update] 自动拉起新版本失败: %v（请手动重新打开程序）", err)
				pauseBeforeExitIfWindows(interactive)
				os.Exit(1)
			}
			return
		}
	}

	var stuns []string
	if *stunList != "" {
		for _, s := range strings.Split(*stunList, ",") {
			if s = strings.TrimSpace(s); s != "" {
				stuns = append(stuns, s)
			}
		}
	}

	app, err := newPeerApp(cfg, peerOptions{
		stuns:        stuns,
		punchTimeout: *punchTimeout,
		disableUDP:   *disableUDP,
		configPath:   cfgPath,
	})
	if err != nil {
		log.Printf("初始化客户端失败: %v", err)
		pauseBeforeExitIfWindows(interactive)
		os.Exit(1)
	}
	defer app.Close()

	log.Printf("[peer] MeshLink 已启动 | 设备=%s (%s) | 暴露服务=%v | 控制台=%s/",
		cfg.DeviceName, cfg.DeviceID, cfg.Expose, cfg.Server)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := app.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("[peer] 已停止: %v", err)
		if strings.Contains(err.Error(), "解绑") || strings.Contains(err.Error(), "令牌已失效") {
			cfg.DeviceToken = ""
			cfg.DeviceID = ""
			_ = saveConfig(cfgPath, cfg)
			log.Printf("[peer] 已清除失效凭证，下次运行将重新引导登录绑定")
		}
		pauseBeforeExitIfWindows(interactive)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
