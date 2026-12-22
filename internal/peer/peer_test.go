package peer

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mindsu-suki/meshlink/internal/proto"
	"github.com/mindsu-suki/meshlink/internal/store"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
)

// startLocalSTUN runs an RFC 5389 XOR-MAPPED-ADDRESS STUN server on 127.0.0.1:0
// so end-to-end P2P hole-punching + QUIC mTLS tests are 100% deterministic locally.
func startLocalSTUN(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			resp := make([]byte, 32)
			binary.BigEndian.PutUint16(resp[0:2], 0x0101)
			binary.BigEndian.PutUint16(resp[2:4], 12)
			copy(resp[4:8], buf[4:8])
			copy(resp[8:20], buf[8:20])
			binary.BigEndian.PutUint16(resp[20:22], 0x0020)
			binary.BigEndian.PutUint16(resp[22:24], 8)
			resp[24] = 0
			resp[25] = 1
			binary.BigEndian.PutUint16(resp[26:28], uint16(addr.Port)^0x2112)
			ip4 := addr.IP.To4()
			magic := []byte{0x21, 0x12, 0xa4, 0x42}
			for i := 0; i < 4; i++ {
				resp[28+i] = ip4[i] ^ magic[i]
			}
			_, _ = conn.WriteToUDP(resp, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func startTCPEcho(t *testing.T, tag string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				_, _ = conn.Write([]byte(tag + ":" + string(buf[:n])))
			}(c)
		}
	}()
	return ln.Addr().String()
}

// minimalRelay mirrors relay-server's v2 mesh endpoints for full peer integration testing.
type minimalRelay struct {
	store    *store.Store
	upgrader websocket.Upgrader
	mu       sync.Mutex
	peers    map[string]*wsPeer
	relays   map[string]chan *websocket.Conn
}

type wsPeer struct {
	dev     *store.Device
	ws      *websocket.Conn
	mu      sync.Mutex
	udp     string
	cert    string
	exposed []proto.ExposedService
}

func (p *wsPeer) send(m proto.MeshMsg) {
	p.mu.Lock()
	_ = p.ws.WriteJSON(m)
	p.mu.Unlock()
}

func startTestMeshRelay(t *testing.T) (*store.Store, *store.User, *httptest.Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.EnsureInitialAdmin("admin", "pass123456")
	u, _ := st.AuthenticateUser("admin", "pass123456")

	r := &minimalRelay{
		store:    st,
		upgrader: websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		peers:    make(map[string]*wsPeer),
		relays:   make(map[string]chan *websocket.Conn),
	}

	broadcast := func() {
		r.mu.Lock()
		devs := st.ListUserDevices(u.ID)
		devMap := make(map[string]store.Device, len(devs))
		var infos []proto.PeerInfo
		for _, d := range devs {
			devMap[d.ID] = d
			pi := proto.PeerInfo{
				ID:                d.ID,
				Name:              d.Name,
				OS:                d.OS,
				Arch:              d.Arch,
				Role:              d.Role,
				AutoMap:           d.AutoMap,
				DisconnectAll:     d.DisconnectAll,
				DisconnectedPeers: append([]string(nil), d.DisconnectedPeers...),
			}
			if lp, ok := r.peers[d.ID]; ok {
				pi.Online = true
				pi.UDPAddr = lp.udp
				pi.CertSHA256 = lp.cert
				pi.Exposed = lp.exposed
			}
			infos = append(infos, pi)
		}
		var targets []*wsPeer
		for _, lp := range r.peers {
			targets = append(targets, lp)
		}
		r.mu.Unlock()
		for _, lp := range targets {
			cur := devMap[lp.dev.ID]
			lp.send(proto.MeshMsg{
				Type:              "mesh_state",
				SelfDeviceID:      lp.dev.ID,
				SelfName:          cur.Name,
				SelfRole:          cur.Role,
				AutoMap:           cur.AutoMap,
				DisconnectAll:     cur.DisconnectAll,
				DisconnectedPeers: cur.DisconnectedPeers,
				AccountKey:        u.AccountKey,
				Peers:             infos,
			})
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/mesh/ws", func(w http.ResponseWriter, req *http.Request) {
		tok := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		dev, _, ok := st.AuthenticateDevice(tok)
		if !ok {
			http.Error(w, "unauth", 401)
			return
		}
		ws, err := r.upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		lp := &wsPeer{dev: dev, ws: ws}
		r.mu.Lock()
		r.peers[dev.ID] = lp
		r.mu.Unlock()
		broadcast()
		defer func() {
			r.mu.Lock()
			if r.peers[dev.ID] == lp {
				delete(r.peers, dev.ID)
			}
			r.mu.Unlock()
			broadcast()
		}()
		for {
			var msg proto.MeshMsg
			if err := ws.ReadJSON(&msg); err != nil {
				return
			}
			switch msg.Type {
			case "hello":
				r.mu.Lock()
				lp.cert = msg.CertSHA256
				lp.exposed = msg.Exposed
				r.mu.Unlock()
				broadcast()
			case "stun_update":
				r.mu.Lock()
				lp.udp = msg.UDPAddr
				if msg.CertSHA256 != "" {
					lp.cert = msg.CertSHA256
				}
				r.mu.Unlock()
				broadcast()
			case "link_control":
				if err := st.SetDeviceLinkPolicy(u.ID, dev.ID, msg.Action, msg.PeerDeviceID, msg.All); err == nil {
					broadcast()
				}
			case "punch_req":
				if ok, roleOK, disc := st.CheckPairLinkPolicy(u.ID, dev.ID, msg.TargetDeviceID); !ok || !roleOK || disc {
					continue
				}
				r.mu.Lock()
				tgt := r.peers[msg.TargetDeviceID]
				selfUDP := lp.udp
				selfCert := lp.cert
				var targetUDP, targetCert string
				if tgt != nil {
					targetUDP = tgt.udp
					targetCert = tgt.cert
				}
				r.mu.Unlock()
				if tgt == nil {
					continue
				}
				initID := dev.ID
				if tgt.dev.ID < initID {
					initID = tgt.dev.ID
				}
				nonce := randomHex16()
				lp.send(proto.MeshMsg{Type: "punch_go", PeerDeviceID: tgt.dev.ID, PeerUDPAddr: targetUDP, PeerCert: targetCert, Nonce: nonce, InitiatorID: initID})
				tgt.send(proto.MeshMsg{Type: "punch_go", PeerDeviceID: dev.ID, PeerUDPAddr: selfUDP, PeerCert: selfCert, Nonce: nonce, InitiatorID: initID})
			}
		}
	})
	mux.HandleFunc("/api/mesh/relay", func(w http.ResponseWriter, req *http.Request) {
		tok := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		dev, _, ok := st.AuthenticateDevice(tok)
		if !ok {
			http.Error(w, "unauth", 401)
			return
		}
		sid := req.URL.Query().Get("sid")
		targetID := req.URL.Query().Get("target")
		ws, err := r.upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		if targetID != "" {
			if ok, roleOK, disc := st.CheckPairLinkPolicy(u.ID, dev.ID, targetID); !ok || !roleOK || disc {
				_ = ws.Close()
				return
			}
			ch := make(chan *websocket.Conn, 1)
			ch <- ws
			r.mu.Lock()
			r.relays[sid] = ch
			tgt := r.peers[targetID]
			r.mu.Unlock()
			if tgt != nil {
				tgt.send(proto.MeshMsg{Type: "relay_accept", FromDeviceID: dev.ID, SessionID: sid})
			}
			return
		}
		r.mu.Lock()
		ch := r.relays[sid]
		r.mu.Unlock()
		if ch == nil {
			_ = ws.Close()
			return
		}
		peer := <-ch
		_ = peer.WriteMessage(websocket.TextMessage, []byte(proto.TunnelReady))
		_ = ws.WriteMessage(websocket.TextMessage, []byte(proto.TunnelReady))
		var wg sync.WaitGroup
		wg.Add(2)
		pump := func(a, b *websocket.Conn) {
			defer wg.Done()
			defer a.Close()
			for {
				mt, rd, err := b.NextReader()
				if err != nil {
					return
				}
				wr, err := a.NextWriter(mt)
				if err != nil {
					return
				}
				_, _ = io.Copy(wr, rd)
				_ = wr.Close()
			}
		}
		go pump(ws, peer)
		go pump(peer, ws)
		wg.Wait()
	})

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return st, u, ts
}

func TestEndToEndUnifiedPeerP2PAndRelayFallback(t *testing.T) {
	stunAddr := startLocalSTUN(t)
	svcAAddr := startTCPEcho(t, "HOME_SSH")
	svcBAddr := startTCPEcho(t, "OFFICE_WEB")
	st, u, ts := startTestMeshRelay(t)

	devA, tokA, accKey, err := st.BindDevice(u.ID, "Home-PC", "windows", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, tokB, _, err := st.BindDevice(u.ID, "Office-PC", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	devC, tokC, _, err := st.BindDevice(u.ID, "Strict-Linux", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Peer A (UDP enabled, exposes home-svc)
	appA, err := newPeerApp(&PeerConfig{
		Server:      ts.URL,
		DeviceID:    devA.ID,
		DeviceName:  devA.Name,
		DeviceToken: tokA,
		AccountKey:  accKey,
		AutoMap:     true,
		Expose:      []proto.ExposedService{{Name: "home-svc", Target: svcAAddr}},
	}, peerOptions{stuns: []string{stunAddr}, punchTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer appA.Close()
	go func() { _ = appA.Run(ctx) }()

	// Peer B (UDP enabled, exposes office-svc)
	appB, err := newPeerApp(&PeerConfig{
		Server:      ts.URL,
		DeviceID:    devB.ID,
		DeviceName:  devB.Name,
		DeviceToken: tokB,
		AccountKey:  accKey,
		AutoMap:     true,
		Expose:      []proto.ExposedService{{Name: "office-svc", Target: svcBAddr}},
	}, peerOptions{stuns: []string{stunAddr}, punchTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer appB.Close()
	go func() { _ = appB.Run(ctx) }()

	// Wait for P2P QUIC link between A and B AND auto-mapped listeners on both sides
	findListener := func(app *peerApp, svc string) string {
		app.listenMu.Lock()
		defer app.listenMu.Unlock()
		for addr, h := range app.listeners {
			if h.spec.ServiceName == svc {
				return addr
			}
		}
		return ""
	}

	var addrBonA, addrAonB string
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		addrBonA = findListener(appA, "office-svc")
		addrAonB = findListener(appB, "home-svc")
		appA.meshMu.RLock()
		plB := appA.peers[devB.ID]
		appA.meshMu.RUnlock()
		if addrBonA != "" && addrAonB != "" && plB != nil && plB.getQUIC() != nil {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if addrBonA == "" || addrAonB == "" {
		t.Fatalf("auto-mapped listeners not ready: A->B=%q B->A=%q", addrBonA, addrAonB)
	}

	// Verify A <-> B bidirectional TCP forwarding works over P2P QUIC
	roundTrip := func(addr, msg, want string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte(msg))
		out, err := io.ReadAll(c)
		if err != nil || string(out) != want {
			t.Fatalf("tcp %s got %q want %q err=%v", addr, string(out), want, err)
		}
	}
	roundTrip(addrAonB, "hello-home", "HOME_SSH:hello-home")
	roundTrip(addrBonA, "hello-office", "OFFICE_WEB:hello-office")

	// Confirm link mode between A and B is indeed P2P
	appA.meshMu.RLock()
	stAB := appA.peers[devB.ID].statusSnapshot()
	appA.meshMu.RUnlock()
	if stAB.Mode != "p2p" {
		b, _ := json.Marshal(stAB)
		t.Fatalf("expected P2P link between A and B, got %s", string(b))
	}

	// The side that ran the hole punch logs what happened to every candidate.
	appB.meshMu.RLock()
	stBA := appB.peers[devA.ID].statusSnapshot()
	appB.meshMu.RUnlock()
	puncher := stAB
	if len(puncher.Attempts) == 0 {
		puncher = stBA
	}
	if len(puncher.Attempts) == 0 {
		t.Fatalf("expected the punching side to report candidate attempts: A=%+v B=%+v", stAB, stBA)
	}
	if puncher.AttemptsAt <= 0 {
		t.Fatalf("expected a punch timestamp, got %d", puncher.AttemptsAt)
	}
	var winners, inUse int
	for _, at := range puncher.Attempts {
		if at.Kind == "" || at.Result == "" {
			t.Fatalf("incomplete attempt record: %+v", at)
		}
		if at.Result != "ok" {
			continue
		}
		winners++
		if at.Addr != puncher.RemoteUDP {
			// More than one candidate can finish its handshake before the
			// race is cancelled; only one of them carries the traffic.
			continue
		}
		inUse++
	}
	if winners == 0 || inUse == 0 {
		t.Fatalf("expected the connected address %q among the winning candidates, got %+v", puncher.RemoteUDP, puncher.Attempts)
	}

	// Peer C joins with UDP disabled -> MUST automatically fall back to 443 WSS relay
	appC, err := newPeerApp(&PeerConfig{
		Server:      ts.URL,
		DeviceID:    devC.ID,
		DeviceName:  devC.Name,
		DeviceToken: tokC,
		AccountKey:  accKey,
		AutoMap:     true,
	}, peerOptions{disableUDP: true, punchTimeout: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer appC.Close()
	go func() { _ = appC.Run(ctx) }()

	var addrAonC string
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		addrAonC = findListener(appC, "home-svc")
		if addrAonC != "" {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if addrAonC == "" {
		t.Fatal("Peer C did not auto-map home-svc")
	}

	roundTrip(addrAonC, "via-relay", "HOME_SSH:via-relay")

	appC.meshMu.RLock()
	stCA := appC.peers[devA.ID].statusSnapshot()
	appC.meshMu.RUnlock()
	if stCA.Mode != "relay" {
		t.Fatalf("expected relay mode for UDP-blocked Peer C, got %+v", stCA)
	}

	// Verify live RTT probe + end-to-end speed test over P2P (A -> B) and Relay (C -> A)
	appA.probeActiveLinksRTT(ctx)
	stP2P, modeP2P, err := appA.openStreamToPeer(devB.ID, proto.ServiceBuiltinSpeed)
	if err != nil {
		t.Fatalf("open P2P speed stream failed: %v", err)
	}
	if modeP2P != "P2P 直连" {
		t.Fatalf("expected P2P speed stream, got %s", modeP2P)
	}
	resP2P := proto.RunSpeedTestClient(ctx, stP2P, "t_p2p", devA.ID, devB.ID, "p2p", 600*time.Millisecond, func(proto.SpeedTestUpdate) {})
	if resP2P.Phase != "done" || resP2P.UploadMbps <= 0 || resP2P.DownloadMbps <= 0 {
		t.Fatalf("P2P speedtest failed: %+v", resP2P)
	}
	t.Logf("E2E P2P speedtest: rtt=%.1fms ul=%.1fMbps dl=%.1fMbps", resP2P.RTTMs, resP2P.UploadMbps, resP2P.DownloadMbps)

	stRel, modeRel, err := appC.openStreamToPeer(devA.ID, proto.ServiceBuiltinSpeed)
	if err != nil {
		t.Fatalf("open Relay speed stream failed: %v", err)
	}
	if modeRel != "443 WSS 中转" {
		t.Fatalf("expected Relay speed stream, got %s", modeRel)
	}
	resRel := proto.RunSpeedTestClient(ctx, stRel, "t_rel", devC.ID, devA.ID, "relay", 600*time.Millisecond, func(proto.SpeedTestUpdate) {})
	if resRel.Phase != "done" || resRel.UploadMbps <= 0 || resRel.DownloadMbps <= 0 {
		t.Fatalf("Relay speedtest failed: %+v", resRel)
	}
	t.Logf("E2E Relay speedtest: rtt=%.1fms ul=%.1fMbps dl=%.1fMbps", resRel.RTTMs, resRel.UploadMbps, resRel.DownloadMbps)
}

func TestAutoMappedPortPersistsAcrossPeerRestart(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "p2p-config.json")
	makeApp := func(cfg *PeerConfig) *peerApp {
		t.Helper()
		app, err := newPeerApp(cfg, peerOptions{disableUDP: true, configPath: configPath})
		if err != nil {
			t.Fatal(err)
		}
		app.peers["home-device"] = newPeerLink(proto.PeerInfo{
			ID:     "home-device",
			Name:   "Home-PC",
			Online: true,
			Exposed: []proto.ExposedService{
				{Name: "ssh", Target: "127.0.0.1:22"},
			},
		})
		app.reconcileListeners()
		return app
	}

	first := makeApp(&PeerConfig{
		Server:     "http://127.0.0.1:1/_p2p",
		DeviceID:   "office-device",
		DeviceName: "Office-PC",
		AutoMap:    true,
	})
	first.listenMu.Lock()
	var firstAddr string
	for addr, h := range first.listeners {
		if h.spec.ServiceName == "ssh" {
			firstAddr = addr
			break
		}
	}
	first.listenMu.Unlock()
	if firstAddr == "" {
		first.Close()
		t.Fatal("initial automatic SSH mapping was not created")
	}
	first.Close()

	saved, exists, err := LoadConfig(configPath)
	if err != nil || !exists {
		t.Fatalf("saved config missing: exists=%v err=%v", exists, err)
	}
	if got := saved.AutoPorts["home-device/ssh"]; got != firstAddr {
		t.Fatalf("saved automatic port=%q, want %q", got, firstAddr)
	}

	second := makeApp(saved)
	defer second.Close()
	second.listenMu.Lock()
	var secondAddr string
	for addr, h := range second.listeners {
		if h.spec.ServiceName == "ssh" {
			secondAddr = addr
			break
		}
	}
	second.listenMu.Unlock()
	if secondAddr != firstAddr {
		t.Fatalf("automatic SSH mapping changed after restart: first=%s second=%s", firstAddr, secondAddr)
	}
}

func TestUDPRebindRotatesPortAndAutoTriggersOnFailures(t *testing.T) {
	stunAddr := startLocalSTUN(t)
	st, u, srv := startTestMeshRelay(t)
	defer srv.Close()

	echoB := startTCPEcho(t, "ECHO-REBIND")
	devA, tokA, _, err := st.BindDevice(u.ID, "PeerA", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, tokB, _, err := st.BindDevice(u.ID, "PeerB", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if devA.ID > devB.ID {
		devA, devB = devB, devA
		tokA, tokB = tokB, tokA
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	appA, err := newPeerApp(&PeerConfig{
		Server:      srv.URL,
		DeviceID:    devA.ID,
		DeviceName:  devA.Name,
		DeviceToken: tokA,
		AccountKey:  u.AccountKey,
		AutoMap:     false,
	}, peerOptions{
		stuns:          []string{stunAddr},
		punchTimeout:   350 * time.Millisecond,
		rebindCooldown: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer appA.Close()
	go func() { _ = appA.Run(ctx) }()

	appB, err := newPeerApp(&PeerConfig{
		Server:      srv.URL,
		DeviceID:    devB.ID,
		DeviceName:  devB.Name,
		DeviceToken: tokB,
		AccountKey:  u.AccountKey,
		AutoMap:     false,
		Expose:      []proto.ExposedService{{Name: "ssh", Target: echoB}},
	}, peerOptions{
		stuns:          []string{stunAddr},
		punchTimeout:   350 * time.Millisecond,
		rebindCooldown: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer appB.Close()
	go func() { _ = appB.Run(ctx) }()

	waitP2P := func(label string) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			appA.meshMu.RLock()
			pl := appA.peers[devB.ID]
			appA.meshMu.RUnlock()
			if pl != nil && pl.getQUIC() != nil {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("%s: timed out waiting for P2P link", label)
	}

	// 1. Initial P2P connection established
	waitP2P("initial")
	origPortA := appA.getUDP().rawUDP.LocalAddr().String()
	appA.meshMu.RLock()
	active := appA.peers[devB.ID].getQUIC()
	appA.meshMu.RUnlock()
	appA.handleRepunchRequest()
	appA.maybeRebindUDP(ctx, "failing-peer", 2, true)
	appA.meshMu.RLock()
	stillActive := appA.peers[devB.ID].getQUIC() == active
	appA.meshMu.RUnlock()
	if !stillActive || appA.getUDP().rawUDP.LocalAddr().String() != origPortA {
		t.Fatal("repunch or automatic port recovery interrupted a healthy direct link")
	}

	// 2. Simulate half-open drop on responder B and verify initiator A honors punch_go
	appA.meshMu.RLock()
	plAB := appA.peers[devB.ID]
	appA.meshMu.RUnlock()
	plAB.mu.Lock()
	plAB.quicSince = time.Now().Add(-10 * time.Second)
	oldQC := plAB.quicConn
	plAB.mu.Unlock()

	appB.meshMu.RLock()
	plBA := appB.peers[devA.ID]
	appB.meshMu.RUnlock()
	plBA.clearQUIC(nil, "simulated drop")
	appB.requestPunch(devA.ID, true)

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if cur := plAB.getQUIC(); cur != nil && cur != oldQC && plBA.getQUIC() != nil {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if cur := plAB.getQUIC(); cur == nil || cur == oldQC {
		t.Fatal("initiator A failed to replace stale QUIC on responder punch_req")
	}

	// 3. Clear QUIC and trigger 2 consecutive punch failures against an unreachable address
	//    -> must automatically rotate appA's local UDP port and re-probe STUN
	plAB.clearQUIC(nil, "blackhole")
	plBA.clearQUIC(nil, "blackhole")
	deadMsg := proto.MeshMsg{
		Type:         "punch_go",
		PeerDeviceID: devB.ID,
		PeerUDPAddr:  "127.0.0.1:1",
		PeerCert:     appB.certHex,
		Nonce:        "dead-nonce-1",
		InitiatorID:  devA.ID,
	}
	appA.handlePunchGo(ctx, deadMsg)
	deadMsg.Nonce = "dead-nonce-2"
	appA.handlePunchGo(ctx, deadMsg)

	var newPortA string
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if uStack := appA.getUDP(); uStack != nil {
			cur := uStack.rawUDP.LocalAddr().String()
			if cur != origPortA {
				newPortA = cur
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if newPortA == "" || newPortA == origPortA {
		t.Fatalf("expected automatic UDP port rotation after 2 failures, still on %s", origPortA)
	}
	t.Logf("auto UDP port rotation succeeded: %s -> %s", origPortA, newPortA)

	// 4. After port rotation, P2P must recover automatically and carry traffic
	waitP2P("post-rebind")
	stream, mode, err := appA.openStreamToPeer(devB.ID, "ssh")
	if err != nil {
		t.Fatalf("openStreamToPeer post-rebind failed: %v", err)
	}
	defer stream.Close()
	if mode != "P2P 直连" {
		t.Fatalf("expected P2P 直连 post-rebind, got %s", mode)
	}
	_, _ = stream.Write([]byte("ping"))
	got, err := io.ReadAll(stream)
	if err != nil || string(got) != "ECHO-REBIND:ping" {
		t.Fatalf("post-rebind echo mismatch: data=%q err=%v", string(got), err)
	}
}

func TestQUICCandidatesWaitForSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	initiator, err := newPeerApp(&PeerConfig{DeviceID: "first", AccountKey: "test-key"}, peerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(initiator.Close)
	responder, err := newPeerApp(&PeerConfig{DeviceID: "second", AccountKey: "test-key"}, peerOptions{punchTimeout: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(responder.Close)
	link := newPeerLink(proto.PeerInfo{ID: "first", Online: true, CertSHA256: initiator.certHex})
	responder.peers["first"] = link
	responder.certToPeer[initiator.certHex] = "first"
	local := initiator.getUDP()
	remote := responder.getUDP()
	endpoint := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: remote.rawUDP.LocalAddr().(*net.UDPAddr).Port}
	go responder.acceptQUIC(ctx, remote)

	dial := func(protocol string) quic.Connection {
		t.Helper()
		tlsConfig := proto.ClientTLSConfig(initiator.cert, responder.certHex)
		tlsConfig.NextProtos = []string{protocol}
		conn, err := local.tr.Dial(ctx, endpoint, tlsConfig, defaultPeerQUICConfig())
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}

	legacy := dial(proto.ALPNProtocol)
	if _, err := initiator.probeQUICOnce(ctx, legacy, time.Second); err != nil {
		t.Fatalf("legacy connection did not carry traffic: %v", err)
	}
	previous := link.getQUIC()
	chosen := dial(punchSelectALPN)
	loser := dial(punchSelectALPN)
	if _, err := initiator.probeQUICOnce(ctx, legacy, time.Second); err != nil {
		t.Fatalf("unselected candidates interrupted traffic: %v", err)
	}
	if link.getQUIC() != previous {
		t.Fatal("responder adopted a candidate before selection")
	}
	if err := initiator.confirmQUICCandidate(ctx, chosen); err != nil {
		t.Fatalf("candidate was not acknowledged: %v", err)
	}
	if _, err := initiator.probeQUICOnce(ctx, chosen, time.Second); err != nil {
		t.Fatalf("selected candidate did not carry traffic: %v", err)
	}
	selected := link.getQUIC()
	if selected == nil || selected == previous {
		t.Fatal("responder did not adopt the selected candidate")
	}
	select {
	case <-loser.Context().Done():
	case <-ctx.Done():
		t.Fatal("unselected candidate was not closed")
	}
	if link.getQUIC() != selected {
		t.Fatal("closing the losing candidate replaced the selected connection")
	}
}

func TestPunchAttemptHelpers(t *testing.T) {
	kinds := map[string]string{"host": "host", "srflx": "srflx", "learned": "learned", "": "other", "prflx": "other"}
	for in, want := range kinds {
		if got := punchAttemptKind(in); got != want {
			t.Errorf("punchAttemptKind(%q) = %q, want %q", in, got, want)
		}
	}
	if got := punchAttemptNetwork(&net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 1}); got != "udp4" {
		t.Errorf("IPv4 address classified as %q", got)
	}
	if got := punchAttemptNetwork(&net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 1}); got != "udp6" {
		t.Errorf("IPv6 address classified as %q", got)
	}
	if got := punchAttemptNetwork(nil); got != "udp4" {
		t.Errorf("nil address classified as %q", got)
	}

	if got := truncateAttemptError(nil); got != "" {
		t.Errorf("nil error should yield empty text, got %q", got)
	}
	long := truncateAttemptError(errors.New(strings.Repeat("错", 400)))
	if n := utf8.RuneCountInString(long); n != 120 {
		t.Errorf("error should be cut to 120 characters, got %d", n)
	}
	if !utf8.ValidString(long) {
		t.Error("truncated error is not valid UTF-8")
	}
	if got := truncateAttemptError(errors.New("timeout")); got != "timeout" {
		t.Errorf("short error should be kept as is, got %q", got)
	}
}

func TestPeerLinkRTTHistoryResetsOnModeSwitch(t *testing.T) {
	pl := newPeerLink(proto.PeerInfo{ID: "peer-1"})
	snapshot := func() ([]int, string) {
		t.Helper()
		pl.mu.Lock()
		defer pl.mu.Unlock()
		return append([]int(nil), pl.rttHistory...), pl.rttHistoryFor
	}

	for i := 1; i <= maxRTTHistory+3; i++ {
		pl.setLiveRTT("p2p", i)
	}
	hist, forMode := snapshot()
	if forMode != "p2p" {
		t.Fatalf("history should belong to p2p, got %q", forMode)
	}
	if len(hist) != maxRTTHistory {
		t.Fatalf("history should hold %d samples, got %d", maxRTTHistory, len(hist))
	}
	if hist[0] != 4 || hist[len(hist)-1] != maxRTTHistory+3 {
		t.Fatalf("expected the newest samples to be kept, got %v", hist)
	}

	// Direct and relayed samples describe different paths and must not mix.
	pl.setLiveRTT("relay", 50)
	if hist, forMode = snapshot(); forMode != "relay" || len(hist) != 1 || hist[0] != 50 {
		t.Fatalf("switching mode should restart the history, got %v (%q)", hist, forMode)
	}

	pl.mu.Lock()
	pl.resetRTTHistoryLocked("relay")
	pl.mu.Unlock()
	pl.setLiveRTT("relay", 60)
	if hist, _ = snapshot(); len(hist) != 1 || hist[0] != 60 {
		t.Fatalf("a new link should start a fresh history, got %v", hist)
	}

	pl.setLiveRTT("relay", 0)
	if hist, _ = snapshot(); hist[len(hist)-1] != 1 {
		t.Fatalf("a zero sample should be clamped to 1 ms, got %v", hist)
	}
}

func TestPeerLinkRecordPunchAttemptsCopies(t *testing.T) {
	pl := newPeerLink(proto.PeerInfo{ID: "peer-1"})
	in := []proto.PathAttempt{{Kind: "host", Network: "udp4", Addr: "192.168.1.20:41001", Result: "ok"}}
	pl.recordPunchAttempts(in)
	in[0].Result = "failed"

	pl.mu.Lock()
	stored := append([]proto.PathAttempt(nil), pl.attempts...)
	at := pl.attemptsAt
	pl.mu.Unlock()
	if len(stored) != 1 || stored[0].Result != "ok" {
		t.Fatalf("stored attempts should not alias the caller's slice: %+v", stored)
	}
	if at.IsZero() {
		t.Fatal("expected a punch timestamp")
	}

	// With no connection the link is idle: the punch records stay visible so
	// the console can explain why it is not connected, but RTT samples that
	// belong to another mode are not reported.
	pl.setLiveRTT("relay", 40)
	snap := pl.statusSnapshot()
	if snap.Mode != "idle" {
		t.Fatalf("expected idle link, got %q", snap.Mode)
	}
	if len(snap.Attempts) != 1 || snap.AttemptsAt != at.Unix() {
		t.Fatalf("idle link should keep its punch records: %+v", snap)
	}
	if len(snap.RTTHistory) != 0 {
		t.Fatalf("samples from another mode should not be reported: %v", snap.RTTHistory)
	}
}

func TestPeerDisconnectReconnectAndRoleIsolation(t *testing.T) {
	st, u, relayTS := startTestMeshRelay(t)
	echoA := startTCPEcho(t, "ECHO-A")
	echoB := startTCPEcho(t, "ECHO-B")

	devA, tokA, accKey, err := st.BindDevice(u.ID, "PC-A", "windows", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, tokB, _, err := st.BindDevice(u.ID, "PC-B", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	devC, tokC, _, err := st.BindDevice(u.ID, "PC-C", "windows", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	connRole := proto.RoleConnector
	tgtRole := proto.RoleTarget
	if _, err := st.UpdateDevice(u.ID, devA.ID, nil, nil, &connRole); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpdateDevice(u.ID, devB.ID, nil, nil, &tgtRole); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpdateDevice(u.ID, devC.ID, nil, nil, &connRole); err != nil {
		t.Fatal(err)
	}

	makeApp := func(dev *store.Device, tok string, expose []proto.ExposedService) *peerApp {
		t.Helper()
		app, err := newPeerApp(&PeerConfig{
			Server:      relayTS.URL,
			DeviceID:    dev.ID,
			DeviceName:  dev.Name,
			DeviceToken: tok,
			AccountKey:  accKey,
			AutoMap:     true,
			Expose:      expose,
		}, peerOptions{disableUDP: true})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(func() {
			cancel()
			app.Close()
		})
		go func() { _ = app.Run(ctx) }()
		return app
	}

	appA := makeApp(devA, tokA, []proto.ExposedService{{Name: "svc-a", Target: echoA}})
	appB := makeApp(devB, tokB, []proto.ExposedService{{Name: "svc-b", Target: echoB}})
	appC := makeApp(devC, tokC, nil)

	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	// 1. Connector A auto-maps Target B's service and echoes successfully; Target B maps nothing.
	var addrAtoB string
	waitFor("A listener for B", func() bool {
		snap := appA.Snapshot()
		if snap.Role != proto.RoleConnector {
			return false
		}
		for _, e := range snap.Entries {
			if e.TargetDeviceID == devB.ID && e.Service == "svc-b" {
				addrAtoB = e.LocalAddr
				return true
			}
		}
		return false
	})

	conn, err := net.DialTimeout("tcp", addrAtoB, 2*time.Second)
	if err != nil {
		t.Fatalf("dial A->B listener failed: %v", err)
	}
	_, _ = conn.Write([]byte("ping1"))
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	_ = conn.Close()
	if err != nil || string(buf[:n]) != "ECHO-B:ping1" {
		t.Fatalf("unexpected A->B echo: %q err=%v", string(buf[:n]), err)
	}

	// Target B must not create any local listeners, and cannot open service streams to Connector A.
	snapB := appB.Snapshot()
	if snapB.Role != proto.RoleTarget || len(snapB.Entries) != 0 {
		t.Fatalf("target B should have role=target and 0 entries, got role=%q entries=%+v", snapB.Role, snapB.Entries)
	}
	if _, _, err := appB.openStreamToPeer(devA.ID, "svc-a"); err == nil {
		t.Fatal("target B must be denied from opening service stream to connector A")
	}

	// Connector A and Connector C must see LinkAllowed=false for each other.
	waitFor("A and C see each other as role-disallowed", func() bool {
		aSawC := false
		for _, p := range appA.Snapshot().Peers {
			if p.ID == devC.ID && !p.LinkAllowed {
				aSawC = true
			}
		}
		cSawA := false
		for _, p := range appC.Snapshot().Peers {
			if p.ID == devA.ID && !p.LinkAllowed {
				cSawA = true
			}
		}
		return aSawC && cSawA
	})
	if _, _, err := appC.openStreamToPeer(devA.ID, "svc-a"); err == nil {
		t.Fatal("connector C must be denied from opening stream to connector A")
	}

	// 2. Disconnect A <-> B from A side: listener & relay must close and stay closed.
	appA.DisconnectPeer(devB.ID)
	waitFor("A<->B disconnected on both A and B", func() bool {
		sA := appA.Snapshot()
		if len(sA.Entries) != 0 {
			return false
		}
		aDisc, bDisc := false, false
		for _, p := range sA.Peers {
			if p.ID == devB.ID && p.Disconnected && p.Mode == "disconnected" {
				aDisc = true
			}
		}
		for _, p := range appB.Snapshot().Peers {
			if p.ID == devA.ID && p.Disconnected && p.Mode == "disconnected" {
				bDisc = true
			}
		}
		return aDisc && bDisc
	})
	if _, _, err := appA.openStreamToPeer(devB.ID, "svc-b"); err == nil {
		t.Fatal("openStreamToPeer should fail while disconnected")
	}

	// 3. Reconnect A <-> B: listener & traffic restore.
	appA.ReconnectPeer(devB.ID)
	waitFor("A<->B listener restored", func() bool {
		for _, e := range appA.Snapshot().Entries {
			if e.TargetDeviceID == devB.ID && e.Service == "svc-b" {
				addrAtoB = e.LocalAddr
				return true
			}
		}
		return false
	})
	conn2, err := net.DialTimeout("tcp", addrAtoB, 2*time.Second)
	if err != nil {
		t.Fatalf("dial A->B after reconnect failed: %v", err)
	}
	_, _ = conn2.Write([]byte("ping2"))
	_ = conn2.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = conn2.Read(buf)
	_ = conn2.Close()
	if err != nil || string(buf[:n]) != "ECHO-B:ping2" {
		t.Fatalf("unexpected A->B echo after reconnect: %q err=%v", string(buf[:n]), err)
	}

	// 4. DisconnectAll on A closes B, ReconnectAll restores it.
	appA.DisconnectAll()
	waitFor("A DisconnectAll active", func() bool {
		s := appA.Snapshot()
		return s.DisconnectAll && len(s.Entries) == 0
	})
	appA.ReconnectAll()
	waitFor("A ReconnectAll restored", func() bool {
		s := appA.Snapshot()
		return !s.DisconnectAll && len(s.Entries) == 1
	})
}
