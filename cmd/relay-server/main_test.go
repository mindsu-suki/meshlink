package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"
	"github.com/mindsu-suki/meshlink/internal/store"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

func newTestServer(t *testing.T) (*appServer, *httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	dlDir := filepath.Join(dir, "dl")
	_ = os.MkdirAll(dlDir, 0755)
	_ = os.WriteFile(filepath.Join(dlDir, "p2p-peer-linux-amd64"), []byte("fake-elf-binary"), 0644)
	_ = os.WriteFile(filepath.Join(dlDir, "meshlink-android-arm64.apk"), []byte("fake-apk-binary"), 0644)

	st, err := store.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureInitialAdmin("admin", "adminpass123"); err != nil {
		t.Fatal(err)
	}
	srv := newAppServer(st, "/_p2p", "legacy-secret", dlDir, false)
	srv.legacy.pingInterval = 150 * time.Millisecond
	ts := httptest.NewServer(srv.handler())
	t.Cleanup(ts.Close)
	return srv, ts, ts.URL + "/_p2p"
}

func TestLegacyAuthAndTunnelCompat(t *testing.T) {
	_, _, base := newTestServer(t)

	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth healthz got %d want 401", resp.StatusCode)
	}

	req, _ := http.NewRequest("GET", base+"/healthz", nil)
	req.Header.Set("Authorization", "Bearer legacy-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy bearer healthz got %d want 200", resp.StatusCode)
	}
}

func TestWebUIAuthDeviceLimitAndDownloads(t *testing.T) {
	_, _, base := newTestServer(t)

	// 1. Web UI HTML loads
	resp, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "MeshLink") {
		t.Fatalf("unexpected UI response status=%d", resp.StatusCode)
	}

	// 2. Public register must be forbidden
	resp, err = http.Post(base+"/api/auth/register", "application/json", strings.NewReader(`{"username":"stranger","password":"password123"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("register got %d want 403", resp.StatusCode)
	}

	// 3. Login as admin and capture session cookie
	resp, err = http.Post(base+"/api/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"adminpass123"}`))
	if err != nil {
		t.Fatal(err)
	}
	cookies := resp.Cookies()
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(cookies) == 0 {
		t.Fatalf("login failed status=%d cookies=%d", resp.StatusCode, len(cookies))
	}
	sessCookie := cookies[0]

	// 4. Downloads list + signed token download
	req, _ := http.NewRequest("GET", base+"/api/downloads", nil)
	req.AddCookie(sessCookie)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var dlList struct {
		Files         []map[string]any `json:"files"`
		DownloadToken string           `json:"download_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&dlList)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(dlList.Files) != 2 || dlList.DownloadToken == "" {
		t.Fatalf("unexpected downloads list: %+v", dlList)
	}
	var sawAndroid bool
	for _, file := range dlList.Files {
		if file["filename"] == "meshlink-android-arm64.apk" && file["label"] == "Android ARM64 APK (手机直接安装)" {
			sawAndroid = true
		}
	}
	if !sawAndroid {
		t.Fatalf("android APK missing from downloads list: %+v", dlList.Files)
	}

	// Unauthenticated download rejected
	resp, _ = http.Get(base + "/api/downloads/p2p-peer-linux-amd64")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth download got %d want 401", resp.StatusCode)
	}

	// Signed token download succeeds without cookie (for Linux curl)
	resp, err = http.Get(base + "/api/downloads/p2p-peer-linux-amd64?dt=" + dlList.DownloadToken)
	if err != nil {
		t.Fatal(err)
	}
	dlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(dlBytes) != "fake-elf-binary" {
		t.Fatalf("signed download failed status=%d body=%q", resp.StatusCode, string(dlBytes))
	}

	resp, err = http.Get(base + "/api/downloads/meshlink-android-arm64.apk?dt=" + dlList.DownloadToken)
	if err != nil {
		t.Fatal(err)
	}
	dlBytes, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(dlBytes) != "fake-apk-binary" {
		t.Fatalf("android signed download failed status=%d body=%q", resp.StatusCode, string(dlBytes))
	}

	// 5. Device direct login enforces 5-device cap
	var firstDeviceToken string
	for i := 0; i < 5; i++ {
		payload, _ := json.Marshal(map[string]string{
			"username": "admin",
			"password": "adminpass123",
			"name":     "Node-" + string(rune('1'+i)),
			"os":       "linux",
			"arch":     "amd64",
		})
		resp, err := http.Post(base+"/api/device/login", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		var loginResp struct {
			DeviceToken string `json:"device_token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&loginResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("device %d bind failed status=%d", i+1, resp.StatusCode)
		}
		if i == 0 {
			firstDeviceToken = loginResp.DeviceToken
		}
	}

	// 6. Device-authenticated self-update endpoints
	resp, _ = http.Get(base + "/api/mesh/update/check?os=linux&arch=amd64")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth update check got %d want 401", resp.StatusCode)
	}
	uReq, _ := http.NewRequest("GET", base+"/api/mesh/update/check?os=linux&arch=amd64", nil)
	uReq.Header.Set("Authorization", "Bearer "+firstDeviceToken)
	resp, err = http.DefaultClient.Do(uReq)
	if err != nil {
		t.Fatal(err)
	}
	var uInfo struct {
		Available bool   `json:"available"`
		SHA256    string `json:"sha256"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&uInfo)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !uInfo.Available || len(uInfo.SHA256) != 64 {
		t.Fatalf("update check failed status=%d info=%+v", resp.StatusCode, uInfo)
	}
	resp, _ = http.Post(base+"/api/device/login", "application/json", strings.NewReader(`{"username":"admin","password":"adminpass123","name":"Node-6","os":"linux","arch":"amd64"}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("6th device got %d want 409", resp.StatusCode)
	}
}

func TestMeshPairRelayBidirectional(t *testing.T) {
	srv, _, base := newTestServer(t)
	wsBase := "ws" + strings.TrimPrefix(base, "http")

	u, err := srv.store.AuthenticateUser("admin", "adminpass123")
	if err != nil {
		t.Fatal(err)
	}
	devA, tokA, accKey, err := srv.store.BindDevice(u.ID, "Home", "windows", "amd64", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, tokB, _, err := srv.store.BindDevice(u.ID, "Office", "linux", "amd64", "2.2.2.2")
	if err != nil {
		t.Fatal(err)
	}

	hdrA := http.Header{"Authorization": []string{"Bearer " + tokA}}
	hdrB := http.Header{"Authorization": []string{"Bearer " + tokB}}

	wsCtrlA, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/ws", hdrA)
	if err != nil {
		t.Fatal(err)
	}
	defer wsCtrlA.Close()
	wsCtrlB, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/ws", hdrB)
	if err != nil {
		t.Fatal(err)
	}
	defer wsCtrlB.Close()

	// Drain initial mesh_state messages asynchronously while waiting for relay_accept on B
	bReadyCh := make(chan struct{})
	acceptCh := make(chan proto.MeshMsg, 1)
	go func() {
		readyClosed := false
		for {
			var m proto.MeshMsg
			if err := wsCtrlB.ReadJSON(&m); err != nil {
				return
			}
			if m.Type == "mesh_state" && !readyClosed {
				close(bReadyCh)
				readyClosed = true
			}
			if m.Type == "relay_accept" {
				acceptCh <- m
				return
			}
		}
	}()

	select {
	case <-bReadyCh:
	case <-time.After(2 * time.Second):
		t.Fatal("B did not receive initial mesh_state")
	}

	sid := "test-pair-session-123"
	if err := wsCtrlA.WriteJSON(proto.MeshMsg{
		Type:           "relay_open",
		TargetDeviceID: devB.ID,
		SessionID:      sid,
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case m := <-acceptCh:
		if m.FromDeviceID != devA.ID || m.SessionID != sid {
			t.Fatalf("unexpected relay_accept: %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive relay_accept on B")
	}

	// Pair both sides over /api/mesh/relay
	wsRelA, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/relay?sid="+sid, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	defer wsRelA.Close()

	wsRelB, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/relay?sid="+sid, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	defer wsRelB.Close()

	for name, ws := range map[string]*websocket.Conn{"A": wsRelA, "B": wsRelB} {
		mt, data, err := ws.ReadMessage()
		if err != nil || mt != websocket.TextMessage || string(data) != proto.TunnelReady {
			t.Fatalf("%s ready failed: mt=%d data=%q err=%v", name, mt, string(data), err)
		}
	}

	sessA, err := yamux.Client(proto.NewWSConn(wsRelA), yamux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sessA.Close()
	sessB, err := yamux.Server(proto.NewWSConn(wsRelB), yamux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sessB.Close()

	// Verify BOTH directions work over the same yamux session (A->B and B->A)
	echoLoop := func(s *yamux.Session, prefix string) {
		for {
			st, err := s.AcceptStream()
			if err != nil {
				return
			}
			go func(rwc io.ReadWriteCloser) {
				defer rwc.Close()
				svc, err := proto.ReadStreamHeader(rwc, accKey)
				if err != nil {
					return
				}
				_, _ = rwc.Write([]byte(prefix + ":" + svc))
			}(st)
		}
	}
	go echoLoop(sessA, "fromA")
	go echoLoop(sessB, "fromB")

	checkDir := func(opener *yamux.Session, svc, want string) {
		st, err := opener.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		if err := proto.WriteStreamHeader(st, accKey, svc); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
		got, err := io.ReadAll(st)
		if err != nil || string(got) != want {
			t.Fatalf("got %q want %q err=%v", string(got), want, err)
		}
	}
	checkDir(sessA, "ssh", "fromB:ssh")
	checkDir(sessB, "rdp", "fromA:rdp")
}

func TestRepunchRequiresNonDisruptiveClient(t *testing.T) {
	srv, _, base := newTestServer(t)
	u, err := srv.store.AuthenticateUser("admin", "adminpass123")
	if err != nil {
		t.Fatal(err)
	}
	dev, token, _, err := srv.store.BindDevice(u.ID, "Home", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	login, err := http.Post(base+"/api/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"adminpass123"}`))
	if err != nil {
		t.Fatal(err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusOK || len(login.Cookies()) == 0 {
		t.Fatalf("login failed with status %d", login.StatusCode)
	}
	wsURL := "ws" + strings.TrimPrefix(base, "http") + "/api/mesh/ws"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": {"Bearer " + token}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var msg proto.MeshMsg
	if err := ws.ReadJSON(&msg); err != nil || msg.Type != "mesh_state" {
		t.Fatalf("initial mesh state: %q, %v", msg.Type, err)
	}
	request := func(wantStatus int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base+"/api/devices/"+dev.ID+"/repunch", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(login.Cookies()[0])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("repunch status %d, want %d", resp.StatusCode, wantStatus)
		}
	}
	request(http.StatusConflict)
	if err := ws.WriteJSON(proto.MeshMsg{Type: "hello", RepunchSafe: true}); err != nil {
		t.Fatal(err)
	}
	if err := ws.ReadJSON(&msg); err != nil || msg.Type != "mesh_state" {
		t.Fatalf("mesh state after hello: %q, %v", msg.Type, err)
	}
	request(http.StatusOK)
	if err := ws.ReadJSON(&msg); err != nil || msg.Type != "repunch" {
		t.Fatalf("repunch delivery: %q, %v", msg.Type, err)
	}
}

func TestLinkConnectedSinceTracking(t *testing.T) {
	srv, _, base := newTestServer(t)
	u, err := srv.store.AuthenticateUser("admin", "adminpass123")
	if err != nil {
		t.Fatal(err)
	}
	devA, tokA, _, err := srv.store.BindDevice(u.ID, "Home", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, _, _, err := srv.store.BindDevice(u.ID, "Office", "windows", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	wsURL := "ws" + strings.TrimPrefix(base, "http") + "/api/mesh/ws"
	wsA, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": {"Bearer " + tokA}})
	if err != nil {
		t.Fatal(err)
	}
	defer wsA.Close()

	waitLink := func(wantMode string, wantSince int64) proto.LinkStatus {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			for _, p := range srv.buildPeersInfo(u.ID) {
				if p.ID != devA.ID {
					continue
				}
				if p.ConnectedAt <= 0 {
					continue
				}
				for _, lk := range p.Links {
					if lk.PeerID == devB.ID && lk.Mode == wantMode && (wantSince < 0 || lk.ConnectedSince == wantSince) {
						return lk
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for mode=%s since=%d", wantMode, wantSince)
		return proto.LinkStatus{}
	}

	// 1. Client omits ConnectedSince -> server assigns fallback timestamp and preserves it on identical mode.
	if err := wsA.WriteJSON(proto.MeshMsg{
		Type: "status_report",
		Links: []proto.LinkStatus{{
			PeerID:    devB.ID,
			Mode:      "p2p",
			RTTMs:     18,
			RemoteUDP: "1.2.3.4:5678",
		}},
	}); err != nil {
		t.Fatal(err)
	}
	first := waitLink("p2p", -1)
	if first.ConnectedSince <= 0 {
		t.Fatalf("expected fallback ConnectedSince > 0, got %d", first.ConnectedSince)
	}

	// 2. Client explicitly reports ConnectedSince -> server trusts it.
	explicitSince := time.Now().Add(-15 * time.Minute).Unix()
	if err := wsA.WriteJSON(proto.MeshMsg{
		Type: "status_report",
		Links: []proto.LinkStatus{{
			PeerID:         devB.ID,
			Mode:           "p2p",
			RTTMs:          16,
			RemoteUDP:      "1.2.3.4:5678",
			ConnectedSince: explicitSince,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	second := waitLink("p2p", explicitSince)
	if second.ConnectedSince != explicitSince {
		t.Fatalf("expected explicit ConnectedSince=%d, got %d", explicitSince, second.ConnectedSince)
	}

	// 3. Link drops to idle -> ConnectedSince clears to 0.
	if err := wsA.WriteJSON(proto.MeshMsg{
		Type:  "status_report",
		Links: []proto.LinkStatus{{PeerID: devB.ID, Mode: "idle"}},
	}); err != nil {
		t.Fatal(err)
	}
	third := waitLink("idle", 0)
	if third.ConnectedSince != 0 {
		t.Fatalf("expected ConnectedSince=0 on idle, got %d", third.ConnectedSince)
	}
}

func TestSanitizeLinkAttempts(t *testing.T) {
	if got := sanitizeLinkAttempts(nil); got != nil {
		t.Fatalf("nil input should stay nil, got %+v", got)
	}

	longErr := strings.Repeat("错", maxAttemptErrorRune+30)
	in := []proto.PathAttempt{
		{Kind: "host", Network: "udp4", Addr: "192.168.1.20:41001", Result: "ok"},
		{Kind: "srflx", Network: "udp4", Addr: "203.0.113.10:41001", Result: "skipped"},
		{Kind: "learned", Network: "udp6", Addr: "[2001:db8::10]:41001", Result: "failed", Error: longErr},
		// Dropped: unknown kind, unknown network, unknown result, bad address.
		{Kind: "prflx", Network: "udp4", Addr: "203.0.113.10:1", Result: "ok"},
		{Kind: "host", Network: "tcp4", Addr: "192.168.1.20:1", Result: "ok"},
		{Kind: "host", Network: "udp4", Addr: "192.168.1.20:1", Result: "maybe"},
		{Kind: "host", Network: "udp4", Addr: "example.com:1234", Result: "ok"},
		{Kind: "host", Network: "udp4", Addr: strings.Repeat("1", maxAttemptAddrLen+1), Result: "ok"},
		// An error on a non-failed attempt is meaningless and must be cleared.
		{Kind: "other", Network: "", Addr: "", Result: "ok", Error: "ignored"},
	}
	got := sanitizeLinkAttempts(in)
	if len(got) != 4 {
		t.Fatalf("expected 4 kept attempts, got %d: %+v", len(got), got)
	}
	if got[0].Kind != "host" || got[0].Result != "ok" {
		t.Fatalf("first attempt altered: %+v", got[0])
	}
	if got[2].Kind != "learned" || got[2].Result != "failed" {
		t.Fatalf("third attempt altered: %+v", got[2])
	}
	if n := len([]rune(got[2].Error)); n != maxAttemptErrorRune {
		t.Fatalf("error should be truncated to %d runes, got %d", maxAttemptErrorRune, n)
	}
	if got[3].Kind != "other" || got[3].Error != "" {
		t.Fatalf("error on a non-failed attempt should be cleared: %+v", got[3])
	}

	overLimit := make([]proto.PathAttempt, maxLinkAttempts+10)
	for i := range overLimit {
		overLimit[i] = proto.PathAttempt{Kind: "host", Network: "udp4", Addr: "192.168.1.20:1", Result: "skipped"}
	}
	if n := len(sanitizeLinkAttempts(overLimit)); n != maxLinkAttempts {
		t.Fatalf("expected attempts capped at %d, got %d", maxLinkAttempts, n)
	}
	if got := sanitizeLinkAttempts([]proto.PathAttempt{{Kind: "bogus", Result: "ok"}}); got != nil {
		t.Fatalf("all-invalid input should yield nil, got %+v", got)
	}
}

func TestSanitizeRTTHistory(t *testing.T) {
	if got := sanitizeRTTHistory(nil); got != nil {
		t.Fatalf("nil input should stay nil, got %+v", got)
	}
	got := sanitizeRTTHistory([]int{0, -3, 12, 40, maxRTTHistoryMs + 1, 7})
	want := []int{12, 40, 7}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	overLimit := make([]int, maxRTTHistorySamples+5)
	for i := range overLimit {
		overLimit[i] = i + 1
	}
	trimmed := sanitizeRTTHistory(overLimit)
	if len(trimmed) != maxRTTHistorySamples {
		t.Fatalf("expected %d samples, got %d", maxRTTHistorySamples, len(trimmed))
	}
	if trimmed[0] != 6 || trimmed[len(trimmed)-1] != maxRTTHistorySamples+5 {
		t.Fatalf("expected the newest samples to be kept, got %v", trimmed)
	}
	if got := sanitizeRTTHistory([]int{0, -1, maxRTTHistoryMs + 1}); got != nil {
		t.Fatalf("all-invalid input should yield nil, got %+v", got)
	}
}

func TestStatusReportDerivesPathKindAndKeepsAttempts(t *testing.T) {
	srv, _, base := newTestServer(t)
	u, err := srv.store.AuthenticateUser("admin", "adminpass123")
	if err != nil {
		t.Fatal(err)
	}
	devA, tokA, _, err := srv.store.BindDevice(u.ID, "Home", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, _, _, err := srv.store.BindDevice(u.ID, "Office", "windows", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	wsURL := "ws" + strings.TrimPrefix(base, "http") + "/api/mesh/ws"
	wsA, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": {"Bearer " + tokA}})
	if err != nil {
		t.Fatal(err)
	}
	defer wsA.Close()

	linkFromA := func(peerID string, match func(proto.LinkStatus) bool) proto.LinkStatus {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			for _, p := range srv.buildPeersInfo(u.ID) {
				if p.ID != devA.ID || p.ConnectedAt <= 0 {
					continue
				}
				for _, lk := range p.Links {
					if lk.PeerID == peerID && match(lk) {
						return lk
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for link %s", peerID)
		return proto.LinkStatus{}
	}

	report := func(lk proto.LinkStatus) {
		t.Helper()
		if err := wsA.WriteJSON(proto.MeshMsg{Type: "status_report", Links: []proto.LinkStatus{lk}}); err != nil {
			t.Fatal(err)
		}
	}

	// A private remote address is a LAN path, whatever the client claims.
	report(proto.LinkStatus{
		PeerID:     devB.ID,
		Mode:       "p2p",
		RTTMs:      3,
		RemoteUDP:  "192.168.1.20:41001",
		PathKind:   "public",
		AttemptsAt: time.Now().Unix(),
		Attempts: []proto.PathAttempt{
			{Kind: "host", Network: "udp4", Addr: "192.168.1.20:41001", Result: "ok"},
			{Kind: "srflx", Network: "udp4", Addr: "203.0.113.10:41001", Result: "skipped"},
		},
		RTTHistory: []int{3, 4, 3},
	})
	lan := linkFromA(devB.ID, func(lk proto.LinkStatus) bool {
		return lk.Mode == "p2p" && len(lk.Attempts) == 2
	})
	if lan.PathKind != "lan" {
		t.Fatalf("expected server-derived path kind lan, got %q", lan.PathKind)
	}
	if len(lan.Attempts) != 2 || lan.Attempts[0].Result != "ok" || lan.Attempts[1].Result != "skipped" {
		t.Fatalf("unexpected attempts: %+v", lan.Attempts)
	}
	// Candidate path kinds are derived by the server as well, not taken from
	// the client.
	if lan.Attempts[0].PathKind != "lan" || lan.Attempts[1].PathKind != "public" {
		t.Fatalf("expected server-derived attempt path kinds, got %+v", lan.Attempts)
	}
	if lan.AttemptsAt <= 0 {
		t.Fatalf("expected attempts timestamp to be kept, got %d", lan.AttemptsAt)
	}
	if len(lan.RTTHistory) != 3 {
		t.Fatalf("expected 3 RTT samples, got %v", lan.RTTHistory)
	}

	// A global IPv6 remote address is an IPv6 path.
	report(proto.LinkStatus{PeerID: devB.ID, Mode: "p2p", RTTMs: 9, RemoteUDP: "[2001:db8::10]:41001"})
	if got := linkFromA(devB.ID, func(lk proto.LinkStatus) bool { return lk.PathKind == "ipv6" }); got.PathKind != "ipv6" {
		t.Fatalf("expected path kind ipv6, got %q", got.PathKind)
	}

	// A relay link has no direct path, but it keeps the punch records that
	// explain why it fell back.
	report(proto.LinkStatus{
		PeerID:     devB.ID,
		Mode:       "relay",
		RTTMs:      48,
		PathKind:   "lan",
		AttemptsAt: time.Now().Unix(),
		Attempts:   []proto.PathAttempt{{Kind: "host", Network: "udp4", Addr: "192.168.1.20:41001", Result: "ok"}},
		RTTHistory: []int{48, 50},
	})
	relayed := linkFromA(devB.ID, func(lk proto.LinkStatus) bool { return lk.Mode == "relay" })
	if relayed.PathKind != "" {
		t.Fatalf("relay link should have no direct path kind, got %q", relayed.PathKind)
	}
	if len(relayed.Attempts) != 1 || relayed.AttemptsAt <= 0 {
		t.Fatalf("relay link should keep its punch records: %+v", relayed)
	}
	if len(relayed.RTTHistory) != 2 {
		t.Fatalf("relay link should keep its RTT history, got %v", relayed.RTTHistory)
	}

	// A future timestamp is not trustworthy, so it is dropped while the
	// records themselves stay visible with an unknown time.
	report(proto.LinkStatus{
		PeerID:     devB.ID,
		Mode:       "p2p",
		RTTMs:      7,
		RemoteUDP:  "203.0.113.10:41001",
		AttemptsAt: time.Now().Add(time.Hour).Unix(),
		Attempts:   []proto.PathAttempt{{Kind: "srflx", Network: "udp4", Addr: "203.0.113.10:41001", Result: "ok"}},
	})
	future := linkFromA(devB.ID, func(lk proto.LinkStatus) bool { return lk.Mode == "p2p" && lk.PathKind == "public" })
	if future.PathKind != "public" {
		t.Fatalf("expected path kind public, got %q", future.PathKind)
	}
	if future.AttemptsAt != 0 {
		t.Fatalf("expected a future attempts timestamp to be dropped, got %d", future.AttemptsAt)
	}
}

func TestServerDeviceRolesAndLinkControl(t *testing.T) {
	srv, ts, base := newTestServer(t)

	// Login as admin
	resp, err := http.Post(base+"/api/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"adminpass123"}`))
	if err != nil {
		t.Fatal(err)
	}
	sessCookie := resp.Cookies()[0]
	resp.Body.Close()

	u, err := srv.store.AuthenticateUser("admin", "adminpass123")
	if err != nil {
		t.Fatal(err)
	}
	devA, tokA, _, err := srv.store.BindDevice(u.ID, "Win-A", "windows", "amd64", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, tokB, _, err := srv.store.BindDevice(u.ID, "Linux-B", "linux", "amd64", "2.2.2.2")
	if err != nil {
		t.Fatal(err)
	}

	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http") + "/_p2p"
	dialMesh := func(tok string) *websocket.Conn {
		t.Helper()
		hdr := http.Header{"Authorization": []string{"Bearer " + tok}}
		ws, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/ws", hdr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ws.Close() })
		return ws
	}
	wsA := dialMesh(tokA)
	wsB := dialMesh(tokB)

	_ = wsA.WriteJSON(proto.MeshMsg{Type: "hello", CertSHA256: "certA"})
	_ = wsB.WriteJSON(proto.MeshMsg{Type: "hello", CertSHA256: "certB"})

	authedReq := func(method, path, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(sessCookie)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 1. Update roles via PATCH /api/devices/:id
	res := authedReq(http.MethodPatch, "/api/devices/"+devA.ID, `{"role":"connector"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("set A connector got %d", res.StatusCode)
	}
	res = authedReq(http.MethodPatch, "/api/devices/"+devB.ID, `{"role":"target"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("set B target got %d", res.StatusCode)
	}
	res = authedReq(http.MethodPatch, "/api/devices/"+devA.ID, `{"role":"bogus"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid role got %d want 400", res.StatusCode)
	}

	// 2. Establish an active 443 WSS relay bridge between A and B
	sid := "sid-active-cut"
	hdrA := http.Header{"Authorization": []string{"Bearer " + tokA}}
	hdrB := http.Header{"Authorization": []string{"Bearer " + tokB}}
	relayA, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/relay?sid="+sid+"&target="+devB.ID, hdrA)
	if err != nil {
		t.Fatalf("dial relay A failed: %v", err)
	}
	defer relayA.Close()
	relayB, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/relay?sid="+sid, hdrB)
	if err != nil {
		t.Fatalf("dial relay B failed: %v", err)
	}
	defer relayB.Close()

	// Wait for TunnelReady on both ends
	for _, rw := range []*websocket.Conn{relayA, relayB} {
		_ = rw.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, msg, err := rw.ReadMessage()
		if err != nil || string(msg) != proto.TunnelReady {
			t.Fatalf("expected tunnel ready, got %q err=%v", string(msg), err)
		}
	}

	// 3. Disconnect A <-> B via POST /api/links/control -> active relay bridge MUST close promptly
	res = authedReq(http.MethodPost, "/api/links/control", `{"action":"disconnect","device_id":"`+devA.ID+`","peer_device_id":"`+devB.ID+`"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("link disconnect got %d", res.StatusCode)
	}

	_ = relayA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := relayA.ReadMessage(); err == nil {
		t.Fatal("expected active relayA websocket to be closed by server after disconnect")
	}

	// New relay dial must be forbidden (403) while disconnected
	_, rResp, rErr := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/relay?sid=sid-blocked&target="+devB.ID, hdrA)
	if rErr == nil || rResp == nil || rResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disconnected relay dial, err=%v resp=%v", rErr, rResp)
	}

	// Speed test must also reject while disconnected
	res = authedReq(http.MethodPost, "/api/speedtest", `{"source_device_id":"`+devA.ID+`","target_device_id":"`+devB.ID+`"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 speedtest while disconnected, got %d", res.StatusCode)
	}

	// 4. Client-originated link_control reconnect over WS restores link
	if err := wsA.WriteJSON(proto.MeshMsg{Type: "link_control", Action: "reconnect", PeerDeviceID: devB.ID}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, disc := srv.store.CheckPairLinkPolicy(u.ID, devA.ID, devB.ID); !disc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if _, _, disc := srv.store.CheckPairLinkPolicy(u.ID, devA.ID, devB.ID); disc {
		t.Fatal("expected client WS link_control reconnect to clear disconnect state")
	}

	// 5. Switching B to connector makes A <-> B role-incompatible and blocks relay & speedtest
	res = authedReq(http.MethodPatch, "/api/devices/"+devB.ID, `{"role":"connector"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("set B connector got %d", res.StatusCode)
	}
	_, rResp2, rErr2 := websocket.DefaultDialer.Dial(wsBase+"/api/mesh/relay?sid=sid-role-block&target="+devB.ID, hdrA)
	if rErr2 == nil || rResp2 == nil || rResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for role-incompatible relay dial, err=%v resp=%v", rErr2, rResp2)
	}
	res = authedReq(http.MethodPost, "/api/speedtest", `{"source_device_id":"`+devA.ID+`","target_device_id":"`+devB.ID+`"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 speedtest for role-incompatible pair, got %d", res.StatusCode)
	}
}
