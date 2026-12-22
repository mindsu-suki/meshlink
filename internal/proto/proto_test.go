package proto

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestParseSTUNIPv6XORMappedAddress(t *testing.T) {
	txID := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	ip := net.ParseIP("2001:db8::1234").To16()
	port := uint16(54321)
	magic := []byte{0x21, 0x12, 0xa4, 0x42}
	attr := make([]byte, 24)
	binary.BigEndian.PutUint16(attr[0:2], 0x0020)
	binary.BigEndian.PutUint16(attr[2:4], 20)
	attr[4] = 0
	attr[5] = 2
	binary.BigEndian.PutUint16(attr[6:8], port^0x2112)
	for i := range ip {
		var mask byte
		if i < len(magic) {
			mask = magic[i]
		} else {
			mask = txID[i-len(magic)]
		}
		attr[8+i] = ip[i] ^ mask
	}
	resp := make([]byte, 20+len(attr))
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(resp[4:8], 0x2112A442)
	copy(resp[8:20], txID)
	copy(resp[20:], attr)

	got, err := parseSTUNResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	host, gotPort, err := net.SplitHostPort(got)
	if err != nil {
		t.Fatalf("invalid mapped IPv6 address %q: %v", got, err)
	}
	if host != "2001:db8::1234" || gotPort != "54321" {
		t.Fatalf("unexpected mapped address %q", got)
	}
}

func TestStreamHeaderAuth(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteStreamHeader(&buf, "secret-token", "127.0.0.1:22"); err != nil {
		t.Fatal(err)
	}
	target, err := ReadStreamHeader(bytes.NewReader(buf.Bytes()), "secret-token")
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if target != "127.0.0.1:22" {
		t.Fatalf("got target %q", target)
	}
	if _, err := ReadStreamHeader(bytes.NewReader(buf.Bytes()), "wrong-token"); err == nil {
		t.Fatal("expected auth failure for wrong token")
	}
}

func TestMuxPacketConnSTUNAndMTLSQUIC(t *testing.T) {
	token := "test-token-123"

	// 1. Client-side MuxPacketConn BEFORE tr.Dial (no Listen) must still succeed STUN
	rawClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	muxClient := NewMuxPacketConn(rawClient, token)
	defer muxClient.Close()
	trClient := &quic.Transport{Conn: muxClient}
	defer trClient.Close()

	clientPub, summary, err := muxClient.ProbeNATMapping(nil, 3*time.Second)
	if err != nil || clientPub == "" {
		t.Fatalf("client-mode STUN failed: addr=%q err=%v", clientPub, err)
	}
	t.Logf("client-mode STUN ok: %s [%s]", clientPub, summary)

	// 2. Agent-side MuxPacketConn WITH active tr.Listen must still succeed STUN
	rawAgent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	muxAgent := NewMuxPacketConn(rawAgent, token)
	defer muxAgent.Close()
	trAgent := &quic.Transport{Conn: muxAgent}
	defer trAgent.Close()

	agentCert, agentCertHex, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	clientCert, clientCertHex, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	rogueCert, _, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}

	ql, err := trAgent.Listen(ServerTLSConfig(agentCert, func() string { return clientCertHex }), &quic.Config{
		KeepAlivePeriod: 10 * time.Second,
		MaxIdleTimeout:  30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	agentPub, err := muxAgent.DiscoverPublicUDP(nil, 3*time.Second)
	if err != nil || agentPub == "" {
		t.Fatalf("agent-mode STUN failed: addr=%q err=%v", agentPub, err)
	}
	t.Logf("agent-mode STUN ok: %s", agentPub)

	// Start agent accept loop to track accepted connections
	acceptedCount := 0
	go func() {
		for {
			conn, err := ql.Accept(context.Background())
			if err != nil {
				return
			}
			acceptedCount++
			go func(c quic.Connection) {
				st, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				defer st.Close()
				target, err := ReadStreamHeader(st, token)
				if err != nil {
					return
				}
				_, _ = st.Write([]byte("echo:" + target))
			}(conn)
		}
	}()

	// 3. Test punch packet interception while QUIC is listening
	muxAgent.SetPunchNonce("nonce1")
	agentLocal := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: rawAgent.LocalAddr().(*net.UDPAddr).Port}
	if _, err := muxClient.WriteUDP(MakePunchPacket(token, "nonce1"), agentLocal); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-muxAgent.PunchEvents():
		if ev.Nonce != "nonce1" || ev.Addr == nil {
			t.Fatalf("unexpected punch event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive punch packet")
	}

	// 4. Test unauthorized rogue client is REJECTED by server mTLS
	rawRogue, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	muxRogue := NewMuxPacketConn(rawRogue, token)
	defer muxRogue.Close()
	trRogue := &quic.Transport{Conn: muxRogue}
	defer trRogue.Close()

	ctxRogue, cancelRogue := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRogue()
	if conn, err := trRogue.Dial(ctxRogue, agentLocal, ClientTLSConfig(rogueCert, agentCertHex), nil); err == nil {
		// In TLS 1.3 QUIC, client Dial can return before server finishes verifying client cert.
		// Server MUST immediately reject and close the connection with CRYPTO_ERROR.
		select {
		case <-conn.Context().Done():
			t.Logf("rogue client rejected as expected: %v", context.Cause(conn.Context()))
		case <-time.After(1 * time.Second):
			_ = conn.CloseWithError(0, "timeout")
			t.Fatal("rogue client connection was NOT closed by server mTLS")
		}
	}
	if acceptedCount != 0 {
		t.Fatalf("server accepted %d unauthorized connection(s)", acceptedCount)
	}

	// 5. Test authorized client succeeds mTLS QUIC + echo stream
	ctxOK, cancelOK := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelOK()
	conn, err := trClient.Dial(ctxOK, agentLocal, ClientTLSConfig(clientCert, agentCertHex), nil)
	if err != nil {
		t.Fatalf("authorized mTLS QUIC dial failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	st, err := conn.OpenStreamSync(ctxOK)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteStreamHeader(st, token, "127.0.0.1:22"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	resp, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp) != "echo:127.0.0.1:22" {
		t.Fatalf("unexpected response: %q", string(resp))
	}
}

func TestSpeedTestAndPingProtocol(t *testing.T) {
	// 1. Ping stream
	p1, p2 := net.Pipe()
	go ServePingStream(p2)
	d, err := MeasureStreamPing(p1)
	if err != nil || d <= 0 {
		t.Fatalf("MeasureStreamPing failed: d=%v err=%v", d, err)
	}

	// 2. Full bidirectional speed test
	s1, s2 := net.Pipe()
	go ServeSpeedStream(s2)

	var phases []string
	final := RunSpeedTestClient(
		context.Background(),
		s1,
		"st_test",
		"devA",
		"devB",
		"p2p",
		600*time.Millisecond,
		func(u SpeedTestUpdate) {
			phases = append(phases, u.Phase)
		},
	)
	if final.Phase != "done" {
		t.Fatalf("expected phase=done, got %+v", final)
	}
	if final.UploadMbps <= 0 || final.DownloadMbps <= 0 || final.BytesSent <= 0 || final.BytesRecv <= 0 {
		t.Fatalf("expected positive throughput, got %+v", final)
	}
	if len(phases) < 6 {
		t.Fatalf("expected streaming progress updates, got %d (%v)", len(phases), phases)
	}
	t.Logf("speedtest ok: rtt=%.2fms ul=%.1fMbps dl=%.1fMbps updates=%d",
		final.RTTMs, final.UploadMbps, final.DownloadMbps, len(phases))
}

func TestMuxPacketConnBuffersPoolAndSetToken(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	mux := NewMuxPacketConn(raw, "tok-v1")
	defer mux.Close()

	var pc net.PacketConn = mux
	rb, ok := pc.(interface{ SetReadBuffer(int) error })
	if !ok {
		t.Fatal("MuxPacketConn must implement SetReadBuffer for quic-go")
	}
	wb, ok := pc.(interface{ SetWriteBuffer(int) error })
	if !ok {
		t.Fatal("MuxPacketConn must implement SetWriteBuffer for quic-go")
	}
	if err := rb.SetReadBuffer(2 * 1024 * 1024); err != nil {
		t.Fatalf("SetReadBuffer failed: %v", err)
	}
	if err := wb.SetWriteBuffer(2 * 1024 * 1024); err != nil {
		t.Fatalf("SetWriteBuffer failed: %v", err)
	}

	// Verify SetToken updates HMAC punch verification cleanly
	mux.SetToken("tok-v2")
	mux.AddPunchNonce("nonce-v2", time.Minute)
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	dst := raw.LocalAddr().(*net.UDPAddr)

	if _, err := sender.WriteToUDP(MakePunchPacket("tok-v2", "nonce-v2"), dst); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-mux.PunchEvents():
		if ev.Nonce != "nonce-v2" {
			t.Fatalf("unexpected nonce %q", ev.Nonce)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive punch after SetToken")
	}

	// Verify pooled QUIC datagrams round-trip intact
	payload := bytes.Repeat([]byte{0xab}, 1200)
	const burst = 64
	for i := 0; i < burst; i++ {
		if _, err := sender.WriteToUDP(payload, dst); err != nil {
			t.Fatal(err)
		}
	}
	readBuf := make([]byte, 2048)
	_ = mux.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < burst; i++ {
		n, _, err := mux.ReadFrom(readBuf)
		if err != nil {
			t.Fatalf("ReadFrom #%d failed: %v", i, err)
		}
		if n != len(payload) || !bytes.Equal(readBuf[:n], payload) {
			t.Fatalf("payload mismatch on packet #%d (len=%d)", i, n)
		}
	}
	if dropped := mux.DroppedQUICPackets(); dropped != 0 {
		t.Fatalf("unexpected dropped QUIC packets: %d", dropped)
	}
}

func TestClassifyPathKind(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"192.168.1.20:41001", "lan"},
		{"10.1.2.3:5000", "lan"},
		{"172.20.0.4:5000", "lan"},
		{"169.254.10.1:5000", "lan"},
		{"127.0.0.1:5000", "lan"},
		{"203.0.113.10:41001", "public"},
		{"8.8.8.8:53", "public"},
		{"[2001:db8::10]:41001", "ipv6"},
		{"2001:db8::10", "ipv6"},
		{"[fe80::1]:5000", ""},
		{"[fd00::1]:5000", ""},
		{"not-an-address", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := ClassifyPathKind(c.addr); got != c.want {
			t.Errorf("ClassifyPathKind(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

func TestDeviceRoleHelpers(t *testing.T) {
	if NormalizeDeviceRole("") != RoleBoth || NormalizeDeviceRole("unknown") != RoleBoth {
		t.Fatal("empty/unknown role must normalize to both")
	}
	if !ValidDeviceRole(RoleBoth) || !ValidDeviceRole(RoleConnector) || !ValidDeviceRole(RoleTarget) || ValidDeviceRole("invalid") {
		t.Fatal("ValidDeviceRole returned unexpected result")
	}

	type pairCase struct {
		a, b       string
		wantLink   bool
		wantAccess bool // a -> b
	}
	cases := []pairCase{
		{RoleBoth, RoleBoth, true, true},
		{RoleBoth, RoleConnector, true, false},
		{RoleBoth, RoleTarget, true, true},
		{RoleConnector, RoleBoth, true, true},
		{RoleConnector, RoleConnector, false, false},
		{RoleConnector, RoleTarget, true, true},
		{RoleTarget, RoleBoth, true, false},
		{RoleTarget, RoleConnector, true, false},
		{RoleTarget, RoleTarget, false, false},
	}
	for _, tc := range cases {
		if got := CanDevicesLink(tc.a, tc.b); got != tc.wantLink {
			t.Errorf("CanDevicesLink(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.wantLink)
		}
		if got := CanDeviceAccess(tc.a, tc.b); got != tc.wantAccess {
			t.Errorf("CanDeviceAccess(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.wantAccess)
		}
	}
}
