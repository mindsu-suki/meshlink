package proto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
)

const (
	ALPNProtocol = "p2p-bridge-v1"
	PunchMagic   = "P2PP"
	TunnelReady  = "ready"

	RoleBoth      = "both"
	RoleConnector = "connector"
	RoleTarget    = "target"
)

func NormalizeDeviceRole(role string) string {
	switch role {
	case RoleConnector:
		return RoleConnector
	case RoleTarget:
		return RoleTarget
	default:
		return RoleBoth
	}
}

func ValidDeviceRole(role string) bool {
	return role == RoleBoth || role == RoleConnector || role == RoleTarget
}

func RoleCanConnect(role string) bool {
	r := NormalizeDeviceRole(role)
	return r == RoleBoth || r == RoleConnector
}

func RoleCanBeConnected(role string) bool {
	r := NormalizeDeviceRole(role)
	return r == RoleBoth || r == RoleTarget
}

func CanDeviceAccess(sourceRole, targetRole string) bool {
	return RoleCanConnect(sourceRole) && RoleCanBeConnected(targetRole)
}

func CanDevicesLink(roleA, roleB string) bool {
	return CanDeviceAccess(roleA, roleB) || CanDeviceAccess(roleB, roleA)
}

var DomesticSTUNServers = []string{
	"stun.chat.bilibili.com:3478",
	"stun.hitv.com:3478",
	"stun.douyucdn.cn:18000",
}

var FallbackSTUNServers = []string{
	"stun.cloudflare.com:3478",
	"stun.l.google.com:19302",
}

var DefaultSTUNServers = []string{
	"stun.chat.bilibili.com:3478",
	"stun.hitv.com:3478",
	"stun.douyucdn.cn:18000",
	"stun.cloudflare.com:3478",
	"stun.l.google.com:19302",
}

// Legacy v1 SignalMsg kept for transition compatibility.
type SignalMsg struct {
	Type         string `json:"type"`
	Role         string `json:"role,omitempty"`
	UDPAddr      string `json:"udp_addr,omitempty"`
	IPv6Addr     string `json:"ipv6_addr,omitempty"`
	CertSHA256   string `json:"cert_sha256,omitempty"`
	PeerOnline   bool   `json:"peer_online,omitempty"`
	PeerUDPAddr  string `json:"peer_udp_addr,omitempty"`
	PeerIPv6Addr string `json:"peer_ipv6_addr,omitempty"`
	PeerCert     string `json:"peer_cert,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
	TS           int64  `json:"ts,omitempty"`
}

// v2 Mesh protocol structures.
type ExposedService struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

type LinkStatus struct {
	PeerID         string `json:"peer_id"`
	Mode           string `json:"mode"`
	RTTMs          int    `json:"rtt_ms"`
	RemoteUDP      string `json:"remote_udp,omitempty"`
	ConnectedSince int64  `json:"connected_since,omitempty"`
	UpdatedAt      int64  `json:"updated_at"`
	// PathKind names the candidate family that carries a P2P link. The relay
	// server derives it from RemoteUDP with ClassifyPathKind so every client
	// classifies the same way: "lan", "ipv6" or "public". It is empty for
	// relay and idle links.
	PathKind string `json:"path_kind,omitempty"`
	// Attempts records the candidates tried during the last hole punch so the
	// console can explain why a link ended up direct or relayed.
	Attempts []PathAttempt `json:"attempts,omitempty"`
	// AttemptsAt is when the last hole punch ran, in Unix seconds.
	AttemptsAt int64 `json:"attempts_at,omitempty"`
	// RTTHistory holds the most recent RTT samples of the active link, oldest
	// first, in milliseconds. It starts over when the link switches between
	// direct and relayed, because those are different paths.
	RTTHistory []int `json:"rtt_history,omitempty"`
}

// PathAttempt is one candidate tried while establishing a direct link.
type PathAttempt struct {
	// Kind is "host" for an interface address, "srflx" for a STUN-reflected
	// address, "learned" for a source address seen on a punch packet and
	// "other" for anything a future client reports that this build cannot name.
	Kind    string `json:"kind"`
	Network string `json:"network,omitempty"`
	Addr    string `json:"addr,omitempty"`
	// PathKind is derived from Addr by the relay server with ClassifyPathKind,
	// so the console never has to classify addresses itself.
	PathKind string `json:"path_kind,omitempty"`
	// Result is "ok", "failed" or "skipped". A candidate is skipped when the
	// race ended before the dial could report, which is not a failure of that
	// path.
	Result string `json:"result"`
	Error  string `json:"error,omitempty"`
}

// ClassifyPathKind names the address family that carries a direct link:
// "lan" for a private IPv4 address, "ipv6" for a global unicast IPv6 address
// and "public" for any other routable IPv4 address. It returns "" when the
// address cannot be parsed.
func ClassifyPathKind(addr string) string {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.IsPrivate() || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
			return "lan"
		}
		return "public"
	}
	if ip.IsGlobalUnicast() && !ip.IsPrivate() {
		return "ipv6"
	}
	return ""
}

type ActiveListener struct {
	LocalAddr        string `json:"local_addr"`
	TargetDeviceID   string `json:"target_device_id"`
	TargetDeviceName string `json:"target_device_name"`
	ServiceName      string `json:"service_name"`
	Mode             string `json:"mode"`
	Auto             bool   `json:"auto"`
	RuleID           string `json:"rule_id,omitempty"`
}

type ForwardRuleDTO struct {
	ID             string `json:"id"`
	SourceDeviceID string `json:"source_device_id"`
	LocalAddr      string `json:"local_addr"`
	TargetDeviceID string `json:"target_device_id"`
	ServiceName    string `json:"service_name"`
	Enabled        bool   `json:"enabled"`
}

// Candidate is an authenticated signaling hint for a UDP/QUIC path. Host
// candidates are local interface addresses, while srflx candidates are the
// addresses learned from STUN.
type Candidate struct {
	Type     string `json:"type"`
	Network  string `json:"network"`
	Addr     string `json:"addr"`
	Priority uint32 `json:"priority"`
}

type PeerInfo struct {
	ID                string           `json:"id"`
	Name              string           `json:"name"`
	OS                string           `json:"os"`
	Arch              string           `json:"arch"`
	Role              string           `json:"role,omitempty"`
	Online            bool             `json:"online"`
	ConnectedAt       int64            `json:"connected_at,omitempty"`
	UDPAddr           string           `json:"udp_addr,omitempty"`
	IPv6Addr          string           `json:"ipv6_addr,omitempty"`
	Candidates        []Candidate      `json:"candidates,omitempty"`
	NATType           string           `json:"nat_type,omitempty"`
	CertSHA256        string           `json:"cert_sha256,omitempty"`
	AutoMap           bool             `json:"auto_map"`
	DisconnectAll     bool             `json:"disconnect_all,omitempty"`
	DisconnectedPeers []string         `json:"disconnected_peers,omitempty"`
	Exposed           []ExposedService `json:"exposed,omitempty"`
	Links             []LinkStatus     `json:"links,omitempty"`
	Listeners         []ActiveListener `json:"listeners,omitempty"`
	LastSeen          int64            `json:"last_seen"`
	LastIP            string           `json:"last_ip,omitempty"`
}

type MeshMsg struct {
	Type              string           `json:"type"`
	TS                int64            `json:"ts,omitempty"`
	OS                string           `json:"os,omitempty"`
	Arch              string           `json:"arch,omitempty"`
	RepunchSafe       bool             `json:"repunch_safe,omitempty"`
	UDPAddr           string           `json:"udp_addr,omitempty"`
	UDPAddrSet        bool             `json:"udp_addr_set,omitempty"`
	IPv6Addr          string           `json:"ipv6_addr,omitempty"`
	IPv6AddrSet       bool             `json:"ipv6_addr_set,omitempty"`
	Candidates        []Candidate      `json:"candidates,omitempty"`
	CandidatesSet     bool             `json:"candidates_set,omitempty"`
	NATType           string           `json:"nat_type,omitempty"`
	CertSHA256        string           `json:"cert_sha256,omitempty"`
	Exposed           []ExposedService `json:"exposed,omitempty"`
	Links             []LinkStatus     `json:"links,omitempty"`
	Listeners         []ActiveListener `json:"listeners,omitempty"`
	TargetDeviceID    string           `json:"target_device_id,omitempty"`
	FromDeviceID      string           `json:"from_device_id,omitempty"`
	PeerDeviceID      string           `json:"peer_device_id,omitempty"`
	PeerUDPAddr       string           `json:"peer_udp_addr,omitempty"`
	PeerIPv6Addr      string           `json:"peer_ipv6_addr,omitempty"`
	PeerCandidates    []Candidate      `json:"peer_candidates,omitempty"`
	PeerCert          string           `json:"peer_cert,omitempty"`
	InitiatorID       string           `json:"initiator_id,omitempty"`
	Nonce             string           `json:"nonce,omitempty"`
	SessionID         string           `json:"session_id,omitempty"`
	SelfDeviceID      string           `json:"self_device_id,omitempty"`
	SelfName          string           `json:"self_name,omitempty"`
	SelfRole          string           `json:"self_role,omitempty"`
	AutoMap           bool             `json:"auto_map,omitempty"`
	DisconnectAll     bool             `json:"disconnect_all,omitempty"`
	DisconnectedPeers []string         `json:"disconnected_peers,omitempty"`
	Action            string           `json:"action,omitempty"`
	All               bool             `json:"all,omitempty"`
	AccountKey        string           `json:"account_key,omitempty"`
	Peers             []PeerInfo       `json:"peers,omitempty"`
	Rules             []ForwardRuleDTO `json:"rules,omitempty"`
	Reason            string           `json:"reason,omitempty"`
	SpeedTestID       string           `json:"speed_test_id,omitempty"`
	DurationMs        int              `json:"duration_ms,omitempty"`
	SpeedUpdate       *SpeedTestUpdate `json:"speed_update,omitempty"`
}

func streamHMAC(token, target string) []byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("stream:"))
	mac.Write([]byte(target))
	return mac.Sum(nil)
}

func WriteStreamHeader(w io.Writer, token, target string) error {
	if len(target) == 0 || len(target) > 256 {
		return fmt.Errorf("invalid target length: %d", len(target))
	}
	tag := streamHMAC(token, target)
	buf := make([]byte, 2+len(target)+len(tag))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(target)))
	copy(buf[2:2+len(target)], target)
	copy(buf[2+len(target):], tag)
	_, err := w.Write(buf)
	return err
}

func ReadStreamHeader(r io.Reader, token string) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint16(hdr[:])
	if n == 0 || n > 256 {
		return "", fmt.Errorf("invalid target length: %d", n)
	}
	payload := make([]byte, int(n)+sha256.Size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	target := string(payload[:n])
	gotTag := payload[n:]
	wantTag := streamHMAC(token, target)
	if !hmac.Equal(gotTag, wantTag) {
		return "", errors.New("stream auth failed")
	}
	return target, nil
}

func GenerateSelfSignedCert() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return cert, hex.EncodeToString(sum[:]), nil
}

func CertFingerprintHex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func ClientTLSConfig(clientCert tls.Certificate, expectedPeerCertHex string) *tls.Config {
	return &tls.Config{
		Certificates:       []tls.Certificate{clientCert},
		InsecureSkipVerify: true,
		NextProtos:         []string{ALPNProtocol},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if expectedPeerCertHex == "" {
				return errors.New("missing expected peer certificate fingerprint")
			}
			if len(rawCerts) == 0 {
				return errors.New("no peer certificate")
			}
			got := CertFingerprintHex(rawCerts[0])
			if got != expectedPeerCertHex {
				return fmt.Errorf("certificate fingerprint mismatch: got %s want %s", got, expectedPeerCertHex)
			}
			return nil
		},
	}
}

func ServerTLSConfig(serverCert tls.Certificate, expectedClientCert func() string) *tls.Config {
	return ServerTLSConfigMulti(serverCert, func(certHex string) bool {
		want := expectedClientCert()
		return want != "" && certHex == want
	})
}

func ServerTLSConfigMulti(serverCert tls.Certificate, isAllowedPeerCert func(certHex string) bool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{ALPNProtocol},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("client certificate required")
			}
			got := CertFingerprintHex(rawCerts[0])
			if !isAllowedPeerCert(got) {
				return fmt.Errorf("unauthorized peer certificate: %s", got)
			}
			return nil
		},
	}
}

func punchTag(token, nonce string) [8]byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(nonce))
	var tag [8]byte
	copy(tag[:], mac.Sum(nil)[:8])
	return tag
}

func MakePunchPacket(token, nonce string) []byte {
	tag := punchTag(token, nonce)
	pkt := make([]byte, 0, len(PunchMagic)+len(tag))
	pkt = append(pkt, PunchMagic...)
	pkt = append(pkt, tag[:]...)
	return pkt
}

func IsPunchPacket(b []byte, token, nonce string) bool {
	if len(b) != len(PunchMagic)+8 || string(b[:4]) != PunchMagic {
		return false
	}
	if token == "" || nonce == "" {
		return false
	}
	expected := MakePunchPacket(token, nonce)
	return hmac.Equal(b, expected)
}

const (
	defaultUDPBufferSize = 4 * 1024 * 1024
	muxPoolBufSize       = 2048
	muxQUICQueueSize     = 4096
)

var muxPacketPool = sync.Pool{
	New: func() any {
		b := make([]byte, muxPoolBufSize)
		return &b
	},
}

type udpPacket struct {
	data    []byte
	poolBuf *[]byte
	addr    net.Addr
}

type PunchEvent struct {
	Addr  *net.UDPAddr
	Nonce string
}

type punchEntry struct {
	nonce     string
	expiresAt time.Time
}

// MuxPacketConn implements net.PacketConn WITHOUT embedding *net.UDPConn so
// quic-go cannot bypass ReadFrom via SyscallConn/ReadMsgUDP. An internal read
// loop continuously demultiplexes STUN, multi-peer punch, and QUIC packets.
type MuxPacketConn struct {
	conn      *net.UDPConn
	stunCh    chan udpPacket
	punchCh   chan PunchEvent
	quicCh    chan udpPacket
	closedCh  chan struct{}
	closeOnce sync.Once
	dropped   atomic.Uint64

	stunMu       sync.Mutex
	mu           sync.Mutex
	token        string
	punchTags    map[[8]byte]punchEntry
	readDeadline time.Time
	deadlineWake chan struct{}
}

func NewMuxPacketConn(conn *net.UDPConn, token string) *MuxPacketConn {
	_ = conn.SetReadBuffer(defaultUDPBufferSize)
	_ = conn.SetWriteBuffer(defaultUDPBufferSize)
	m := &MuxPacketConn{
		conn:         conn,
		stunCh:       make(chan udpPacket, 32),
		punchCh:      make(chan PunchEvent, 64),
		quicCh:       make(chan udpPacket, muxQUICQueueSize),
		closedCh:     make(chan struct{}),
		token:        token,
		punchTags:    make(map[[8]byte]punchEntry),
		deadlineWake: make(chan struct{}),
	}
	go m.readLoop()
	return m
}

func (m *MuxPacketConn) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := m.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-m.closedCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				m.Close()
				return
			}
			time.Sleep(1 * time.Millisecond)
			continue
		}
		raw := buf[:n]

		if isSTUNPacket(raw) {
			pkt := make([]byte, n)
			copy(pkt, raw)
			select {
			case m.stunCh <- udpPacket{data: pkt, addr: addr}:
			default:
			}
			continue
		}
		if len(raw) == len(PunchMagic)+8 && string(raw[:4]) == PunchMagic {
			var tag [8]byte
			copy(tag[:], raw[4:12])
			now := time.Now()
			m.mu.Lock()
			entry, ok := m.punchTags[tag]
			m.mu.Unlock()
			if ok && now.Before(entry.expiresAt) {
				select {
				case m.punchCh <- PunchEvent{Addr: addr, Nonce: entry.nonce}:
				default:
				}
			}
			continue
		}
		var pkt []byte
		var pooled *[]byte
		if n <= muxPoolBufSize {
			bp := muxPacketPool.Get().(*[]byte)
			pkt = (*bp)[:n]
			copy(pkt, raw)
			pooled = bp
		} else {
			pkt = make([]byte, n)
			copy(pkt, raw)
		}
		select {
		case m.quicCh <- udpPacket{data: pkt, poolBuf: pooled, addr: addr}:
		default:
			if pooled != nil {
				muxPacketPool.Put(pooled)
			}
			m.dropped.Add(1)
		}
	}
}

func (m *MuxPacketConn) SetPunchNonce(nonce string) {
	m.AddPunchNonce(nonce, 2*time.Minute)
}

func (m *MuxPacketConn) SetToken(token string) {
	m.mu.Lock()
	m.token = token
	m.mu.Unlock()
}

func (m *MuxPacketConn) SetReadBuffer(bytes int) error {
	return m.conn.SetReadBuffer(bytes)
}

func (m *MuxPacketConn) SetWriteBuffer(bytes int) error {
	return m.conn.SetWriteBuffer(bytes)
}

func (m *MuxPacketConn) DroppedQUICPackets() uint64 {
	return m.dropped.Load()
}

func (m *MuxPacketConn) AddPunchNonce(nonce string, ttl time.Duration) {
	m.mu.Lock()
	tok := m.token
	if nonce == "" || tok == "" {
		m.mu.Unlock()
		return
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	tag := punchTag(tok, nonce)
	now := time.Now()
	for k, v := range m.punchTags {
		if now.After(v.expiresAt) {
			delete(m.punchTags, k)
		}
	}
	m.punchTags[tag] = punchEntry{nonce: nonce, expiresAt: now.Add(ttl)}
	m.mu.Unlock()
}

func (m *MuxPacketConn) RemovePunchNonce(nonce string) {
	m.mu.Lock()
	tok := m.token
	if nonce == "" || tok == "" {
		m.mu.Unlock()
		return
	}
	tag := punchTag(tok, nonce)
	delete(m.punchTags, tag)
	m.mu.Unlock()
}

func (m *MuxPacketConn) PunchEvents() <-chan PunchEvent {
	return m.punchCh
}

func (m *MuxPacketConn) WriteUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return m.conn.WriteToUDP(b, addr)
}

func (m *MuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		m.mu.Lock()
		dl := m.readDeadline
		wake := m.deadlineWake
		m.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case pkt := <-m.quicCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			if pkt.poolBuf != nil {
				muxPacketPool.Put(pkt.poolBuf)
			}
			return n, pkt.addr, nil
		case <-m.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (m *MuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return m.conn.WriteTo(p, addr)
}

func (m *MuxPacketConn) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.closedCh)
		err = m.conn.Close()
	})
	return err
}

func (m *MuxPacketConn) LocalAddr() net.Addr {
	return m.conn.LocalAddr()
}

func (m *MuxPacketConn) SetDeadline(t time.Time) error {
	_ = m.SetReadDeadline(t)
	return m.SetWriteDeadline(t)
}

func (m *MuxPacketConn) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.readDeadline = t
	close(m.deadlineWake)
	m.deadlineWake = make(chan struct{})
	m.mu.Unlock()
	return nil
}

func (m *MuxPacketConn) SetWriteDeadline(t time.Time) error {
	return m.conn.SetWriteDeadline(t)
}

func isSTUNPacket(b []byte) bool {
	return len(b) >= 20 && (b[0]&0xc0) == 0 &&
		b[4] == 0x21 && b[5] == 0x12 && b[6] == 0xa4 && b[7] == 0x42
}

func (m *MuxPacketConn) DiscoverPublicUDP(servers []string, timeout time.Duration) (string, error) {
	return m.discoverPublicUDPNetwork("udp4", servers, timeout)
}

// DiscoverPublicUDP6 probes the public IPv6 mapping of an IPv6 UDP socket.
// An IPv6 socket is kept separate from the IPv4 socket so a failed IPv6 route
// never changes or disrupts the established IPv4 path.
func (m *MuxPacketConn) DiscoverPublicUDP6(servers []string, timeout time.Duration) (string, error) {
	return m.discoverPublicUDPNetwork("udp6", servers, timeout)
}

func (m *MuxPacketConn) discoverPublicUDPNetwork(network string, servers []string, timeout time.Duration) (string, error) {
	if len(servers) > 0 {
		mapped, _, err := m.querySTUNBatchNetwork(network, servers, timeout, false)
		return mapped, err
	}
	mapped, _, err := m.querySTUNBatchNetwork(network, DomesticSTUNServers, timeout, false)
	if err == nil {
		return mapped, nil
	}
	fallbackMapped, _, fallbackErr := m.querySTUNBatchNetwork(network, FallbackSTUNServers, timeout, false)
	if fallbackErr == nil {
		return fallbackMapped, nil
	}
	return "", fmt.Errorf("domestic stun failed (%v); fallback stun failed (%v)", err, fallbackErr)
}

func (m *MuxPacketConn) ProbeNATMapping(servers []string, timeout time.Duration) (string, string, error) {
	return m.probeNATMappingNetwork("udp4", servers, timeout)
}

// ProbeNATMapping6 is the IPv6 counterpart of ProbeNATMapping.
func (m *MuxPacketConn) ProbeNATMapping6(servers []string, timeout time.Duration) (string, string, error) {
	return m.probeNATMappingNetwork("udp6", servers, timeout)
}

func (m *MuxPacketConn) probeNATMappingNetwork(network string, servers []string, timeout time.Duration) (string, string, error) {
	if len(servers) > 0 {
		return m.querySTUNBatchNetwork(network, servers, timeout, true)
	}
	mapped, summary, err := m.querySTUNBatchNetwork(network, DomesticSTUNServers, timeout, true)
	if err == nil {
		return mapped, summary, nil
	}
	fallbackMapped, fallbackSummary, fallbackErr := m.querySTUNBatchNetwork(network, FallbackSTUNServers, timeout, true)
	if fallbackErr == nil {
		return fallbackMapped, "海外兜底/" + fallbackSummary, nil
	}
	return "", "", fmt.Errorf("domestic stun failed (%v); fallback stun failed (%v)", err, fallbackErr)
}

func (m *MuxPacketConn) querySTUNBatch(servers []string, timeout time.Duration, collectMultiple bool) (string, string, error) {
	return m.querySTUNBatchNetwork("udp4", servers, timeout, collectMultiple)
}

func (m *MuxPacketConn) querySTUNBatchNetwork(network string, servers []string, timeout time.Duration, collectMultiple bool) (string, string, error) {
	m.stunMu.Lock()
	defer m.stunMu.Unlock()

	for {
		select {
		case <-m.stunCh:
		default:
			goto drained
		}
	}
drained:

	txMap := make(map[string]string, len(servers))
	var sent int
	var lastErr error

	for _, srv := range servers {
		raddr, err := net.ResolveUDPAddr(network, srv)
		if err != nil {
			lastErr = err
			continue
		}
		txID := make([]byte, 12)
		if _, err := rand.Read(txID); err != nil {
			return "", "", err
		}
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req[0:2], 0x0001)
		binary.BigEndian.PutUint16(req[2:4], 0x0000)
		binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
		copy(req[8:20], txID)

		if _, err := m.conn.WriteToUDP(req, raddr); err != nil {
			lastErr = err
			continue
		}
		txMap[string(txID)] = srv
		sent++
	}
	if sent == 0 {
		if lastErr != nil {
			return "", "", lastErr
		}
		return "", "", errors.New("no stun servers reachable")
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	type stunHit struct {
		srv    string
		mapped string
	}
	var hits []stunHit
	seenSrv := make(map[string]bool)
	var secondWait *time.Timer
	var secondWaitCh <-chan time.Time
	defer func() {
		if secondWait != nil {
			secondWait.Stop()
		}
	}()

	summarize := func() (string, string) {
		first := hits[0]
		if len(hits) == 1 {
			return first.mapped, fmt.Sprintf("单源 %s", first.srv)
		}
		second := hits[1]
		if first.mapped == second.mapped {
			return first.mapped, "Cone NAT"
		}
		host1, _, _ := net.SplitHostPort(first.mapped)
		host2, _, _ := net.SplitHostPort(second.mapped)
		if host1 == host2 {
			return first.mapped, "Symmetric NAT"
		}
		return first.mapped, "多出口/代理分流"
	}

	for {
		select {
		case sp := <-m.stunCh:
			if len(sp.data) < 20 {
				continue
			}
			srv, ok := txMap[string(sp.data[8:20])]
			if !ok || seenSrv[srv] {
				continue
			}
			mapped, err := parseSTUNResponse(sp.data)
			if err != nil {
				lastErr = err
				continue
			}
			seenSrv[srv] = true
			hits = append(hits, stunHit{srv: srv, mapped: mapped})
			if !collectMultiple || len(hits) >= 2 || sent == 1 {
				addr, summary := summarize()
				return addr, summary, nil
			}
			if secondWait == nil {
				secondWait = time.NewTimer(400 * time.Millisecond)
				secondWaitCh = secondWait.C
			}
		case <-secondWaitCh:
			if len(hits) > 0 {
				addr, summary := summarize()
				return addr, summary, nil
			}
		case <-m.closedCh:
			return "", "", net.ErrClosed
		case <-deadline.C:
			if len(hits) > 0 {
				addr, summary := summarize()
				return addr, summary, nil
			}
			if lastErr != nil {
				return "", "", lastErr
			}
			return "", "", fmt.Errorf("stun timeout after %s", timeout)
		}
	}
}

func parseSTUNResponse(b []byte) (string, error) {
	if len(b) < 20 {
		return "", errors.New("short stun response")
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	if 20+msgLen > len(b) {
		msgLen = len(b) - 20
	}
	pos := 20
	var fallback string
	for pos+4 <= 20+msgLen {
		attrType := binary.BigEndian.Uint16(b[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+attrLen > 20+msgLen {
			break
		}
		val := b[pos : pos+attrLen]
		if attrType == 0x0020 && len(val) >= 4 {
			port := binary.BigEndian.Uint16(val[2:4]) ^ 0x2112
			if val[1] == 0x01 && len(val) >= 8 {
				ip := make(net.IP, net.IPv4len)
				magic := []byte{0x21, 0x12, 0xa4, 0x42}
				for i := 0; i < net.IPv4len; i++ {
					ip[i] = val[4+i] ^ magic[i]
				}
				return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), nil
			}
			if val[1] == 0x02 && len(val) >= 20 {
				ip := make(net.IP, net.IPv6len)
				magic := []byte{0x21, 0x12, 0xa4, 0x42}
				txID := b[8:20]
				for i := 0; i < len(ip); i++ {
					var mask byte
					if i < len(magic) {
						mask = magic[i]
					} else {
						mask = txID[i-len(magic)]
					}
					ip[i] = val[4+i] ^ mask
				}
				return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), nil
			}
		}
		if attrType == 0x0001 && len(val) >= 8 && val[1] == 0x01 {
			port := binary.BigEndian.Uint16(val[2:4])
			ip := net.IPv4(val[4], val[5], val[6], val[7])
			fallback = net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
		} else if attrType == 0x0001 && len(val) >= 20 && val[1] == 0x02 {
			port := binary.BigEndian.Uint16(val[2:4])
			fallback = net.JoinHostPort(net.IP(val[4:20]).String(), fmt.Sprintf("%d", port))
		}
		pad := (4 - (attrLen % 4)) % 4
		pos += attrLen + pad
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", errors.New("no mapped address in stun response")
}

type WSConn struct {
	ws      *websocket.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
	reader  io.Reader
}

func NewWSConn(ws *websocket.Conn) *WSConn {
	return &WSConn{ws: ws}
}

func (c *WSConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.reader == nil {
			msgType, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if msgType != websocket.BinaryMessage {
				continue
			}
			c.reader = r
		}
		n, err := c.reader.Read(p)
		if err == io.EOF {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *WSConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *WSConn) Close() error {
	return c.ws.Close()
}

func (c *WSConn) LocalAddr() net.Addr {
	return c.ws.LocalAddr()
}

func (c *WSConn) RemoteAddr() net.Addr {
	return c.ws.RemoteAddr()
}

func (c *WSConn) SetDeadline(t time.Time) error {
	if err := c.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ws.SetWriteDeadline(t)
}

func (c *WSConn) SetReadDeadline(t time.Time) error {
	return c.ws.SetReadDeadline(t)
}

func (c *WSConn) SetWriteDeadline(t time.Time) error {
	return c.ws.SetWriteDeadline(t)
}

func closeWriteSide(c io.ReadWriteCloser) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func forceClose(c io.ReadWriteCloser) {
	if qs, ok := c.(quic.Stream); ok {
		qs.CancelRead(0)
		qs.CancelWrite(0)
	}
	_ = c.Close()
}

func PipeBoth(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(dst, src io.ReadWriteCloser) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil {
			forceClose(dst)
			forceClose(src)
			return
		}
		closeWriteSide(dst)
	}
	go pump(a, b)
	go pump(b, a)
	wg.Wait()
	forceClose(a)
	forceClose(b)
}
