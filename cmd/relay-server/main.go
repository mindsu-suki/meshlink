package main

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"
	"github.com/mindsu-suki/meshlink/internal/store"

	"github.com/gorilla/websocket"
)

//go:embed web/index.html
var indexHTML []byte

const sessionCookieName = "meshlink_sid"

type linkSinceEntry struct {
	mode      string
	remoteUDP string
	since     int64
}

type livePeer struct {
	deviceID     string
	userID       string
	ws           *websocket.Conn
	writeMu      sync.Mutex
	osName       string
	arch         string
	udpAddr      string
	ipv6Addr     string
	candidates   []proto.Candidate
	natType      string
	cert         string
	repunchSafe  bool
	stunReported bool
	exposed      []proto.ExposedService
	links        []proto.LinkStatus
	linkSince    map[string]linkSinceEntry
	listeners    []proto.ActiveListener
	connectedAt  time.Time
}

const maxMeshCandidates = 32

func cloneCandidates(in []proto.Candidate) []proto.Candidate {
	if len(in) == 0 {
		return nil
	}
	out := make([]proto.Candidate, 0, min(len(in), maxMeshCandidates))
	for _, candidate := range in {
		if candidate.Addr == "" || len(candidate.Addr) > 128 || (candidate.Network != "udp4" && candidate.Network != "udp6") {
			continue
		}
		if candidate.Type != "host" && candidate.Type != "srflx" {
			continue
		}
		out = append(out, candidate)
		if len(out) == maxMeshCandidates {
			break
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

const (
	maxLinkAttempts     = 24
	maxAttemptAddrLen   = 128
	maxAttemptErrorRune = 120
	// A client clock can run slightly ahead of the server, so a punch
	// timestamp from the near future is still believable.
	maxClockSkewSeconds = 600
)

// sanitizeLinkAttempts keeps only well-formed punch records. Clients report
// them, so every field is checked before it reaches the console.
func sanitizeLinkAttempts(in []proto.PathAttempt) []proto.PathAttempt {
	if len(in) == 0 {
		return nil
	}
	out := make([]proto.PathAttempt, 0, len(in))
	for _, at := range in {
		if len(out) == maxLinkAttempts {
			break
		}
		switch at.Kind {
		case "host", "srflx", "learned", "other":
		default:
			continue
		}
		switch at.Network {
		case "", "udp4", "udp6":
		default:
			continue
		}
		switch at.Result {
		case "ok", "failed", "skipped":
		default:
			continue
		}
		if len(at.Addr) > maxAttemptAddrLen {
			continue
		}
		if at.Addr != "" {
			host, _, err := net.SplitHostPort(at.Addr)
			if err != nil || net.ParseIP(host) == nil {
				continue
			}
			at.PathKind = proto.ClassifyPathKind(at.Addr)
		} else {
			at.PathKind = ""
		}
		if runes := []rune(at.Error); len(runes) > maxAttemptErrorRune {
			at.Error = string(runes[:maxAttemptErrorRune])
		}
		if at.Result != "failed" {
			at.Error = ""
		}
		out = append(out, at)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

const (
	maxRTTHistorySamples = 24
	maxRTTHistoryMs      = 60000
)

// sanitizeRTTHistory keeps only plausible RTT samples reported by a client.
func sanitizeRTTHistory(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	if len(in) > maxRTTHistorySamples {
		in = in[len(in)-maxRTTHistorySamples:]
	}
	out := make([]int, 0, len(in))
	for _, ms := range in {
		if ms < 1 || ms > maxRTTHistoryMs {
			continue
		}
		out = append(out, ms)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *livePeer) sendJSON(msg proto.MeshMsg) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return p.ws.WriteJSON(msg)
}

type relayPair struct {
	mu        sync.Mutex
	userID    string
	devA      string
	devB      string
	expiresAt time.Time
	firstWS   *websocket.Conn
	firstDev  string
	paired    bool
	pairedCh  chan struct{}
}

type activeRelayBridge struct {
	userID string
	devA   string
	devB   string
	wsA    *websocket.Conn
	wsB    *websocket.Conn
}

type sseEvent struct {
	name string
	data string
}

type cachedHash struct {
	size    int64
	modNano int64
	sha256  string
}

type appServer struct {
	store         *store.Store
	legacy        *legacyRelay
	upgrader      websocket.Upgrader
	prefix        string
	adminURL      string
	downloadDir   string
	allowRegister bool

	meshMu sync.RWMutex
	peers  map[string]map[string]*livePeer // userID -> deviceID -> livePeer

	sseMu   sync.Mutex
	sseSubs map[string]map[chan sseEvent]struct{} // userID -> set of event chans

	speedMu     sync.Mutex
	activeSpeed map[string]time.Time // userID -> expiration of active speed test

	hashMu    sync.Mutex
	hashCache map[string]cachedHash

	relayMu sync.Mutex
	relays  map[string]*relayPair

	activeRelayMu sync.Mutex
	activeRelays  map[string]*activeRelayBridge
}

func newAppServer(st *store.Store, prefix, legacyToken, downloadDir string, allowRegister bool) *appServer {
	up := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}
	var leg *legacyRelay
	if legacyToken != "" {
		leg = newLegacyRelay(legacyToken, up)
	}
	return &appServer{
		store:         st,
		legacy:        leg,
		upgrader:      up,
		prefix:        strings.TrimRight(prefix, "/"),
		downloadDir:   downloadDir,
		allowRegister: allowRegister,
		peers:         make(map[string]map[string]*livePeer),
		sseSubs:       make(map[string]map[chan sseEvent]struct{}),
		activeSpeed:   make(map[string]time.Time),
		hashCache:     make(map[string]cachedHash),
		relays:        make(map[string]*relayPair),
		activeRelays:  make(map[string]*activeRelayBridge),
	}
}

func randomNonce() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func isTrustedProxy(remoteHost string) bool {
	ip := net.ParseIP(remoteHost)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

func clientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	if isTrustedProxy(remoteHost) {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(xri) != nil {
			return xri
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			candidate := strings.TrimSpace(strings.Split(xff, ",")[0])
			if net.ParseIP(candidate) != nil {
				return candidate
			}
		}
	}
	return remoteHost
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	lim := io.LimitReader(r.Body, 128*1024)
	return json.NewDecoder(lim).Decode(dst)
}

func (s *appServer) authUserFromRequest(r *http.Request) (*store.User, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	return s.store.ValidateSession(c.Value)
}

func (s *appServer) authDeviceFromRequest(r *http.Request) (*store.Device, *store.User, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil, nil, false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	return s.store.AuthenticateDevice(tok)
}

func (s *appServer) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	p := s.prefix
	if p == "" {
		p = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     p,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(store.SessionTTL.Seconds()),
	})
}

func (s *appServer) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	p := s.prefix
	if p == "" {
		p = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     p,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *appServer) notifySSE(userID string) {
	s.emitSSE(userID, "update", "{}")
}

func (s *appServer) emitSSE(userID, eventName, payload string) {
	ev := sseEvent{name: eventName, data: payload}
	s.sseMu.Lock()
	subs := s.sseSubs[userID]
	for ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
	s.sseMu.Unlock()
}

func (s *appServer) buildPeersInfo(userID string) []proto.PeerInfo {
	devs := s.store.ListUserDevices(userID)
	devByID := make(map[string]store.Device, len(devs))
	for _, d := range devs {
		devByID[d.ID] = d
	}
	isPeerDisallowed := func(dev store.Device, peerID string) (roleOK bool, disconnected bool) {
		peerDev, ok := devByID[peerID]
		if !ok {
			return false, false
		}
		roleOK = proto.CanDevicesLink(dev.Role, peerDev.Role)
		disconnected = dev.DisconnectAll || peerDev.DisconnectAll
		if !disconnected {
			for _, id := range dev.DisconnectedPeers {
				if id == peerID {
					disconnected = true
					break
				}
			}
		}
		if !disconnected {
			for _, id := range peerDev.DisconnectedPeers {
				if id == dev.ID {
					disconnected = true
					break
				}
			}
		}
		return roleOK, disconnected
	}

	s.meshMu.RLock()
	liveMap := s.peers[userID]
	out := make([]proto.PeerInfo, 0, len(devs))
	for _, d := range devs {
		pi := proto.PeerInfo{
			ID:                d.ID,
			Name:              d.Name,
			OS:                d.OS,
			Arch:              d.Arch,
			Role:              proto.NormalizeDeviceRole(d.Role),
			AutoMap:           d.AutoMap,
			DisconnectAll:     d.DisconnectAll,
			DisconnectedPeers: append([]string(nil), d.DisconnectedPeers...),
			LastSeen:          d.LastSeenAt.Unix(),
			LastIP:            d.LastIP,
		}
		if lp, ok := liveMap[d.ID]; ok {
			pi.Online = true
			if !lp.connectedAt.IsZero() {
				pi.ConnectedAt = lp.connectedAt.Unix()
			}
			if lp.osName != "" {
				pi.OS = lp.osName
			}
			if lp.arch != "" {
				pi.Arch = lp.arch
			}
			pi.UDPAddr = lp.udpAddr
			pi.IPv6Addr = lp.ipv6Addr
			pi.Candidates = cloneCandidates(lp.candidates)
			pi.NATType = lp.natType
			pi.CertSHA256 = lp.cert
			pi.Exposed = append([]proto.ExposedService(nil), lp.exposed...)
			if len(lp.links) > 0 {
				filtered := make([]proto.LinkStatus, 0, len(lp.links))
				for _, lk := range lp.links {
					roleOK, disconnected := isPeerDisallowed(d, lk.PeerID)
					if !roleOK {
						continue
					}
					if disconnected {
						lk.Mode = "disconnected"
						lk.RTTMs = 0
						lk.RemoteUDP = ""
						lk.ConnectedSince = 0
						lk.PathKind = ""
						lk.RTTHistory = nil
					}
					filtered = append(filtered, lk)
				}
				pi.Links = filtered
			}
			pi.Listeners = append([]proto.ActiveListener(nil), lp.listeners...)
			pi.LastSeen = time.Now().Unix()
		}
		out = append(out, pi)
	}
	s.meshMu.RUnlock()
	return out
}

func (s *appServer) buildRulesDTO(userID string) []proto.ForwardRuleDTO {
	rules := s.store.ListUserRules(userID)
	out := make([]proto.ForwardRuleDTO, 0, len(rules))
	for _, r := range rules {
		out = append(out, proto.ForwardRuleDTO{
			ID:             r.ID,
			SourceDeviceID: r.SourceDeviceID,
			LocalAddr:      r.LocalAddr,
			TargetDeviceID: r.TargetDeviceID,
			ServiceName:    r.ServiceName,
			Enabled:        r.Enabled,
		})
	}
	return out
}

func (s *appServer) broadcastMeshState(userID string) {
	u, ok := s.store.GetUser(userID)
	if !ok {
		return
	}
	peers := s.buildPeersInfo(userID)
	rules := s.buildRulesDTO(userID)

	peerIndex := make(map[string]proto.PeerInfo, len(peers))
	for _, p := range peers {
		peerIndex[p.ID] = p
	}

	s.meshMu.RLock()
	var targets []*livePeer
	for _, lp := range s.peers[userID] {
		targets = append(targets, lp)
	}
	s.meshMu.RUnlock()

	for _, lp := range targets {
		selfInfo := peerIndex[lp.deviceID]
		_ = lp.sendJSON(proto.MeshMsg{
			Type:              "mesh_state",
			SelfDeviceID:      lp.deviceID,
			SelfName:          selfInfo.Name,
			SelfRole:          selfInfo.Role,
			AutoMap:           selfInfo.AutoMap,
			DisconnectAll:     selfInfo.DisconnectAll,
			DisconnectedPeers: selfInfo.DisconnectedPeers,
			AccountKey:        u.AccountKey,
			Peers:             peers,
			Rules:             rules,
		})
	}
	s.notifySSE(userID)
}

func (s *appServer) closeDisallowedRelays(userID string) {
	var toClose []*websocket.Conn

	s.activeRelayMu.Lock()
	for sid, br := range s.activeRelays {
		if br.userID != userID {
			continue
		}
		exists, roleOK, disc := s.store.CheckPairLinkPolicy(userID, br.devA, br.devB)
		if !exists || !roleOK || disc {
			delete(s.activeRelays, sid)
			if br.wsA != nil {
				toClose = append(toClose, br.wsA)
			}
			if br.wsB != nil {
				toClose = append(toClose, br.wsB)
			}
		}
	}
	s.activeRelayMu.Unlock()

	s.relayMu.Lock()
	for sid, rp := range s.relays {
		if rp.userID != userID {
			continue
		}
		exists, roleOK, disc := s.store.CheckPairLinkPolicy(userID, rp.devA, rp.devB)
		if !exists || !roleOK || disc {
			delete(s.relays, sid)
			rp.mu.Lock()
			if !rp.paired && rp.firstWS != nil {
				toClose = append(toClose, rp.firstWS)
				rp.firstWS = nil
			}
			rp.mu.Unlock()
		}
	}
	s.relayMu.Unlock()

	for _, ws := range toClose {
		_ = ws.Close()
	}
}

func (s *appServer) revokeLiveDevice(userID, deviceID, reason string) {
	s.meshMu.Lock()
	var lp *livePeer
	if m := s.peers[userID]; m != nil {
		lp = m[deviceID]
		delete(m, deviceID)
	}
	s.meshMu.Unlock()
	if lp != nil {
		_ = lp.sendJSON(proto.MeshMsg{Type: "revoked", Reason: reason})
		_ = lp.ws.Close()
	}
}

func (s *appServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if s.prefix != "" {
			if p == s.prefix {
				http.Redirect(w, r, s.prefix+"/", http.StatusMovedPermanently)
				return
			}
			if !strings.HasPrefix(p, s.prefix+"/") {
				http.NotFound(w, r)
				return
			}
			p = strings.TrimPrefix(p, s.prefix)
		}

		// Legacy v1 compatibility routes
		switch p {
		case "/healthz":
			s.handleHealthz(w, r)
			return
		case "/ws":
			if s.legacy != nil {
				s.legacy.handleControlWS(w, r)
				return
			}
			http.NotFound(w, r)
			return
		case "/tunnel":
			if s.legacy != nil {
				s.legacy.handleTunnelWS(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}

		// Web UI root
		if p == "/" || p == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write(indexHTML)
			return
		}

		// API routes
		switch {
		case p == "/api/auth/me" && r.Method == http.MethodGet:
			s.handleAuthMe(w, r)
		case p == "/api/auth/login" && r.Method == http.MethodPost:
			s.handleAuthLogin(w, r)
		case p == "/api/auth/register" && r.Method == http.MethodPost:
			s.handleAuthRegister(w, r)
		case p == "/api/auth/logout" && r.Method == http.MethodPost:
			s.handleAuthLogout(w, r)
		case p == "/api/account/password" && r.Method == http.MethodPost:
			s.handleChangePassword(w, r)
		case p == "/api/admin/users" && r.Method == http.MethodGet:
			s.handleAdminListUsers(w, r)
		case p == "/api/admin/users" && r.Method == http.MethodPost:
			s.handleAdminCreateUser(w, r)
		case strings.HasPrefix(p, "/api/admin/users/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(p, "/api/admin/users/")
			s.handleAdminDeleteUser(w, r, id)
		case p == "/api/device/login" && r.Method == http.MethodPost:
			s.handleDeviceDirectLogin(w, r)
		case p == "/api/device/code" && r.Method == http.MethodPost:
			s.handleDeviceCodeCreate(w, r)
		case p == "/api/device/poll" && r.Method == http.MethodPost:
			s.handleDeviceCodePoll(w, r)
		case p == "/api/device/lookup" && r.Method == http.MethodGet:
			s.handleDeviceCodeLookup(w, r)
		case p == "/api/device/approve" && r.Method == http.MethodPost:
			s.handleDeviceCodeApprove(w, r)
		case p == "/api/overview" && r.Method == http.MethodGet:
			s.handleOverview(w, r)
		case p == "/api/events" && r.Method == http.MethodGet:
			s.handleSSE(w, r)
		case p == "/api/speedtest" && r.Method == http.MethodPost:
			s.handleSpeedTestStart(w, r)
		case p == "/api/links/control" && r.Method == http.MethodPost:
			s.handleLinkControl(w, r)
		case strings.HasPrefix(p, "/api/devices/") && strings.HasSuffix(p, "/repunch") && r.Method == http.MethodPost:
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/devices/"), "/repunch")
			s.handleDeviceRepunch(w, r, id)
		case strings.HasPrefix(p, "/api/devices/") && r.Method == http.MethodPatch:
			id := strings.TrimPrefix(p, "/api/devices/")
			s.handleDeviceUpdate(w, r, id)
		case strings.HasPrefix(p, "/api/devices/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(p, "/api/devices/")
			s.handleDeviceDelete(w, r, id)
		case p == "/api/rules" && r.Method == http.MethodPost:
			s.handleRuleCreate(w, r)
		case strings.HasPrefix(p, "/api/rules/") && r.Method == http.MethodPatch:
			id := strings.TrimPrefix(p, "/api/rules/")
			s.handleRuleToggle(w, r, id)
		case strings.HasPrefix(p, "/api/rules/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(p, "/api/rules/")
			s.handleRuleDelete(w, r, id)
		case p == "/api/downloads" && r.Method == http.MethodGet:
			s.handleDownloadsList(w, r)
		case strings.HasPrefix(p, "/api/downloads/") && r.Method == http.MethodGet:
			name := strings.TrimPrefix(p, "/api/downloads/")
			s.handleDownloadFile(w, r, name)
		case p == "/api/mesh/ws":
			s.handleMeshWS(w, r)
		case p == "/api/mesh/relay":
			s.handleMeshRelayWS(w, r)
		case p == "/api/mesh/update/check" && r.Method == http.MethodGet:
			s.handleMeshUpdateCheck(w, r)
		case p == "/api/mesh/update/download" && r.Method == http.MethodGet:
			s.handleMeshUpdateDownload(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func (s *appServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if s.legacy != nil && s.legacy.authorize(r) {
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if _, ok := s.authUserFromRequest(r); ok {
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if _, _, ok := s.authDeviceFromRequest(r); ok {
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func userSummary(u *store.User) map[string]any {
	return map[string]any{
		"id":       u.ID,
		"username": u.Username,
		"is_admin": u.IsAdmin,
	}
}

func (s *appServer) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated":  false,
			"allow_register": s.allowRegister,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":  true,
		"allow_register": s.allowRegister,
		"user":           userSummary(u),
	})
}

func (s *appServer) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if err := s.store.CheckRateLimit(ip, 10, 5*time.Minute); err != nil {
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的 JSON 请求")
		return
	}
	u, err := s.store.AuthenticateUser(body.Username, body.Password)
	if err != nil {
		s.store.RecordAuthFailure(ip)
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.store.ClearAuthFailure(ip)
	sessTok, err := s.store.CreateSession(u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	s.setSessionCookie(w, r, sessTok)
	writeJSON(w, http.StatusOK, map[string]any{"user": userSummary(u)})
}

func (s *appServer) handleAuthRegister(w http.ResponseWriter, r *http.Request) {
	if !s.allowRegister {
		writeErr(w, http.StatusForbidden, "已关闭公开注册，请联系管理员创建账号")
		return
	}
	ip := clientIP(r)
	if err := s.store.CheckRateLimit(ip, 10, 10*time.Minute); err != nil {
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的 JSON 请求")
		return
	}
	u, err := s.store.CreateUser(body.Username, body.Password, false)
	if err != nil {
		s.store.RecordAuthFailure(ip)
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrUserExists) {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	sessTok, err := s.store.CreateSession(u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	s.setSessionCookie(w, r, sessTok)
	writeJSON(w, http.StatusOK, map[string]any{"user": userSummary(u)})
}

func (s *appServer) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.store.DeleteSession(c.Value)
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *appServer) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的 JSON 请求")
		return
	}
	if err := s.store.ChangePassword(u.ID, body.OldPassword, body.NewPassword); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrInvalidCreds) {
			status = http.StatusUnauthorized
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *appServer) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if !u.IsAdmin {
		writeErr(w, http.StatusForbidden, "仅管理员可访问")
		return
	}
	users := s.store.ListUsers()
	out := make([]map[string]any, 0, len(users))
	for _, usr := range users {
		out = append(out, map[string]any{
			"id":           usr.ID,
			"username":     usr.Username,
			"is_admin":     usr.IsAdmin,
			"device_count": s.store.CountUserDevices(usr.ID),
			"created_at":   usr.CreatedAt.Unix(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *appServer) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if !u.IsAdmin {
		writeErr(w, http.StatusForbidden, "仅管理员可操作")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的 JSON 请求")
		return
	}
	nu, err := s.store.CreateUser(body.Username, body.Password, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": userSummary(nu)})
}

func (s *appServer) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, targetID string) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if !u.IsAdmin {
		writeErr(w, http.StatusForbidden, "仅管理员可操作")
		return
	}
	removedDevs, err := s.store.DeleteUser(targetID, u.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, devID := range removedDevs {
		s.revokeLiveDevice(targetID, devID, "账号已被管理员删除")
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *appServer) handleDeviceDirectLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if err := s.store.CheckRateLimit(ip, 10, 5*time.Minute); err != nil {
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Name     string `json:"name"`
		OS       string `json:"os"`
		Arch     string `json:"arch"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	u, err := s.store.AuthenticateUser(body.Username, body.Password)
	if err != nil {
		s.store.RecordAuthFailure(ip)
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.store.ClearAuthFailure(ip)
	dev, tok, accKey, err := s.store.BindDevice(u.ID, body.Name, body.OS, body.Arch, ip)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrDeviceLimit) {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":    dev.ID,
		"device_name":  dev.Name,
		"device_token": tok,
		"account_key":  accKey,
		"username":     u.Username,
	})
}

func (s *appServer) handleDeviceCodeCreate(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if err := s.store.CheckRateLimit(ip, 20, 5*time.Minute); err != nil {
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	var body struct {
		Name string `json:"name"`
		OS   string `json:"os"`
		Arch string `json:"arch"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	p := s.store.CreateDeviceAuthCode(body.Name, body.OS, body.Arch, ip)
	var approveURL string
	if s.adminURL != "" {
		approveURL = fmt.Sprintf("%s/?approve=%s", strings.TrimRight(s.adminURL, "/"), p.UserCode)
	} else {
		scheme := "http"
		if isHTTPS(r) {
			scheme = "https"
		}
		approveURL = fmt.Sprintf("%s://%s%s/?approve=%s", scheme, r.Host, s.prefix, p.UserCode)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": p.DeviceCode,
		"user_code":   p.UserCode,
		"expires_in":  int(store.DeviceCodeTTL.Seconds()),
		"approve_url": approveURL,
	})
}

func (s *appServer) handleDeviceCodePoll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceCode string `json:"device_code"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	p, err := s.store.PollDeviceAuthCode(body.DeviceCode)
	if err != nil {
		writeErr(w, http.StatusGone, err.Error())
		return
	}
	if !p.Approved {
		writeJSON(w, http.StatusOK, map[string]any{"status": "pending"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "approved",
		"device_id":    p.DeviceID,
		"device_name":  p.DeviceName,
		"device_token": p.DeviceToken,
		"account_key":  p.AccountKey,
		"username":     p.Username,
	})
}

func (s *appServer) handleDeviceCodeLookup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authUserFromRequest(r); !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	code := r.URL.Query().Get("code")
	p, err := s.store.LookupPendingByUserCode(code)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_code":  p.UserCode,
		"name":       p.Name,
		"os":         p.OS,
		"arch":       p.Arch,
		"request_ip": p.RequestIP,
	})
}

func (s *appServer) handleDeviceCodeApprove(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		UserCode string `json:"user_code"`
		Name     string `json:"name"`
		Role     string `json:"role"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	dev, err := s.store.ApproveDeviceAuthCodeWithRole(u.ID, body.UserCode, body.Name, body.Role)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrDeviceLimit) {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *appServer) handleOverview(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"max_devices": store.MaxDevicesPerUser,
		"devices":     s.buildPeersInfo(u.ID),
		"rules":       s.buildRulesDTO(u.ID),
	})
}

func (s *appServer) handleSSE(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan sseEvent, 32)
	s.sseMu.Lock()
	if s.sseSubs[u.ID] == nil {
		s.sseSubs[u.ID] = make(map[chan sseEvent]struct{})
	}
	s.sseSubs[u.ID][ch] = struct{}{}
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		delete(s.sseSubs[u.ID], ch)
		if len(s.sseSubs[u.ID]) == 0 {
			delete(s.sseSubs, u.ID)
		}
		s.sseMu.Unlock()
	}()

	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()

	tk := time.NewTicker(25 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.name, ev.data)
			flusher.Flush()
		case <-tk.C:
			_, _ = w.Write([]byte(": keepalive\n\n"))
			flusher.Flush()
		}
	}
}

func (s *appServer) handleSpeedTestStart(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		SourceDeviceID string `json:"source_device_id"`
		TargetDeviceID string `json:"target_device_id"`
		DurationMs     int    `json:"duration_ms"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	if body.SourceDeviceID == "" || body.TargetDeviceID == "" || body.SourceDeviceID == body.TargetDeviceID {
		writeErr(w, http.StatusBadRequest, "请选择两台不同的在线设备")
		return
	}
	dur := body.DurationMs
	if dur <= 0 {
		dur = 3000
	}
	if dur < 1000 {
		dur = 1000
	}
	if dur > 6000 {
		dur = 6000
	}

	s.meshMu.RLock()
	src := s.peers[u.ID][body.SourceDeviceID]
	dst := s.peers[u.ID][body.TargetDeviceID]
	s.meshMu.RUnlock()
	if src == nil || dst == nil {
		writeErr(w, http.StatusBadRequest, "两端设备必须均处于在线状态")
		return
	}
	exists, roleOK, disc := s.store.CheckPairLinkPolicy(u.ID, body.SourceDeviceID, body.TargetDeviceID)
	if !exists {
		writeErr(w, http.StatusBadRequest, "所选设备不存在")
		return
	}
	if !roleOK {
		writeErr(w, http.StatusBadRequest, "两端设备角色配置不允许互联，无法测速")
		return
	}
	if disc {
		writeErr(w, http.StatusBadRequest, "两端设备连接已关闭，请先恢复连接后再测速")
		return
	}

	now := time.Now()
	s.speedMu.Lock()
	if exp, busy := s.activeSpeed[u.ID]; busy && now.Before(exp) {
		s.speedMu.Unlock()
		writeErr(w, http.StatusConflict, "当前已有测速任务正在进行，请稍候")
		return
	}
	s.activeSpeed[u.ID] = now.Add(time.Duration(dur*2+12000) * time.Millisecond)
	s.speedMu.Unlock()

	testID := "st_" + randomNonce()
	if err := src.sendJSON(proto.MeshMsg{
		Type:           "speed_test_start",
		SpeedTestID:    testID,
		TargetDeviceID: dst.deviceID,
		DurationMs:     dur,
	}); err != nil {
		s.speedMu.Lock()
		delete(s.activeSpeed, u.ID)
		s.speedMu.Unlock()
		writeErr(w, http.StatusBadGateway, "向源设备下发测速指令失败")
		return
	}
	log.Printf("[speedtest] user=%s id=%s %s -> %s dur=%dms", u.Username, testID, src.deviceID, dst.deviceID, dur)
	writeJSON(w, http.StatusOK, map[string]any{
		"test_id":          testID,
		"source_device_id": src.deviceID,
		"target_device_id": dst.deviceID,
		"duration_ms":      dur,
	})
}

func (s *appServer) handleLinkControl(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		Action       string `json:"action"`
		DeviceID     string `json:"device_id"`
		PeerDeviceID string `json:"peer_device_id"`
		All          bool   `json:"all"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	var err error
	if body.DeviceID == "" && body.All {
		err = s.store.SetAccountLinkPolicy(u.ID, body.Action)
	} else {
		err = s.store.SetDeviceLinkPolicy(u.ID, body.DeviceID, body.Action, body.PeerDeviceID, body.All)
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	log.Printf("[link] user=%s web action=%s device=%s peer=%s all=%v",
		u.Username, body.Action, body.DeviceID, body.PeerDeviceID, body.All)
	s.closeDisallowedRelays(u.ID)
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *appServer) handleDeviceUpdate(w http.ResponseWriter, r *http.Request, deviceID string) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		Name    *string `json:"name"`
		AutoMap *bool   `json:"auto_map"`
		Role    *string `json:"role"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	dev, err := s.store.UpdateDevice(u.ID, deviceID, body.Name, body.AutoMap, body.Role)
	if err != nil {
		status := http.StatusNotFound
		if errors.Is(err, store.ErrInvalidInput) {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return
	}
	if body.Role != nil {
		s.closeDisallowedRelays(u.ID)
	}
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *appServer) handleDeviceDelete(w http.ResponseWriter, r *http.Request, deviceID string) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if err := s.store.DeleteDevice(u.ID, deviceID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.revokeLiveDevice(u.ID, deviceID, "设备已被控制台解绑")
	s.closeDisallowedRelays(u.ID)
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *appServer) handleDeviceRepunch(w http.ResponseWriter, r *http.Request, deviceID string) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	s.meshMu.RLock()
	lp := s.peers[u.ID][deviceID]
	repunchSafe := lp != nil && lp.repunchSafe
	s.meshMu.RUnlock()
	if lp == nil {
		writeErr(w, http.StatusBadRequest, "设备当前离线")
		return
	}
	if !repunchSafe {
		writeErr(w, http.StatusConflict, "请更新该设备的客户端后重试未直连链路")
		return
	}
	if err := lp.sendJSON(proto.MeshMsg{Type: "repunch"}); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "设备连接已断开，未能下发重试指令")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *appServer) handleRuleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		SourceDeviceID string `json:"source_device_id"`
		LocalAddr      string `json:"local_addr"`
		TargetDeviceID string `json:"target_device_id"`
		ServiceName    string `json:"service_name"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	rule, err := s.store.CreateRule(u.ID, body.SourceDeviceID, body.LocalAddr, body.TargetDeviceID, body.ServiceName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"rule": rule})
}

func (s *appServer) handleRuleToggle(w http.ResponseWriter, r *http.Request, ruleID string) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求")
		return
	}
	rule, err := s.store.ToggleRule(u.ID, ruleID, body.Enabled)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"rule": rule})
}

func (s *appServer) handleRuleDelete(w http.ResponseWriter, r *http.Request, ruleID string) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if err := s.store.DeleteRule(u.ID, ruleID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.broadcastMeshState(u.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

var downloadableClients = []struct {
	Filename string
	Label    string
	OS       string
	Arch     string
}{
	{"p2p-peer-windows-amd64.exe", "Windows 64位 (双击自动登录组网)", "windows", "amd64"},
	{"p2p-peer-linux-amd64", "Linux x86_64 (Ubuntu / Debian / CentOS / WSL)", "linux", "amd64"},
	{"p2p-peer-linux-arm64", "Linux ARM64 (树莓派 / ARM 云主机)", "linux", "arm64"},
	{"meshlink-android-arm64.apk", "Android ARM64 APK (手机直接安装)", "android", "arm64"},
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *appServer) cachedFileSHA256(path string, st os.FileInfo) (string, error) {
	s.hashMu.Lock()
	if ent, ok := s.hashCache[path]; ok && ent.size == st.Size() && ent.modNano == st.ModTime().UnixNano() {
		s.hashMu.Unlock()
		return ent.sha256, nil
	}
	s.hashMu.Unlock()

	sum, err := fileSHA256(path)
	if err != nil {
		return "", err
	}
	s.hashMu.Lock()
	s.hashCache[path] = cachedHash{
		size:    st.Size(),
		modNano: st.ModTime().UnixNano(),
		sha256:  sum,
	}
	s.hashMu.Unlock()
	return sum, nil
}

func clientFilenameForPlatform(osName, arch string) (string, bool) {
	osName = strings.ToLower(strings.TrimSpace(osName))
	arch = strings.ToLower(strings.TrimSpace(arch))
	for _, entry := range downloadableClients {
		if entry.OS == osName && entry.Arch == arch {
			return entry.Filename, true
		}
	}
	return "", false
}

func (s *appServer) handleMeshUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authDeviceFromRequest(r); !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	filename, ok := clientFilenameForPlatform(r.URL.Query().Get("os"), r.URL.Query().Get("arch"))
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	full := filepath.Join(s.downloadDir, filename)
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	sum, err := s.cachedFileSHA256(full, st)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available":  true,
		"filename":   filename,
		"sha256":     sum,
		"size":       st.Size(),
		"updated_at": st.ModTime().Unix(),
	})
}

func (s *appServer) handleMeshUpdateDownload(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authDeviceFromRequest(r); !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	filename, ok := clientFilenameForPlatform(r.URL.Query().Get("os"), r.URL.Query().Get("arch"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(s.downloadDir, filename)
	if _, err := os.Stat(full); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, full)
}

func (s *appServer) handleDownloadsList(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authUserFromRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var items []map[string]any
	for _, entry := range downloadableClients {
		full := filepath.Join(s.downloadDir, entry.Filename)
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			continue
		}
		sum, _ := s.cachedFileSHA256(full, st)
		items = append(items, map[string]any{
			"filename": entry.Filename,
			"label":    entry.Label,
			"size":     st.Size(),
			"sha256":   sum,
		})
	}
	dlTok := s.store.CreateDownloadToken(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"files":          items,
		"download_token": dlTok,
	})
}

func (s *appServer) handleDownloadFile(w http.ResponseWriter, r *http.Request, name string) {
	allowed := false
	for _, entry := range downloadableClients {
		if entry.Filename == name {
			allowed = true
			break
		}
	}
	if !allowed {
		http.NotFound(w, r)
		return
	}
	_, cookieOK := s.authUserFromRequest(r)
	dtOK := s.store.ValidateDownloadToken(r.URL.Query().Get("dt"))
	if !cookieOK && !dtOK {
		writeErr(w, http.StatusUnauthorized, "下载链接已失效或未登录")
		return
	}
	full := filepath.Join(s.downloadDir, name)
	if _, err := os.Stat(full); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, full)
}

func (s *appServer) handleMeshWS(w http.ResponseWriter, r *http.Request) {
	dev, user, ok := s.authDeviceFromRequest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(128 * 1024)

	ip := clientIP(r)
	s.store.TouchDevice(dev.ID, "", "", ip)

	lp := &livePeer{
		deviceID:    dev.ID,
		userID:      user.ID,
		ws:          ws,
		osName:      dev.OS,
		arch:        dev.Arch,
		linkSince:   make(map[string]linkSinceEntry),
		connectedAt: time.Now(),
	}

	s.meshMu.Lock()
	if s.peers[user.ID] == nil {
		s.peers[user.ID] = make(map[string]*livePeer)
	}
	if prev := s.peers[user.ID][dev.ID]; prev != nil {
		_ = prev.ws.Close()
	}
	s.peers[user.ID][dev.ID] = lp
	s.meshMu.Unlock()

	log.Printf("[mesh] user=%s device=%s(%s) connected from %s", user.Username, dev.Name, dev.ID, ip)
	s.broadcastMeshState(user.ID)

	defer func() {
		s.meshMu.Lock()
		if m := s.peers[user.ID]; m != nil && m[dev.ID] == lp {
			delete(m, dev.ID)
			if len(m) == 0 {
				delete(s.peers, user.ID)
			}
		}
		s.meshMu.Unlock()
		s.store.TouchDevice(dev.ID, lp.osName, lp.arch, ip)
		log.Printf("[mesh] user=%s device=%s(%s) disconnected", user.Username, dev.Name, dev.ID)
		s.broadcastMeshState(user.ID)
	}()

	_ = ws.SetReadDeadline(time.Now().Add(90 * time.Second))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(90 * time.Second))
	})

	for {
		var msg proto.MeshMsg
		if err := ws.ReadJSON(&msg); err != nil {
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(90 * time.Second))

		switch msg.Type {
		case "ping":
			_ = lp.sendJSON(proto.MeshMsg{Type: "pong", TS: msg.TS})

		case "hello":
			s.meshMu.Lock()
			lp.repunchSafe = msg.RepunchSafe
			if msg.OS != "" {
				lp.osName = msg.OS
			}
			if msg.Arch != "" {
				lp.arch = msg.Arch
			}
			if msg.CertSHA256 != "" {
				lp.cert = msg.CertSHA256
			}
			lp.exposed = msg.Exposed
			s.meshMu.Unlock()
			s.store.TouchDevice(dev.ID, lp.osName, lp.arch, ip)
			s.broadcastMeshState(user.ID)

		case "stun_update":
			s.meshMu.Lock()
			oldUDP := lp.udpAddr
			oldIPv6 := lp.ipv6Addr
			oldCandidates := append([]proto.Candidate(nil), lp.candidates...)
			if msg.UDPAddrSet || msg.UDPAddr != "" {
				lp.udpAddr = msg.UDPAddr
			}
			if msg.IPv6AddrSet {
				lp.ipv6Addr = msg.IPv6Addr
			}
			if msg.CandidatesSet {
				lp.candidates = cloneCandidates(msg.Candidates)
			}
			natChanged := msg.NATType != "" && lp.natType != msg.NATType
			changed := !lp.stunReported || oldUDP != lp.udpAddr || oldIPv6 != lp.ipv6Addr || !candidateListsEqual(oldCandidates, lp.candidates) || natChanged || (msg.CertSHA256 != "" && lp.cert != msg.CertSHA256)
			lp.stunReported = true
			if msg.NATType != "" {
				lp.natType = msg.NATType
			}
			if msg.CertSHA256 != "" {
				lp.cert = msg.CertSHA256
			}
			currentUDP := lp.udpAddr
			currentIPv6 := lp.ipv6Addr
			currentCandidates := len(lp.candidates)
			s.meshMu.Unlock()
			if changed {
				log.Printf("[mesh-stun] user=%s device=%s udp=%s ipv6=%s candidates=%d nat=%s", user.Username, dev.Name, currentUDP, currentIPv6, currentCandidates, msg.NATType)
				s.broadcastMeshState(user.ID)
			}

		case "status_report":
			s.meshMu.Lock()
			nowUnix := time.Now().Unix()
			if lp.linkSince == nil {
				lp.linkSince = make(map[string]linkSinceEntry)
			}
			seenPeers := make(map[string]struct{}, len(msg.Links))
			normalizedLinks := make([]proto.LinkStatus, len(msg.Links))
			for i, lk := range msg.Links {
				seenPeers[lk.PeerID] = struct{}{}
				if lk.Mode == "p2p" || lk.Mode == "relay" {
					if lk.ConnectedSince > 0 {
						lp.linkSince[lk.PeerID] = linkSinceEntry{
							mode:      lk.Mode,
							remoteUDP: lk.RemoteUDP,
							since:     lk.ConnectedSince,
						}
					} else {
						prev, ok := lp.linkSince[lk.PeerID]
						if ok && prev.mode == lk.Mode && (lk.Mode != "p2p" || prev.remoteUDP == lk.RemoteUDP) {
							lk.ConnectedSince = prev.since
						} else {
							lk.ConnectedSince = nowUnix
							lp.linkSince[lk.PeerID] = linkSinceEntry{
								mode:      lk.Mode,
								remoteUDP: lk.RemoteUDP,
								since:     nowUnix,
							}
						}
					}
				} else {
					delete(lp.linkSince, lk.PeerID)
					lk.ConnectedSince = 0
				}
				// The path kind is derived here, never taken from the client,
				// so every device classifies the same address the same way.
				if lk.Mode == "p2p" {
					lk.PathKind = proto.ClassifyPathKind(lk.RemoteUDP)
				} else {
					lk.PathKind = ""
				}
				lk.Attempts = sanitizeLinkAttempts(lk.Attempts)
				if lk.AttemptsAt < 0 || lk.AttemptsAt > nowUnix+maxClockSkewSeconds || len(lk.Attempts) == 0 {
					lk.AttemptsAt = 0
				}
				if lk.Mode == "p2p" || lk.Mode == "relay" {
					lk.RTTHistory = sanitizeRTTHistory(lk.RTTHistory)
				} else {
					lk.RTTHistory = nil
				}
				normalizedLinks[i] = lk
			}
			for pid := range lp.linkSince {
				if _, ok := seenPeers[pid]; !ok {
					delete(lp.linkSince, pid)
				}
			}
			lp.links = normalizedLinks
			lp.listeners = msg.Listeners
			if msg.Exposed != nil {
				lp.exposed = msg.Exposed
			}
			s.meshMu.Unlock()
			s.notifySSE(user.ID)

		case "speed_test_update":
			if msg.SpeedUpdate == nil {
				continue
			}
			upd := *msg.SpeedUpdate
			upd.SourceID = dev.ID
			if upd.Phase == "done" || upd.Phase == "error" {
				s.speedMu.Lock()
				delete(s.activeSpeed, user.ID)
				s.speedMu.Unlock()
			}
			if raw, err := json.Marshal(upd); err == nil {
				s.emitSSE(user.ID, "speedtest", string(raw))
			}

		case "link_control":
			if err := s.store.SetDeviceLinkPolicy(user.ID, dev.ID, msg.Action, msg.PeerDeviceID, msg.All); err != nil {
				log.Printf("[link] user=%s device=%s link_control rejected: %v", user.Username, dev.ID, err)
				continue
			}
			log.Printf("[link] user=%s device=%s(%s) action=%s peer=%s all=%v",
				user.Username, dev.Name, dev.ID, msg.Action, msg.PeerDeviceID, msg.All)
			s.closeDisallowedRelays(user.ID)
			s.broadcastMeshState(user.ID)

		case "punch_req":
			if msg.TargetDeviceID == "" || msg.TargetDeviceID == dev.ID {
				continue
			}
			if exists, roleOK, disc := s.store.CheckPairLinkPolicy(user.ID, dev.ID, msg.TargetDeviceID); !exists || !roleOK || disc {
				continue
			}
			s.meshMu.RLock()
			target := s.peers[user.ID][msg.TargetDeviceID]
			var selfUDP, selfIPv6, selfCert, tgtUDP, tgtIPv6, tgtCert string
			var selfCandidates, tgtCandidates []proto.Candidate
			if target != nil {
				selfUDP = lp.udpAddr
				selfIPv6 = lp.ipv6Addr
				selfCandidates = cloneCandidates(lp.candidates)
				selfCert = lp.cert
				tgtUDP = target.udpAddr
				tgtIPv6 = target.ipv6Addr
				tgtCandidates = cloneCandidates(target.candidates)
				tgtCert = target.cert
			}
			s.meshMu.RUnlock()
			if target == nil || selfCert == "" || tgtCert == "" {
				continue
			}
			nonce := randomNonce()
			initiator := dev.ID
			if target.deviceID < initiator {
				initiator = target.deviceID
			}
			log.Printf("[mesh-punch] user=%s nonce=%s %s(%s) <-> %s(%s) init=%s",
				user.Username, nonce, dev.ID, selfUDP, target.deviceID, tgtUDP, initiator)
			_ = lp.sendJSON(proto.MeshMsg{
				Type:           "punch_go",
				PeerDeviceID:   target.deviceID,
				PeerUDPAddr:    tgtUDP,
				PeerIPv6Addr:   tgtIPv6,
				PeerCandidates: tgtCandidates,
				PeerCert:       tgtCert,
				Nonce:          nonce,
				InitiatorID:    initiator,
			})
			_ = target.sendJSON(proto.MeshMsg{
				Type:           "punch_go",
				PeerDeviceID:   dev.ID,
				PeerUDPAddr:    selfUDP,
				PeerIPv6Addr:   selfIPv6,
				PeerCandidates: selfCandidates,
				PeerCert:       selfCert,
				Nonce:          nonce,
				InitiatorID:    initiator,
			})

		case "relay_open":
			if msg.TargetDeviceID == "" || msg.TargetDeviceID == dev.ID || msg.SessionID == "" || len(msg.SessionID) > 64 {
				continue
			}
			if exists, roleOK, disc := s.store.CheckPairLinkPolicy(user.ID, dev.ID, msg.TargetDeviceID); !exists || !roleOK || disc {
				continue
			}
			s.meshMu.RLock()
			target := s.peers[user.ID][msg.TargetDeviceID]
			s.meshMu.RUnlock()
			if target == nil {
				continue
			}
			now := time.Now()
			s.relayMu.Lock()
			for k, v := range s.relays {
				if now.After(v.expiresAt) {
					delete(s.relays, k)
				}
			}
			s.relays[msg.SessionID] = &relayPair{
				userID:    user.ID,
				devA:      dev.ID,
				devB:      target.deviceID,
				expiresAt: now.Add(30 * time.Second),
				pairedCh:  make(chan struct{}),
			}
			s.relayMu.Unlock()
			_ = target.sendJSON(proto.MeshMsg{
				Type:         "relay_accept",
				FromDeviceID: dev.ID,
				SessionID:    msg.SessionID,
			})
		}
	}
}

func (s *appServer) handleMeshRelayWS(w http.ResponseWriter, r *http.Request) {
	dev, user, ok := s.authDeviceFromRequest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sid := r.URL.Query().Get("sid")
	if sid == "" || len(sid) > 64 {
		http.Error(w, "missing sid", http.StatusBadRequest)
		return
	}
	targetID := r.URL.Query().Get("target")

	if targetID != "" {
		// Initiator single-step open: validate target belongs to same account & is online,
		// upgrade WS, register relayPair FIRST, and only then notify target via control WS.
		if targetID == dev.ID {
			http.Error(w, "invalid target", http.StatusBadRequest)
			return
		}
		if exists, roleOK, disc := s.store.CheckPairLinkPolicy(user.ID, dev.ID, targetID); !exists || !roleOK || disc {
			http.Error(w, "link disabled by policy", http.StatusForbidden)
			return
		}
		s.meshMu.RLock()
		target := s.peers[user.ID][targetID]
		s.meshMu.RUnlock()
		if target == nil {
			http.Error(w, "target offline", http.StatusConflict)
			return
		}
		ws, err := s.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		now := time.Now()
		rp := &relayPair{
			userID:    user.ID,
			devA:      dev.ID,
			devB:      target.deviceID,
			expiresAt: now.Add(30 * time.Second),
			firstWS:   ws,
			firstDev:  dev.ID,
			pairedCh:  make(chan struct{}),
		}
		s.relayMu.Lock()
		for k, v := range s.relays {
			if now.After(v.expiresAt) {
				delete(s.relays, k)
			}
		}
		s.relays[sid] = rp
		s.relayMu.Unlock()

		_ = target.sendJSON(proto.MeshMsg{
			Type:         "relay_accept",
			FromDeviceID: dev.ID,
			SessionID:    sid,
		})

		select {
		case <-rp.pairedCh:
			return
		case <-time.After(20 * time.Second):
			rp.mu.Lock()
			if !rp.paired && rp.firstWS == ws {
				rp.firstWS = nil
				rp.mu.Unlock()
				s.relayMu.Lock()
				if s.relays[sid] == rp {
					delete(s.relays, sid)
				}
				s.relayMu.Unlock()
				_ = ws.Close()
				return
			}
			rp.mu.Unlock()
			return
		}
	}

	s.relayMu.Lock()
	rp, exists := s.relays[sid]
	s.relayMu.Unlock()
	if !exists || time.Now().After(rp.expiresAt) || rp.userID != user.ID || (dev.ID != rp.devA && dev.ID != rp.devB) {
		http.Error(w, "invalid relay session", http.StatusForbidden)
		return
	}
	if pairOK, roleOK, disc := s.store.CheckPairLinkPolicy(user.ID, rp.devA, rp.devB); !pairOK || !roleOK || disc {
		http.Error(w, "link disabled by policy", http.StatusForbidden)
		return
	}

	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	rp.mu.Lock()
	if rp.paired {
		rp.mu.Unlock()
		_ = ws.Close()
		return
	}
	if rp.firstWS == nil {
		rp.firstWS = ws
		rp.firstDev = dev.ID
		rp.mu.Unlock()

		select {
		case <-rp.pairedCh:
			return
		case <-time.After(20 * time.Second):
			rp.mu.Lock()
			if !rp.paired && rp.firstWS == ws {
				rp.firstWS = nil
				rp.mu.Unlock()
				s.relayMu.Lock()
				if s.relays[sid] == rp {
					delete(s.relays, sid)
				}
				s.relayMu.Unlock()
				_ = ws.Close()
				return
			}
			rp.mu.Unlock()
			return
		}
	}
	if rp.firstDev == dev.ID {
		rp.mu.Unlock()
		_ = ws.Close()
		return
	}
	peerWS := rp.firstWS
	rp.paired = true
	close(rp.pairedCh)
	rp.mu.Unlock()

	s.relayMu.Lock()
	if s.relays[sid] == rp {
		delete(s.relays, sid)
	}
	s.relayMu.Unlock()

	if err := sendTunnelReady(peerWS); err != nil {
		_ = peerWS.Close()
		_ = ws.Close()
		return
	}
	if err := sendTunnelReady(ws); err != nil {
		_ = peerWS.Close()
		_ = ws.Close()
		return
	}
	log.Printf("[mesh-relay] user=%s paired %s <-> %s sid=%s", user.Username, rp.devA, rp.devB, sid[:min(8, len(sid))])
	bridge := &activeRelayBridge{
		userID: user.ID,
		devA:   rp.devA,
		devB:   rp.devB,
		wsA:    ws,
		wsB:    peerWS,
	}
	s.activeRelayMu.Lock()
	s.activeRelays[sid] = bridge
	s.activeRelayMu.Unlock()
	defer func() {
		s.activeRelayMu.Lock()
		if s.activeRelays[sid] == bridge {
			delete(s.activeRelays, sid)
		}
		s.activeRelayMu.Unlock()
	}()
	if pairOK, roleOK, disc := s.store.CheckPairLinkPolicy(user.ID, rp.devA, rp.devB); !pairOK || !roleOK || disc {
		_ = peerWS.Close()
		_ = ws.Close()
		return
	}
	bridgeWS(ws, peerWS)
	log.Printf("[mesh-relay] user=%s closed sid=%s", user.Username, sid[:min(8, len(sid))])
}

func main() {
	listenAddr := flag.String("listen", envOr("LISTEN_ADDR", ":8080"), "HTTP listen address")
	prefix := flag.String("prefix", envOr("WS_PREFIX", "/_p2p"), "URL path prefix")
	adminURL := flag.String("admin-url", os.Getenv("ADMIN_URL"), "Optional separate Web UI base URL for device approval links")
	dataFile := flag.String("data", envOr("DATA_FILE", "/data/state.json"), "Persistent state JSON path")
	downloadDir := flag.String("downloads", envOr("DOWNLOAD_DIR", "/downloads"), "Client binaries directory")
	legacyToken := flag.String("token", os.Getenv("P2P_TOKEN"), "Optional legacy v1 auth token")
	adminUser := flag.String("admin-user", envOr("ADMIN_USER", "admin"), "Initial admin username")
	adminPass := flag.String("admin-pass", os.Getenv("ADMIN_PASS"), "Initial admin password")
	allowReg := flag.Bool("allow-register", strings.EqualFold(os.Getenv("ALLOW_REGISTER"), "true"), "Allow public account registration")
	flag.Parse()

	st, err := store.Open(*dataFile)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}

	if *adminPass == "" && len(st.ListUsers()) == 0 {
		*adminPass = randomNonce() + randomNonce()
		log.Printf("[init] 未指定 ADMIN_PASS，已为初始管理员 %q 自动生成密码: %s", *adminUser, *adminPass)
	}
	if *adminPass != "" {
		created, err := st.EnsureInitialAdmin(*adminUser, *adminPass)
		if err != nil {
			log.Fatalf("init admin: %v", err)
		}
		if created {
			log.Printf("[init] 已创建初始管理员账号: %s", *adminUser)
		}
	}

	srv := newAppServer(st, *prefix, *legacyToken, *downloadDir, *allowReg)
	srv.adminURL = strings.TrimRight(strings.TrimSpace(*adminURL), "/")
	log.Printf("meshlink relay listening on %s prefix=%s data=%s downloads=%s allow_register=%v",
		*listenAddr, srv.prefix, *dataFile, *downloadDir, *allowReg)
	if err := http.ListenAndServe(*listenAddr, srv.handler()); err != nil {
		log.Fatal(err)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
