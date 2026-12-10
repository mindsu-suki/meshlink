package main

import (
	"crypto/subtle"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"

	"github.com/gorilla/websocket"
)

type legacyPeerConn struct {
	ws           *websocket.Conn
	writeMu      sync.Mutex
	udpAddr      string
	cert         string
	stunReported bool
}

func (p *legacyPeerConn) sendJSON(msg proto.SignalMsg) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return p.ws.WriteJSON(msg)
}

type waitingTunnel struct {
	ws       *websocket.Conn
	pairedCh chan struct{}
	cancelCh chan struct{}
	exitedCh chan struct{}
}

type roomState struct {
	mu          sync.Mutex
	agent       *legacyPeerConn
	client      *legacyPeerConn
	agentTunnel *waitingTunnel
	clientTunn  *waitingTunnel
}

type legacyRelay struct {
	token        string
	upgrader     websocket.Upgrader
	pingInterval time.Duration
	mu           sync.Mutex
	rooms        map[string]*roomState
}

func newLegacyRelay(token string, upgrader websocket.Upgrader) *legacyRelay {
	return &legacyRelay{
		token:        token,
		upgrader:     upgrader,
		pingInterval: 20 * time.Second,
		rooms:        make(map[string]*roomState),
	}
}

func (s *legacyRelay) getRoom(name string) *roomState {
	if name == "" {
		name = "default"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rooms[name]
	if !ok {
		r = &roomState{}
		s.rooms[name] = r
	}
	return r
}

func (s *legacyRelay) authorize(r *http.Request) bool {
	if s.token == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	got := strings.TrimPrefix(auth, "Bearer ")
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *legacyRelay) handleControlWS(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	role := r.URL.Query().Get("role")
	if role != "agent" && role != "client" {
		http.Error(w, "invalid role", http.StatusBadRequest)
		return
	}
	roomName := r.URL.Query().Get("room")
	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(64 * 1024)

	pc := &legacyPeerConn{ws: ws}
	rm := s.getRoom(roomName)

	rm.mu.Lock()
	if role == "agent" {
		if rm.agent != nil {
			_ = rm.agent.ws.Close()
		}
		rm.agent = pc
	} else {
		if rm.client != nil {
			_ = rm.client.ws.Close()
		}
		rm.client = pc
	}
	rm.mu.Unlock()

	log.Printf("[legacy-ctrl] room=%s role=%s connected from %s", roomName, role, r.RemoteAddr)
	s.notifyPeers(rm)

	defer func() {
		rm.mu.Lock()
		if role == "agent" && rm.agent == pc {
			rm.agent = nil
		} else if role == "client" && rm.client == pc {
			rm.client = nil
		}
		rm.mu.Unlock()
		log.Printf("[legacy-ctrl] room=%s role=%s disconnected", roomName, role)
		s.notifyPeers(rm)
	}()

	_ = ws.SetReadDeadline(time.Now().Add(90 * time.Second))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(90 * time.Second))
	})

	for {
		var msg proto.SignalMsg
		if err := ws.ReadJSON(&msg); err != nil {
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(90 * time.Second))

		switch msg.Type {
		case "ping":
			_ = pc.sendJSON(proto.SignalMsg{Type: "pong", TS: msg.TS})
		case "stun_update":
			rm.mu.Lock()
			changed := !pc.stunReported || pc.udpAddr != msg.UDPAddr || (msg.CertSHA256 != "" && pc.cert != msg.CertSHA256)
			pc.stunReported = true
			pc.udpAddr = msg.UDPAddr
			if msg.CertSHA256 != "" {
				pc.cert = msg.CertSHA256
			}
			rm.mu.Unlock()
			if changed {
				log.Printf("[legacy-stun] room=%s role=%s udp=%s", roomName, role, msg.UDPAddr)
				s.notifyPeers(rm)
			}
		case "punch_req":
			rm.mu.Lock()
			ag := rm.agent
			cl := rm.client
			var agUDP, clUDP, agCert, clCert string
			if ag != nil {
				agUDP = ag.udpAddr
				agCert = ag.cert
			}
			if cl != nil {
				clUDP = cl.udpAddr
				clCert = cl.cert
			}
			rm.mu.Unlock()

			if ag == nil || cl == nil {
				continue
			}
			nonce := randomNonce()
			log.Printf("[legacy-punch] room=%s nonce=%s agent=%s client=%s", roomName, nonce, agUDP, clUDP)
			_ = ag.sendJSON(proto.SignalMsg{
				Type:        "punch_go",
				PeerUDPAddr: clUDP,
				PeerCert:    clCert,
				Nonce:       nonce,
			})
			_ = cl.sendJSON(proto.SignalMsg{
				Type:        "punch_go",
				PeerUDPAddr: agUDP,
				PeerCert:    agCert,
				Nonce:       nonce,
			})
		}
	}
}

func (s *legacyRelay) notifyPeers(rm *roomState) {
	rm.mu.Lock()
	ag := rm.agent
	cl := rm.client
	var agUDP, clUDP, agCert, clCert string
	if ag != nil {
		agUDP = ag.udpAddr
		agCert = ag.cert
	}
	if cl != nil {
		clUDP = cl.udpAddr
		clCert = cl.cert
	}
	rm.mu.Unlock()

	if ag != nil {
		_ = ag.sendJSON(proto.SignalMsg{
			Type:        "peer_status",
			PeerOnline:  cl != nil,
			PeerUDPAddr: clUDP,
			PeerCert:    clCert,
		})
	}
	if cl != nil {
		_ = cl.sendJSON(proto.SignalMsg{
			Type:        "peer_status",
			PeerOnline:  ag != nil,
			PeerUDPAddr: agUDP,
			PeerCert:    agCert,
		})
	}
}

func (s *legacyRelay) handleTunnelWS(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	role := r.URL.Query().Get("role")
	if role != "agent" && role != "client" {
		http.Error(w, "invalid role", http.StatusBadRequest)
		return
	}
	roomName := r.URL.Query().Get("room")
	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	rm := s.getRoom(roomName)

	for {
		var other *waitingTunnel
		var replaced *waitingTunnel
		var selfWait *waitingTunnel

		rm.mu.Lock()
		if role == "agent" {
			if rm.clientTunn != nil {
				other = rm.clientTunn
				rm.clientTunn = nil
			} else {
				replaced = rm.agentTunnel
				selfWait = &waitingTunnel{
					ws:       ws,
					pairedCh: make(chan struct{}),
					cancelCh: make(chan struct{}),
					exitedCh: make(chan struct{}),
				}
				rm.agentTunnel = selfWait
			}
		} else {
			if rm.agentTunnel != nil {
				other = rm.agentTunnel
				rm.agentTunnel = nil
			} else {
				replaced = rm.clientTunn
				selfWait = &waitingTunnel{
					ws:       ws,
					pairedCh: make(chan struct{}),
					cancelCh: make(chan struct{}),
					exitedCh: make(chan struct{}),
				}
				rm.clientTunn = selfWait
			}
		}
		rm.mu.Unlock()

		if replaced != nil {
			close(replaced.cancelCh)
			<-replaced.exitedCh
			_ = replaced.ws.Close()
		}

		if other == nil {
			log.Printf("[legacy-tunnel] room=%s role=%s waiting for peer", roomName, role)
			s.waitTunnel(rm, role, selfWait)
			return
		}

		close(other.pairedCh)
		<-other.exitedCh

		if err := sendTunnelReady(other.ws); err != nil {
			_ = other.ws.Close()
			continue
		}
		if err := sendTunnelReady(ws); err != nil {
			_ = ws.Close()
			_ = other.ws.Close()
			return
		}

		log.Printf("[legacy-tunnel] room=%s paired agent <-> client", roomName)
		bridgeWS(ws, other.ws)
		log.Printf("[legacy-tunnel] room=%s bridge closed", roomName)
		return
	}
}

func (s *legacyRelay) waitTunnel(rm *roomState, role string, wt *waitingTunnel) {
	defer close(wt.exitedCh)
	tk := time.NewTicker(s.pingInterval)
	defer tk.Stop()
	for {
		select {
		case <-wt.pairedCh:
			return
		case <-wt.cancelCh:
			return
		case <-tk.C:
			if err := wt.ws.WriteControl(websocket.PingMessage, []byte("wait"), time.Now().Add(5*time.Second)); err != nil {
				rm.mu.Lock()
				removed := false
				if role == "agent" && rm.agentTunnel == wt {
					rm.agentTunnel = nil
					removed = true
				} else if role == "client" && rm.clientTunn == wt {
					rm.clientTunn = nil
					removed = true
				}
				rm.mu.Unlock()
				if removed {
					_ = wt.ws.Close()
				}
				return
			}
		}
	}
}

func sendTunnelReady(ws *websocket.Conn) error {
	if err := ws.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if err := ws.WriteMessage(websocket.TextMessage, []byte(proto.TunnelReady)); err != nil {
		return err
	}
	return ws.SetWriteDeadline(time.Time{})
}

func bridgeWS(a, b *websocket.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(dst, src *websocket.Conn) {
		defer wg.Done()
		defer dst.Close()
		for {
			msgType, r, err := src.NextReader()
			if err != nil {
				return
			}
			w, err := dst.NextWriter(msgType)
			if err != nil {
				return
			}
			if _, err := io.Copy(w, r); err != nil {
				_ = w.Close()
				return
			}
			if err := w.Close(); err != nil {
				return
			}
		}
	}
	go pump(a, b)
	go pump(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
