package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"
	"golang.org/x/crypto/bcrypt"
)

const (
	MaxDevicesPerUser = 5
	SessionTTL        = 7 * 24 * time.Hour
	DeviceCodeTTL     = 10 * time.Minute
	DownloadTokenTTL  = 15 * time.Minute
)

var (
	ErrUserExists       = errors.New("用户名已存在")
	ErrInvalidCreds     = errors.New("用户名或密码错误")
	ErrNotFound         = errors.New("记录不存在")
	ErrDeviceLimit      = errors.New("当前账号已达到最多 5 台设备上限，请先解绑闲置设备")
	ErrForbidden        = errors.New("无权限执行此操作")
	ErrInvalidInput     = errors.New("输入参数无效")
	ErrCodeExpired      = errors.New("授权码不存在或已过期")
	ErrRateLimited      = errors.New("尝试次数过多，请稍后再试")
)

type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	IsAdmin      bool      `json:"is_admin"`
	AccountKey   string    `json:"account_key"`
	CreatedAt    time.Time `json:"created_at"`
}

type Session struct {
	TokenHash string    `json:"token_hash"`
	UserID    string    `json:"user_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Device struct {
	ID                string    `json:"id"`
	UserID            string    `json:"user_id"`
	Name              string    `json:"name"`
	OS                string    `json:"os"`
	Arch              string    `json:"arch"`
	Role              string    `json:"role,omitempty"`
	TokenHash         string    `json:"token_hash"`
	AutoMap           bool      `json:"auto_map"`
	DisconnectAll     bool      `json:"disconnect_all,omitempty"`
	DisconnectedPeers []string  `json:"disconnected_peers,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	LastSeenAt        time.Time `json:"last_seen_at"`
	LastIP            string    `json:"last_ip"`
}

type ForwardRule struct {
	ID             string `json:"id"`
	UserID         string `json:"user_id"`
	SourceDeviceID string `json:"source_device_id"`
	LocalAddr      string `json:"local_addr"`
	TargetDeviceID string `json:"target_device_id"`
	ServiceName    string `json:"service_name"`
	Enabled        bool   `json:"enabled"`
}

type persistedState struct {
	Users    []*User        `json:"users"`
	Sessions []*Session     `json:"sessions"`
	Devices  []*Device      `json:"devices"`
	Rules    []*ForwardRule `json:"rules"`
}

type PendingDeviceAuth struct {
	DeviceCode  string
	UserCode    string
	Name        string
	OS          string
	Arch        string
	RequestIP   string
	ExpiresAt   time.Time
	Approved    bool
	DeviceID    string
	DeviceToken string
	AccountKey  string
	Username    string
	DeviceName  string
}

type downloadGrant struct {
	UserID    string
	ExpiresAt time.Time
}

type rateEntry struct {
	attempts []time.Time
}

type Store struct {
	mu       sync.RWMutex
	path     string
	users    map[string]*User        // id -> User
	byName   map[string]*User        // lower(username) -> User
	sessions map[string]*Session     // tokenHash -> Session
	devices  map[string]*Device      // id -> Device
	devByTok map[string]*Device      // tokenHash -> Device
	rules    map[string]*ForwardRule // id -> ForwardRule

	pendingByDevCode  map[string]*PendingDeviceAuth
	pendingByUserCode map[string]*PendingDeviceAuth
	dlGrants          map[string]downloadGrant
	rateMu            sync.Mutex
	rates             map[string]*rateEntry
}

func Open(path string) (*Store, error) {
	s := &Store{
		path:              path,
		users:             make(map[string]*User),
		byName:            make(map[string]*User),
		sessions:          make(map[string]*Session),
		devices:           make(map[string]*Device),
		devByTok:          make(map[string]*Device),
		rules:             make(map[string]*ForwardRule),
		pendingByDevCode:  make(map[string]*PendingDeviceAuth),
		pendingByUserCode: make(map[string]*PendingDeviceAuth),
		dlGrants:          make(map[string]downloadGrant),
		rates:             make(map[string]*rateEntry),
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, err
		}
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			var ps persistedState
			if err := json.Unmarshal(raw, &ps); err != nil {
				return nil, fmt.Errorf("parse state %s: %w", path, err)
			}
			now := time.Now()
			for _, u := range ps.Users {
				s.users[u.ID] = u
				s.byName[strings.ToLower(u.Username)] = u
			}
			for _, sess := range ps.Sessions {
				if sess.ExpiresAt.After(now) {
					s.sessions[sess.TokenHash] = sess
				}
			}
			for _, d := range ps.Devices {
				d.Role = proto.NormalizeDeviceRole(d.Role)
				s.devices[d.ID] = d
				s.devByTok[d.TokenHash] = d
			}
			for _, d := range s.devices {
				d.DisconnectedPeers = s.sanitizeDisconnectedPeersLocked(d.UserID, d.ID, d.DisconnectedPeers)
			}
			for _, r := range ps.Rules {
				s.rules[r.ID] = r
			}
		} else if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	now := time.Now()
	ps := persistedState{
		Users:    make([]*User, 0, len(s.users)),
		Sessions: make([]*Session, 0, len(s.sessions)),
		Devices:  make([]*Device, 0, len(s.devices)),
		Rules:    make([]*ForwardRule, 0, len(s.rules)),
	}
	for _, u := range s.users {
		ps.Users = append(ps.Users, u)
	}
	for k, sess := range s.sessions {
		if sess.ExpiresAt.After(now) {
			ps.Sessions = append(ps.Sessions, sess)
		} else {
			delete(s.sessions, k)
		}
	}
	for _, d := range s.devices {
		ps.Devices = append(ps.Devices, d)
	}
	for _, r := range s.rules {
		ps.Rules = append(ps.Rules, r)
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func randUserCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var b [8]byte
	_, _ = rand.Read(b[:])
	out := make([]byte, 9)
	for i := 0; i < 4; i++ {
		out[i] = alphabet[int(b[i])%len(alphabet)]
	}
	out[4] = '-'
	for i := 4; i < 8; i++ {
		out[i+1] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(out)
}

func (s *Store) CheckRateLimit(ip string, maxAttempts int, window time.Duration) error {
	if ip == "" {
		ip = "unknown"
	}
	now := time.Now()
	cutoff := now.Add(-window)
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if len(s.rates) > 1024 {
		for k, e := range s.rates {
			if len(e.attempts) == 0 || !e.attempts[len(e.attempts)-1].After(cutoff) {
				delete(s.rates, k)
			}
		}
	}
	ent, ok := s.rates[ip]
	if !ok {
		return nil
	}
	kept := ent.attempts[:0]
	for _, t := range ent.attempts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(s.rates, ip)
		return nil
	}
	ent.attempts = kept
	if len(kept) >= maxAttempts {
		return ErrRateLimited
	}
	return nil
}

func (s *Store) RecordAuthFailure(ip string) {
	if ip == "" {
		ip = "unknown"
	}
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	ent, ok := s.rates[ip]
	if !ok {
		ent = &rateEntry{}
		s.rates[ip] = ent
	}
	ent.attempts = append(ent.attempts, time.Now())
	if len(ent.attempts) > 64 {
		ent.attempts = ent.attempts[len(ent.attempts)-64:]
	}
}

func (s *Store) ClearAuthFailure(ip string) {
	s.rateMu.Lock()
	delete(s.rates, ip)
	s.rateMu.Unlock()
}

func (s *Store) EnsureInitialAdmin(username, password string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.users) > 0 {
		return false, nil
	}
	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	if len(password) < 6 {
		return false, fmt.Errorf("admin password must be at least 6 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return false, err
	}
	u := &User{
		ID:           "u_" + randHex(8),
		Username:     username,
		PasswordHash: string(hash),
		IsAdmin:      true,
		AccountKey:   randHex(32),
		CreatedAt:    time.Now(),
	}
	s.users[u.ID] = u
	s.byName[strings.ToLower(u.Username)] = u
	return true, s.saveLocked()
}

func (s *Store) CreateUser(username, password string, isAdmin bool) (*User, error) {
	username = strings.TrimSpace(username)
	if len(username) < 2 || len(username) > 32 || strings.ContainsAny(username, " \t\r\n") {
		return nil, fmt.Errorf("%w: 用户名长度需为 2-32 个字符且不含空格", ErrInvalidInput)
	}
	if len(password) < 6 || len(password) > 128 {
		return nil, fmt.Errorf("%w: 密码长度需为 6-128 个字符", ErrInvalidInput)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(username)
	if _, exists := s.byName[key]; exists {
		return nil, ErrUserExists
	}
	u := &User{
		ID:           "u_" + randHex(8),
		Username:     username,
		PasswordHash: string(hash),
		IsAdmin:      isAdmin,
		AccountKey:   randHex(32),
		CreatedAt:    time.Now(),
	}
	s.users[u.ID] = u
	s.byName[key] = u
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *u
	return &cp, nil
}

func (s *Store) AuthenticateUser(username, password string) (*User, error) {
	s.mu.RLock()
	u, ok := s.byName[strings.ToLower(strings.TrimSpace(username))]
	var hash string
	var cp User
	if ok {
		hash = u.PasswordHash
		cp = *u
	}
	s.mu.RUnlock()
	if !ok {
		return nil, ErrInvalidCreds
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return nil, ErrInvalidCreds
	}
	return &cp, nil
}

func (s *Store) ChangePassword(userID, oldPass, newPass string) error {
	if len(newPass) < 6 || len(newPass) > 128 {
		return fmt.Errorf("%w: 新密码长度需为 6-128 个字符", ErrInvalidInput)
	}
	s.mu.RLock()
	u, ok := s.users[userID]
	var hash string
	if ok {
		hash = u.PasswordHash
	}
	s.mu.RUnlock()
	if !ok {
		return ErrNotFound
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPass)); err != nil {
		return ErrInvalidCreds
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok = s.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.PasswordHash = string(newHash)
	return s.saveLocked()
}

func (s *Store) ListUsers() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) DeleteUser(targetUserID, actorUserID string) ([]string, error) {
	if targetUserID == actorUserID {
		return nil, fmt.Errorf("%w: 不能删除当前登录账号", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[targetUserID]
	if !ok {
		return nil, ErrNotFound
	}
	delete(s.users, targetUserID)
	delete(s.byName, strings.ToLower(u.Username))
	for k, sess := range s.sessions {
		if sess.UserID == targetUserID {
			delete(s.sessions, k)
		}
	}
	var removedDevices []string
	for id, d := range s.devices {
		if d.UserID == targetUserID {
			removedDevices = append(removedDevices, id)
			delete(s.devByTok, d.TokenHash)
			delete(s.devices, id)
		}
	}
	for id, r := range s.rules {
		if r.UserID == targetUserID {
			delete(s.rules, id)
		}
	}
	return removedDevices, s.saveLocked()
}

func (s *Store) GetUser(userID string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[userID]
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
}

func (s *Store) CreateSession(userID string) (string, error) {
	raw := randHex(32)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[userID]; !ok {
		return "", ErrNotFound
	}
	h := hashToken(raw)
	s.sessions[h] = &Session{
		TokenHash: h,
		UserID:    userID,
		ExpiresAt: time.Now().Add(SessionTTL),
	}
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Store) ValidateSession(raw string) (*User, bool) {
	if raw == "" {
		return nil, false
	}
	h := hashToken(raw)
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[h]
	if !ok || time.Now().After(sess.ExpiresAt) {
		return nil, false
	}
	u, ok := s.users[sess.UserID]
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
}

func (s *Store) DeleteSession(raw string) {
	if raw == "" {
		return
	}
	h := hashToken(raw)
	s.mu.Lock()
	delete(s.sessions, h)
	_ = s.saveLocked()
	s.mu.Unlock()
}

func (s *Store) CountUserDevices(userID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.countUserDevicesLocked(userID)
}

func (s *Store) countUserDevicesLocked(userID string) int {
	n := 0
	for _, d := range s.devices {
		if d.UserID == userID {
			n++
		}
	}
	return n
}

func sanitizeDeviceName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Unnamed-Device"
	}
	if len(name) > 40 {
		name = name[:40]
	}
	return name
}

func (s *Store) BindDevice(userID, name, osName, arch, ip string) (*Device, string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[userID]
	if !ok {
		return nil, "", "", ErrNotFound
	}
	if s.countUserDevicesLocked(userID) >= MaxDevicesPerUser {
		return nil, "", "", ErrDeviceLimit
	}
	rawToken := "p2pd_" + randHex(24)
	tokHash := hashToken(rawToken)
	now := time.Now()
	d := &Device{
		ID:         "d_" + randHex(8),
		UserID:     userID,
		Name:       sanitizeDeviceName(name),
		OS:         strings.TrimSpace(osName),
		Arch:       strings.TrimSpace(arch),
		Role:       proto.RoleBoth,
		TokenHash:  tokHash,
		AutoMap:    true,
		CreatedAt:  now,
		LastSeenAt: now,
		LastIP:     ip,
	}
	s.devices[d.ID] = d
	s.devByTok[tokHash] = d
	if err := s.saveLocked(); err != nil {
		return nil, "", "", err
	}
	cp := cloneDevice(d)
	return &cp, rawToken, u.AccountKey, nil
}

func (s *Store) AuthenticateDevice(rawToken string) (*Device, *User, bool) {
	if rawToken == "" {
		return nil, nil, false
	}
	h := hashToken(rawToken)
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devByTok[h]
	if !ok {
		return nil, nil, false
	}
	u, ok := s.users[d.UserID]
	if !ok {
		return nil, nil, false
	}
	dcp := cloneDevice(d)
	ucp := *u
	return &dcp, &ucp, true
}

func (s *Store) TouchDevice(deviceID, osName, arch, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return
	}
	changed := false
	d.LastSeenAt = time.Now()
	if osName != "" && d.OS != osName {
		d.OS = osName
		changed = true
	}
	if arch != "" && d.Arch != arch {
		d.Arch = arch
		changed = true
	}
	if ip != "" && d.LastIP != ip {
		d.LastIP = ip
		changed = true
	}
	if changed {
		_ = s.saveLocked()
	}
}

func cloneDevice(d *Device) Device {
	cp := *d
	cp.Role = proto.NormalizeDeviceRole(cp.Role)
	if len(d.DisconnectedPeers) > 0 {
		cp.DisconnectedPeers = append([]string(nil), d.DisconnectedPeers...)
	} else {
		cp.DisconnectedPeers = nil
	}
	return cp
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func removeString(list []string, target string) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if item != target {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Store) sanitizeDisconnectedPeersLocked(userID, selfID string, peers []string) []string {
	if len(peers) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(peers))
	out := make([]string, 0, len(peers))
	for _, pid := range peers {
		if pid == "" || pid == selfID {
			continue
		}
		if _, dup := seen[pid]; dup {
			continue
		}
		other, ok := s.devices[pid]
		if !ok || other.UserID != userID {
			continue
		}
		seen[pid] = struct{}{}
		out = append(out, pid)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func (s *Store) otherUserDeviceIDsLocked(userID, excludeA, excludeB string) []string {
	var out []string
	for id, d := range s.devices {
		if d.UserID == userID && id != excludeA && id != excludeB {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func (s *Store) GetDevice(userID, deviceID string) (*Device, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[deviceID]
	if !ok || d.UserID != userID {
		return nil, false
	}
	cp := cloneDevice(d)
	return &cp, true
}

func (s *Store) CheckPairLinkPolicy(userID, devA, devB string) (exists bool, roleOK bool, disconnected bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok1 := s.devices[devA]
	b, ok2 := s.devices[devB]
	if !ok1 || !ok2 || a.UserID != userID || b.UserID != userID {
		return false, false, false
	}
	roleOK = proto.CanDevicesLink(a.Role, b.Role)
	disconnected = a.DisconnectAll || b.DisconnectAll ||
		containsString(a.DisconnectedPeers, devB) || containsString(b.DisconnectedPeers, devA)
	return true, roleOK, disconnected
}

func (s *Store) ListUserDevices(userID string) []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Device, 0, MaxDevicesPerUser)
	for _, d := range s.devices {
		if d.UserID == userID {
			out = append(out, cloneDevice(d))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) UpdateDevice(userID, deviceID string, name *string, autoMap *bool, role *string) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok || d.UserID != userID {
		return nil, ErrNotFound
	}
	if role != nil {
		r := strings.TrimSpace(*role)
		if !proto.ValidDeviceRole(r) {
			return nil, fmt.Errorf("%w: 无效的设备角色 %q", ErrInvalidInput, r)
		}
		d.Role = r
	}
	if name != nil {
		d.Name = sanitizeDeviceName(*name)
	}
	if autoMap != nil {
		d.AutoMap = *autoMap
	}
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := cloneDevice(d)
	return &cp, nil
}

func (s *Store) SetDeviceLinkPolicy(userID, deviceID, action, peerID string, all bool) error {
	action = strings.TrimSpace(strings.ToLower(action))
	if action != "disconnect" && action != "reconnect" {
		return fmt.Errorf("%w: 无效的连接操作 %q", ErrInvalidInput, action)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok || dev.UserID != userID {
		return ErrNotFound
	}
	if all {
		if action == "disconnect" {
			dev.DisconnectAll = true
			dev.DisconnectedPeers = nil
		} else {
			dev.DisconnectAll = false
			dev.DisconnectedPeers = nil
			for _, other := range s.devices {
				if other.UserID == userID && other.ID != deviceID {
					other.DisconnectedPeers = removeString(other.DisconnectedPeers, deviceID)
				}
			}
		}
		return s.saveLocked()
	}

	if peerID == "" || peerID == deviceID {
		return fmt.Errorf("%w: 请指定有效的对端设备", ErrInvalidInput)
	}
	peer, ok := s.devices[peerID]
	if !ok || peer.UserID != userID {
		return ErrNotFound
	}
	if action == "disconnect" {
		if !dev.DisconnectAll && !containsString(dev.DisconnectedPeers, peerID) {
			dev.DisconnectedPeers = s.sanitizeDisconnectedPeersLocked(userID, deviceID, append(dev.DisconnectedPeers, peerID))
		}
	} else {
		if dev.DisconnectAll {
			dev.DisconnectAll = false
			dev.DisconnectedPeers = s.otherUserDeviceIDsLocked(userID, deviceID, peerID)
		} else {
			dev.DisconnectedPeers = removeString(dev.DisconnectedPeers, peerID)
		}
		if peer.DisconnectAll {
			peer.DisconnectAll = false
			peer.DisconnectedPeers = s.otherUserDeviceIDsLocked(userID, peerID, deviceID)
		} else {
			peer.DisconnectedPeers = removeString(peer.DisconnectedPeers, deviceID)
		}
	}
	return s.saveLocked()
}

func (s *Store) SetAccountLinkPolicy(userID, action string) error {
	action = strings.TrimSpace(strings.ToLower(action))
	if action != "disconnect" && action != "reconnect" {
		return fmt.Errorf("%w: 无效的连接操作 %q", ErrInvalidInput, action)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.UserID != userID {
			continue
		}
		if action == "disconnect" {
			d.DisconnectAll = true
			d.DisconnectedPeers = nil
		} else {
			d.DisconnectAll = false
			d.DisconnectedPeers = nil
		}
	}
	return s.saveLocked()
}

func (s *Store) DeleteDevice(userID, deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok || d.UserID != userID {
		return ErrNotFound
	}
	delete(s.devByTok, d.TokenHash)
	delete(s.devices, deviceID)
	for _, other := range s.devices {
		if other.UserID == userID {
			other.DisconnectedPeers = removeString(other.DisconnectedPeers, deviceID)
		}
	}
	for id, r := range s.rules {
		if r.UserID == userID && (r.SourceDeviceID == deviceID || r.TargetDeviceID == deviceID) {
			delete(s.rules, id)
		}
	}
	return s.saveLocked()
}

func (s *Store) CreateDeviceAuthCode(name, osName, arch, ip string) *PendingDeviceAuth {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.pendingByDevCode {
		if now.After(v.ExpiresAt) {
			delete(s.pendingByDevCode, k)
			delete(s.pendingByUserCode, v.UserCode)
		}
	}
	var uc string
	for {
		uc = randUserCode()
		if _, exists := s.pendingByUserCode[uc]; !exists {
			break
		}
	}
	p := &PendingDeviceAuth{
		DeviceCode: randHex(24),
		UserCode:   uc,
		Name:       sanitizeDeviceName(name),
		OS:         strings.TrimSpace(osName),
		Arch:       strings.TrimSpace(arch),
		RequestIP:  ip,
		ExpiresAt:  now.Add(DeviceCodeTTL),
	}
	s.pendingByDevCode[p.DeviceCode] = p
	s.pendingByUserCode[p.UserCode] = p
	cp := *p
	return &cp
}

func (s *Store) LookupPendingByUserCode(userCode string) (*PendingDeviceAuth, error) {
	uc := strings.ToUpper(strings.TrimSpace(userCode))
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.pendingByUserCode[uc]
	if !ok || time.Now().After(p.ExpiresAt) || p.Approved {
		return nil, ErrCodeExpired
	}
	cp := *p
	return &cp, nil
}

func (s *Store) ApproveDeviceAuthCode(userID, userCode, customName string) (*Device, error) {
	return s.ApproveDeviceAuthCodeWithRole(userID, userCode, customName, proto.RoleBoth)
}

func (s *Store) ApproveDeviceAuthCodeWithRole(userID, userCode, customName, role string) (*Device, error) {
	uc := strings.ToUpper(strings.TrimSpace(userCode))
	role = strings.TrimSpace(role)
	if role == "" {
		role = proto.RoleBoth
	}
	if !proto.ValidDeviceRole(role) {
		return nil, fmt.Errorf("%w: 无效的设备角色 %q", ErrInvalidInput, role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pendingByUserCode[uc]
	if !ok || time.Now().After(p.ExpiresAt) || p.Approved {
		return nil, ErrCodeExpired
	}
	u, ok := s.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	if s.countUserDevicesLocked(userID) >= MaxDevicesPerUser {
		return nil, ErrDeviceLimit
	}
	devName := p.Name
	if strings.TrimSpace(customName) != "" {
		devName = sanitizeDeviceName(customName)
	}
	rawToken := "p2pd_" + randHex(24)
	tokHash := hashToken(rawToken)
	now := time.Now()
	d := &Device{
		ID:         "d_" + randHex(8),
		UserID:     userID,
		Name:       devName,
		OS:         p.OS,
		Arch:       p.Arch,
		Role:       role,
		TokenHash:  tokHash,
		AutoMap:    true,
		CreatedAt:  now,
		LastSeenAt: now,
		LastIP:     p.RequestIP,
	}
	s.devices[d.ID] = d
	s.devByTok[tokHash] = d
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	p.Approved = true
	p.DeviceID = d.ID
	p.DeviceToken = rawToken
	p.AccountKey = u.AccountKey
	p.Username = u.Username
	p.DeviceName = d.Name
	delete(s.pendingByUserCode, uc)
	cp := cloneDevice(d)
	return &cp, nil
}

func (s *Store) PollDeviceAuthCode(deviceCode string) (*PendingDeviceAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pendingByDevCode[deviceCode]
	if !ok || time.Now().After(p.ExpiresAt) {
		delete(s.pendingByDevCode, deviceCode)
		return nil, ErrCodeExpired
	}
	cp := *p
	if p.Approved {
		delete(s.pendingByDevCode, deviceCode)
	}
	return &cp, nil
}

func (s *Store) CreateDownloadToken(userID string) string {
	tok := randHex(20)
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.dlGrants {
		if now.After(v.ExpiresAt) {
			delete(s.dlGrants, k)
		}
	}
	s.dlGrants[tok] = downloadGrant{
		UserID:    userID,
		ExpiresAt: now.Add(DownloadTokenTTL),
	}
	s.mu.Unlock()
	return tok
}

func (s *Store) ValidateDownloadToken(tok string) bool {
	if tok == "" {
		return false
	}
	s.mu.RLock()
	g, ok := s.dlGrants[tok]
	s.mu.RUnlock()
	return ok && time.Now().Before(g.ExpiresAt)
}

func (s *Store) ListUserRules(userID string) []ForwardRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ForwardRule, 0)
	for _, r := range s.rules {
		if r.UserID == userID {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func normalizeLocalAddr(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("%w: 本地监听地址不能为空", ErrInvalidInput)
	}
	if !strings.Contains(addr, ":") {
		addr = "127.0.0.1:" + addr
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || portStr == "" {
		return "", fmt.Errorf("%w: 本地监听地址格式无效 (示例 127.0.0.1:2222)", ErrInvalidInput)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, portStr), nil
}

func (s *Store) CreateRule(userID, sourceDeviceID, localAddr, targetDeviceID, serviceName string) (*ForwardRule, error) {
	normAddr, err := normalizeLocalAddr(localAddr)
	if err != nil {
		return nil, err
	}
	serviceName = strings.TrimSpace(serviceName)
	if serviceName == "" || len(serviceName) > 64 {
		return nil, fmt.Errorf("%w: 服务名无效", ErrInvalidInput)
	}
	if sourceDeviceID == targetDeviceID {
		return nil, fmt.Errorf("%w: 源设备与目标设备不能相同", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok1 := s.devices[sourceDeviceID]
	dst, ok2 := s.devices[targetDeviceID]
	if !ok1 || !ok2 || src.UserID != userID || dst.UserID != userID {
		return nil, ErrNotFound
	}
	if !proto.RoleCanConnect(src.Role) {
		return nil, fmt.Errorf("%w: 设备「%s」当前为被连接端，不能作为转发发起端", ErrInvalidInput, src.Name)
	}
	if !proto.RoleCanBeConnected(dst.Role) {
		return nil, fmt.Errorf("%w: 设备「%s」当前为连接端，不能作为转发目标设备", ErrInvalidInput, dst.Name)
	}
	for _, r := range s.rules {
		if r.UserID == userID && r.SourceDeviceID == sourceDeviceID && r.LocalAddr == normAddr {
			return nil, fmt.Errorf("%w: 该设备上 %s 已被其他规则占用", ErrInvalidInput, normAddr)
		}
	}
	r := &ForwardRule{
		ID:             "r_" + randHex(6),
		UserID:         userID,
		SourceDeviceID: sourceDeviceID,
		LocalAddr:      normAddr,
		TargetDeviceID: targetDeviceID,
		ServiceName:    serviceName,
		Enabled:        true,
	}
	s.rules[r.ID] = r
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *r
	return &cp, nil
}

func (s *Store) ToggleRule(userID, ruleID string, enabled bool) (*ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rules[ruleID]
	if !ok || r.UserID != userID {
		return nil, ErrNotFound
	}
	r.Enabled = enabled
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *r
	return &cp, nil
}

func (s *Store) DeleteRule(userID, ruleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rules[ruleID]
	if !ok || r.UserID != userID {
		return ErrNotFound
	}
	delete(s.rules, ruleID)
	return s.saveLocked()
}
