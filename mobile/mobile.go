package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mindsu-suki/meshlink/internal/peer"
)

// defaultServerURL can optionally be injected at build time via:
//
//	-ldflags "-X github.com/mindsu-suki/meshlink/mobile.defaultServerURL=https://..."
var defaultServerURL = ""

type logRingBuffer struct {
	mu    sync.Mutex
	max   int
	lines []string
}

func newLogRingBuffer(max int) *logRingBuffer {
	return &logRingBuffer{max: max, lines: make([]string, 0, max)}
}

func (b *logRingBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, raw := range bytes.Split(p, []byte("\n")) {
		line := strings.TrimSpace(string(raw))
		if line == "" {
			continue
		}
		if len(b.lines) >= b.max {
			copy(b.lines, b.lines[1:])
			b.lines[len(b.lines)-1] = line
		} else {
			b.lines = append(b.lines, line)
		}
	}
	return len(p), nil
}

func (b *logRingBuffer) Snapshot() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.lines))
	copy(out, b.lines)
	return out
}

func (b *logRingBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines = b.lines[:0]
}

var (
	logInitOnce sync.Once
	logBuf      = newLogRingBuffer(80)

	engMu      sync.Mutex
	engApp     *peer.App
	engCancel  context.CancelFunc
	engDone    chan struct{}
	engRunning bool
	engState   = "stopped" // stopped | connecting | connected | error | revoked
	engLastErr string
	engCfgPath string
)

func initLogging() {
	logInitOnce.Do(func() {
		log.SetFlags(log.Ltime)
		log.SetOutput(io.MultiWriter(os.Stderr, logBuf))
	})
}

type profileDTO struct {
	Bound      bool   `json:"bound"`
	Server     string `json:"server"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Username   string `json:"username"`
}

type stateDTO struct {
	Running    bool                 `json:"running"`
	Connected  bool                 `json:"connected"`
	State      string               `json:"state"`
	LastError  string               `json:"last_error"`
	Server     string               `json:"server"`
	DeviceID   string               `json:"device_id"`
	DeviceName string               `json:"device_name"`
	Username   string               `json:"username"`
	NATType    string               `json:"nat_type"`
	LocalUDP   string               `json:"local_udp"`
	LocalIPv6  string               `json:"local_ipv6"`
	Peers      []peer.PeerSnapshot  `json:"peers"`
	Entries    []peer.EntrySnapshot `json:"entries"`
	Logs       []string             `json:"logs"`
}

func GetDefaultServerURL() string {
	return strings.TrimRight(strings.TrimSpace(defaultServerURL), "/")
}

func normalizeInputServer(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = GetDefaultServerURL()
	}
	if s == "" {
		return "", errors.New("请先填写服务器地址")
	}
	return peer.NormalizeServerHTTP(s), nil
}

func LoadProfileJSON(configPath string) string {
	dto := profileDTO{
		Server: GetDefaultServerURL(),
	}
	cfg, exists, err := peer.LoadConfig(configPath)
	if err == nil && exists && cfg != nil {
		if cfg.Server != "" {
			dto.Server = cfg.Server
		}
		dto.DeviceID = cfg.DeviceID
		dto.DeviceName = cfg.DeviceName
		dto.Username = cfg.Username
		dto.Bound = cfg.DeviceID != "" && cfg.DeviceToken != ""
	}
	b, _ := json.Marshal(dto)
	return string(b)
}

func LoginDirect(serverURL, username, password, deviceName, configPath string) (string, error) {
	initLogging()
	srv, err := normalizeInputServer(serverURL)
	if err != nil {
		return "", err
	}
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return "", errors.New("请输入账号和密码")
	}
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = "Android"
	}

	devID, resolvedName, devTok, accKey, outUser, err := peer.LoginDirect(srv, username, password, deviceName)
	if err != nil {
		return "", err
	}

	cfg, exists, _ := peer.LoadConfig(configPath)
	if !exists || cfg == nil {
		cfg = &peer.PeerConfig{AutoMap: true}
	}
	cfg.Server = srv
	cfg.DeviceID = devID
	cfg.DeviceName = resolvedName
	cfg.DeviceToken = devTok
	cfg.AccountKey = accKey
	cfg.Username = outUser
	cfg.AutoMap = true
	if err := peer.SaveConfig(configPath, cfg); err != nil {
		return "", fmt.Errorf("保存配置失败: %w", err)
	}
	log.Printf("[auth] 账号登录绑定成功: %s (%s)", resolvedName, devID)
	return LoadProfileJSON(configPath), nil
}

func StartDeviceCode(serverURL, deviceName string) (string, error) {
	initLogging()
	srv, err := normalizeInputServer(serverURL)
	if err != nil {
		return "", err
	}
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = "Android"
	}
	resp, err := peer.StartDeviceCode(srv, deviceName)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func PollDeviceCode(serverURL, deviceCode, configPath string) (string, error) {
	initLogging()
	srv, err := normalizeInputServer(serverURL)
	if err != nil {
		return "", err
	}
	resp, err := peer.PollDeviceCode(srv, strings.TrimSpace(deviceCode))
	if err != nil {
		if errors.Is(err, peer.ErrDeviceCodeExpired) {
			return `{"status":"expired"}`, nil
		}
		return "", err
	}
	if resp.Status == "approved" {
		cfg, exists, _ := peer.LoadConfig(configPath)
		if !exists || cfg == nil {
			cfg = &peer.PeerConfig{AutoMap: true}
		}
		cfg.Server = srv
		cfg.DeviceID = resp.DeviceID
		cfg.DeviceName = resp.DeviceName
		cfg.DeviceToken = resp.DeviceToken
		cfg.AccountKey = resp.AccountKey
		cfg.Username = resp.Username
		cfg.AutoMap = true
		if err := peer.SaveConfig(configPath, cfg); err != nil {
			return "", fmt.Errorf("保存配置失败: %w", err)
		}
		log.Printf("[auth] 浏览器授权绑定成功: %s (%s)", resp.DeviceName, resp.DeviceID)
	}
	out := struct {
		Status     string `json:"status"`
		Server     string `json:"server,omitempty"`
		DeviceID   string `json:"device_id,omitempty"`
		DeviceName string `json:"device_name,omitempty"`
		Username   string `json:"username,omitempty"`
	}{
		Status:     resp.Status,
		Server:     srv,
		DeviceID:   resp.DeviceID,
		DeviceName: resp.DeviceName,
		Username:   resp.Username,
	}
	b, _ := json.Marshal(out)
	return string(b), nil
}

func ClearBinding(configPath string) error {
	Stop()
	cfg, exists, err := peer.LoadConfig(configPath)
	if err != nil || !exists || cfg == nil {
		_ = os.Remove(configPath)
		return nil
	}
	cfg.DeviceID = ""
	cfg.DeviceToken = ""
	cfg.AccountKey = ""
	cfg.Username = ""
	return peer.SaveConfig(configPath, cfg)
}

func Start(configPath string) error {
	initLogging()
	engMu.Lock()
	if engRunning {
		engMu.Unlock()
		return nil
	}
	engMu.Unlock()

	cfg, exists, err := peer.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("读取配置失败: %w", err)
	}
	if !exists || cfg == nil || cfg.DeviceID == "" || cfg.DeviceToken == "" {
		return errors.New("尚未登录绑定设备")
	}
	if cfg.Server == "" {
		return errors.New("服务器地址为空")
	}
	cfg.Server = peer.NormalizeServerHTTP(cfg.Server)
	cfg.AutoMap = true

	app, err := peer.NewApp(cfg, peer.Options{
		ConfigPath: configPath,
	})
	if err != nil {
		return fmt.Errorf("初始化 MeshLink 引擎失败: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	engMu.Lock()
	if engRunning {
		engMu.Unlock()
		cancel()
		app.Close()
		return nil
	}
	engApp = app
	engCancel = cancel
	engDone = done
	engRunning = true
	engState = "connecting"
	engLastErr = ""
	engCfgPath = configPath
	engMu.Unlock()

	log.Printf("[mobile] 启动 MeshLink | 设备=%s (%s) | 服务器=%s", cfg.DeviceName, cfg.DeviceID, cfg.Server)

	go func() {
		defer close(done)
		defer app.Close()
		runErr := app.Run(ctx)

		engMu.Lock()
		isCurrent := engApp == app
		if isCurrent {
			engApp = nil
			engCancel = nil
			engRunning = false
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				engLastErr = runErr.Error()
				if strings.Contains(runErr.Error(), "解绑") || strings.Contains(runErr.Error(), "令牌已失效") {
					engState = "revoked"
					cfg.DeviceToken = ""
					cfg.DeviceID = ""
					_ = peer.SaveConfig(configPath, cfg)
				} else {
					engState = "error"
				}
				log.Printf("[mobile] MeshLink 已停止: %v", runErr)
			} else {
				engState = "stopped"
				engLastErr = ""
				log.Printf("[mobile] MeshLink 已停止")
			}
		}
		engMu.Unlock()
	}()

	return nil
}

func Stop() {
	engMu.Lock()
	app := engApp
	cancel := engCancel
	done := engDone
	engApp = nil
	engCancel = nil
	engDone = nil
	engRunning = false
	if engState != "revoked" {
		engState = "stopped"
	}
	engMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if app != nil {
		app.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func IsRunning() bool {
	engMu.Lock()
	defer engMu.Unlock()
	return engRunning
}

func TriggerRepunch() {
	engMu.Lock()
	app := engApp
	engMu.Unlock()
	if app != nil {
		app.TriggerRepunch()
	}
}

func NotifyNetworkChanged() {
	engMu.Lock()
	app := engApp
	engMu.Unlock()
	if app != nil {
		app.NotifyNetworkChanged()
	}
}

func GetStateJSON() string {
	engMu.Lock()
	app := engApp
	running := engRunning
	state := engState
	lastErr := engLastErr
	cfgPath := engCfgPath
	engMu.Unlock()

	dto := stateDTO{
		Running:   running,
		State:     state,
		LastError: lastErr,
		Peers:     []peer.PeerSnapshot{},
		Entries:   []peer.EntrySnapshot{},
		Logs:      logBuf.Snapshot(),
	}

	if app != nil {
		snap := app.Snapshot()
		dto.Connected = snap.Connected
		dto.Server = snap.Server
		dto.DeviceID = snap.DeviceID
		dto.DeviceName = snap.DeviceName
		dto.Username = snap.Username
		dto.NATType = snap.NATType
		dto.LocalUDP = snap.LocalUDP
		dto.LocalIPv6 = snap.LocalIPv6
		dto.Peers = snap.Peers
		dto.Entries = snap.Entries
		if running {
			if snap.Connected {
				dto.State = "connected"
			} else {
				dto.State = "connecting"
			}
		}
	} else if cfgPath != "" {
		if cfg, exists, err := peer.LoadConfig(cfgPath); err == nil && exists && cfg != nil {
			dto.Server = cfg.Server
			dto.DeviceID = cfg.DeviceID
			dto.DeviceName = cfg.DeviceName
			dto.Username = cfg.Username
		}
	}

	b, _ := json.Marshal(dto)
	return string(b)
}
