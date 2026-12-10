package peer

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"
)

var DefaultServerURL = "http://127.0.0.1:8080/_p2p"

type LocalMapConfig struct {
	LocalAddr  string `json:"local_addr"`
	TargetPeer string `json:"target_peer"` // device ID or device name
	Service    string `json:"service"`
}

type PeerConfig struct {
	Server      string                 `json:"server"`
	DeviceID    string                 `json:"device_id"`
	DeviceName  string                 `json:"device_name"`
	DeviceToken string                 `json:"device_token"`
	AccountKey  string                 `json:"account_key"`
	Username    string                 `json:"username,omitempty"`
	AutoMap     bool                   `json:"auto_map"`
	Expose      []proto.ExposedService `json:"expose"`
	Maps        []LocalMapConfig       `json:"maps,omitempty"`
	AutoPorts   map[string]string      `json:"auto_ports,omitempty"`
}

type DeviceCodeResp struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
	ExpiresIn  int    `json:"expires_in"`
	ApproveURL string `json:"approve_url"`
}

type DevicePollResp struct {
	Status      string `json:"status"`
	DeviceID    string `json:"device_id,omitempty"`
	DeviceName  string `json:"device_name,omitempty"`
	DeviceToken string `json:"device_token,omitempty"`
	AccountKey  string `json:"account_key,omitempty"`
	Username    string `json:"username,omitempty"`
}

func DefaultConfigPath() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		p := filepath.Join(dir, "p2p-config.json")
		if _, statErr := os.Stat(p); statErr == nil {
			return p
		}
		testTmp := filepath.Join(dir, ".p2p-write-test")
		if f, wErr := os.OpenFile(testTmp, os.O_CREATE|os.O_WRONLY, 0600); wErr == nil {
			_ = f.Close()
			_ = os.Remove(testTmp)
			return p
		}
	}
	return "p2p-config.json"
}

func LoadConfig(path string) (*PeerConfig, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var cfg PeerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, true, err
	}
	return &cfg, true, nil
}

func SaveConfig(path string, cfg *PeerConfig) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, data, 0600)
	}
	return nil
}

func isValidAutoPortAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	return err == nil && host == "127.0.0.1" && port != ""
}

func DetectLocalServices() []proto.ExposedService {
	candidates := []proto.ExposedService{
		{Name: "ssh", Target: "127.0.0.1:22"},
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, proto.ExposedService{Name: "rdp", Target: "127.0.0.1:3389"})
	}
	var found []proto.ExposedService
	for _, c := range candidates {
		conn, err := net.DialTimeout("tcp", c.Target, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			found = append(found, c)
		}
	}
	return found
}

func ParseExposeFlag(raw string) ([]proto.ExposedService, error) {
	var out []proto.ExposedService
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var name, target string
		if strings.Contains(part, "=") {
			kv := strings.SplitN(part, "=", 2)
			name = strings.TrimSpace(kv[0])
			target = strings.TrimSpace(kv[1])
		} else {
			target = part
			if _, port, err := net.SplitHostPort(target); err == nil {
				switch port {
				case "22":
					name = "ssh"
				case "3389":
					name = "rdp"
				default:
					name = "tcp-" + port
				}
			} else {
				return nil, fmt.Errorf("无效的暴露配置 %q (示例 ssh=127.0.0.1:22)", part)
			}
		}
		if name == "" || target == "" {
			return nil, fmt.Errorf("无效的暴露配置 %q", part)
		}
		if !strings.Contains(target, ":") {
			target = "127.0.0.1:" + target
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, proto.ExposedService{Name: name, Target: target})
	}
	return out, nil
}

func DefaultDeviceName() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return fmt.Sprintf("%s-peer", runtime.GOOS)
	}
	return strings.TrimSpace(h)
}

func NormalizeServerHTTP(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return DefaultServerURL
	}
	if strings.HasPrefix(s, "wss://") {
		s = "https://" + strings.TrimPrefix(s, "wss://")
	} else if strings.HasPrefix(s, "ws://") {
		s = "http://" + strings.TrimPrefix(s, "ws://")
	} else if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		s = "https://" + s
	}
	return s
}

func HTTPToWS(httpBase string) string {
	if strings.HasPrefix(httpBase, "https://") {
		return "wss://" + strings.TrimPrefix(httpBase, "https://")
	}
	return "ws://" + strings.TrimPrefix(httpBase, "http://")
}

func OpenBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	}
}

func postJSON(httpClient *http.Client, url string, payload any, out any) (int, string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, "", err
	}
	resp, err := httpClient.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode >= 400 {
		var errObj struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errObj)
		msg := errObj.Error
		if msg == "" {
			msg = strings.TrimSpace(string(body))
		}
		return resp.StatusCode, msg, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, "", err
		}
	}
	return resp.StatusCode, "", nil
}

func LoginDirect(serverHTTP, username, password, devName string) (deviceID, resolvedName, deviceToken, accountKey, outUser string, err error) {
	hc := &http.Client{Timeout: 15 * time.Second}
	var resp struct {
		DeviceID    string `json:"device_id"`
		DeviceName  string `json:"device_name"`
		DeviceToken string `json:"device_token"`
		AccountKey  string `json:"account_key"`
		Username    string `json:"username"`
	}
	_, msg, err := postJSON(hc, serverHTTP+"/api/device/login", map[string]string{
		"username": username,
		"password": password,
		"name":     devName,
		"os":       runtime.GOOS,
		"arch":     runtime.GOARCH,
	}, &resp)
	if err != nil {
		if msg != "" {
			return "", "", "", "", "", errors.New(msg)
		}
		return "", "", "", "", "", err
	}
	return resp.DeviceID, resp.DeviceName, resp.DeviceToken, resp.AccountKey, resp.Username, nil
}

func StartDeviceCode(serverHTTP, devName string) (*DeviceCodeResp, error) {
	hc := &http.Client{Timeout: 15 * time.Second}
	var codeResp DeviceCodeResp
	_, msg, err := postJSON(hc, serverHTTP+"/api/device/code", map[string]string{
		"name": devName,
		"os":   runtime.GOOS,
		"arch": runtime.GOARCH,
	}, &codeResp)
	if err != nil {
		if msg != "" {
			return nil, errors.New(msg)
		}
		return nil, err
	}
	return &codeResp, nil
}

var ErrDeviceCodeExpired = errors.New("授权码已过期")

func PollDeviceCode(serverHTTP, deviceCode string) (*DevicePollResp, error) {
	hc := &http.Client{Timeout: 15 * time.Second}
	var pollResp DevicePollResp
	status, pMsg, pErr := postJSON(hc, serverHTTP+"/api/device/poll", map[string]string{
		"device_code": deviceCode,
	}, &pollResp)
	if pErr != nil {
		if status == http.StatusGone || status == http.StatusNotFound {
			if pMsg != "" {
				return nil, fmt.Errorf("%w: %s", ErrDeviceCodeExpired, pMsg)
			}
			return nil, ErrDeviceCodeExpired
		}
		return nil, pErr
	}
	return &pollResp, nil
}

func LoginViaBrowserCode(serverHTTP, devName string, autoOpenBrowser bool) (deviceID, resolvedName, deviceToken, accountKey, outUser string, err error) {
	codeResp, err := StartDeviceCode(serverHTTP, devName)
	if err != nil {
		return "", "", "", "", "", err
	}

	fmt.Println("============================================================")
	fmt.Println("  MeshLink 首次运行设备绑定（绑定后下次打开自动连接）")
	fmt.Printf("  设备名称: %s (%s/%s)\n", devName, runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  授权码  : %s\n", codeResp.UserCode)
	fmt.Printf("  授权链接: %s\n", codeResp.ApproveURL)
	fmt.Println("  请在浏览器打开上方链接，登录账号并点击「批准加入组网」...")
	fmt.Println("============================================================")

	if autoOpenBrowser && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		OpenBrowser(codeResp.ApproveURL)
	}

	deadline := time.Now().Add(time.Duration(codeResp.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		pollResp, pErr := PollDeviceCode(serverHTTP, codeResp.DeviceCode)
		if pErr != nil {
			if errors.Is(pErr, ErrDeviceCodeExpired) {
				return "", "", "", "", "", pErr
			}
			log.Printf("[auth] 轮询授权状态重试中: %v", pErr)
			continue
		}
		if pollResp.Status == "approved" {
			return pollResp.DeviceID, pollResp.DeviceName, pollResp.DeviceToken, pollResp.AccountKey, pollResp.Username, nil
		}
	}
	return "", "", "", "", "", errors.New("等待网页授权超时，请重新运行程序")
}

func PauseBeforeExitIfWindows(interactive bool) {
	if runtime.GOOS == "windows" && interactive {
		fmt.Print("\n按回车键退出...")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
}
