package mobile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mindsu-suki/meshlink/internal/peer"
)

func updateResponse(client *http.Client, cfg *peer.PeerConfig, action string) (*http.Response, error) {
	url := peer.NormalizeServerHTTP(cfg.Server) + "/api/mesh/update/" + action + "?os=android&arch=arm64"
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.DeviceToken)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("更新服务返回 HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func apkChecksum(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return ""
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// FetchUpdate downloads a different APK and verifies its advertised digest.
// Android checks the package, version and signing certificate before installation.
func FetchUpdate(configPath, installedAPK, destination string) (bool, error) {
	cfg, exists, err := peer.LoadConfig(configPath)
	if err != nil {
		return false, err
	}
	if !exists || cfg == nil {
		return false, fmt.Errorf("设备尚未绑定")
	}
	if cfg.DeviceToken == "" {
		return false, fmt.Errorf("设备凭证缺失，请重新绑定")
	}
	if cfg.Server == "" {
		return false, fmt.Errorf("服务器地址缺失，请重新绑定")
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := updateResponse(client, cfg, "check")
	if err != nil {
		return false, err
	}
	var update struct {
		Available bool   `json:"available"`
		SHA256    string `json:"sha256"`
		Size      int64  `json:"size"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&update)
	resp.Body.Close()
	if err != nil || !update.Available {
		return false, err
	}
	checksum, err := hex.DecodeString(update.SHA256)
	if err != nil || len(checksum) != sha256.Size || update.Size <= 0 || update.Size > 128<<20 {
		return false, fmt.Errorf("APK 更新信息无效")
	}
	if strings.EqualFold(apkChecksum(installedAPK), update.SHA256) {
		return false, nil
	}
	if strings.EqualFold(apkChecksum(destination), update.SHA256) {
		return true, nil
	}
	resp, err = updateResponse(client, cfg, "download")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	file, err := os.CreateTemp(filepath.Dir(destination), "meshlink-*.part")
	if err != nil {
		return false, err
	}
	defer os.Remove(file.Name())
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(resp.Body, update.Size+1))
	closeErr := file.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	if size != update.Size || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), update.SHA256) {
		return false, fmt.Errorf("APK 下载校验失败")
	}
	if err := os.Rename(file.Name(), destination); err != nil {
		return false, err
	}
	return true, nil
}
