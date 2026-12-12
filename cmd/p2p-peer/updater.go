package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type updateCheckResp struct {
	Available bool   `json:"available"`
	Filename  string `json:"filename"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	UpdatedAt int64  `json:"updated_at"`
}

func cleanupOldBinary(exePath string) {
	if exePath == "" {
		return
	}
	_ = os.Remove(exePath + ".old")
	_ = os.Remove(exePath + ".new")
}

func fileSHA256Hex(path string) (string, error) {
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

func resolveSelfExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		return resolved, nil
	}
	return exe, nil
}

func checkAndSelfUpdate(serverHTTP, deviceToken, exePath, osName, arch string) (updated bool, finalSHA string, err error) {
	return checkAndSelfUpdateContext(context.Background(), serverHTTP, deviceToken, exePath, osName, arch)
}

func checkAndSelfUpdateContext(ctx context.Context, serverHTTP, deviceToken, exePath, osName, arch string) (updated bool, finalSHA string, err error) {
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	curSHA, err := fileSHA256Hex(exePath)
	if err != nil {
		return false, "", fmt.Errorf("read current binary hash: %w", err)
	}

	q := url.Values{}
	q.Set("os", osName)
	q.Set("arch", arch)
	checkURL := strings.TrimRight(serverHTTP, "/") + "/api/mesh/update/check?" + q.Encode()

	checkClient := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checkURL, nil)
	if err != nil {
		return false, curSHA, err
	}
	req.Header.Set("Authorization", "Bearer "+deviceToken)

	resp, err := checkClient.Do(req)
	if err != nil {
		return false, curSHA, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		return false, curSHA, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, curSHA, fmt.Errorf("update check HTTP %d", resp.StatusCode)
	}

	var info updateCheckResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32*1024)).Decode(&info); err != nil {
		return false, curSHA, err
	}
	if !info.Available || info.SHA256 == "" || strings.EqualFold(info.SHA256, curSHA) {
		return false, curSHA, nil
	}
	if err := ctx.Err(); err != nil {
		return false, curSHA, err
	}

	log.Printf("[update] 发现服务端新版本 (%s -> %s, %.1f MB)，正在自动下载更新...",
		shortHash(curSHA), shortHash(info.SHA256), float64(info.Size)/(1024*1024))

	dlURL := strings.TrimRight(serverHTTP, "/") + "/api/mesh/update/download?" + q.Encode()
	dlClient := &http.Client{Timeout: 90 * time.Second}
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return false, curSHA, err
	}
	dlReq.Header.Set("Authorization", "Bearer "+deviceToken)

	dlResp, err := dlClient.Do(dlReq)
	if err != nil {
		return false, curSHA, err
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		return false, curSHA, fmt.Errorf("download update HTTP %d", dlResp.StatusCode)
	}

	newPath := exePath + ".new"
	outFile, err := os.OpenFile(newPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return false, curSHA, fmt.Errorf("create temp binary %s: %w", newPath, err)
	}

	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(outFile, h), dlResp.Body)
	closeErr := outFile.Close()
	if copyErr != nil {
		_ = os.Remove(newPath)
		return false, curSHA, fmt.Errorf("download interrupted: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(newPath)
		return false, curSHA, closeErr
	}

	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, info.SHA256) {
		_ = os.Remove(newPath)
		return false, curSHA, fmt.Errorf("checksum mismatch: got %s want %s", shortHash(gotSHA), shortHash(info.SHA256))
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(newPath)
		return false, curSHA, err
	}

	if err := replaceBinaryAtomically(exePath, newPath, osName); err != nil {
		_ = os.Remove(newPath)
		return false, curSHA, err
	}
	return true, gotSHA, nil
}

func replaceBinaryAtomically(exePath, newPath, osName string) error {
	if osName == "windows" {
		oldPath := exePath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(exePath, oldPath); err != nil {
			return fmt.Errorf("rename running exe to .old: %w", err)
		}
		if err := os.Rename(newPath, exePath); err != nil {
			_ = os.Rename(oldPath, exePath)
			return fmt.Errorf("replace exe failed (rolled back): %w", err)
		}
		return nil
	}
	if err := os.Chmod(newPath, 0755); err != nil {
		return err
	}
	if err := os.Rename(newPath, exePath); err != nil {
		return fmt.Errorf("replace binary: %w", err)
	}
	return nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func envWithSkipUpdate() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "P2P_SKIP_UPDATE=") {
			out = append(out, kv)
		}
	}
	return append(out, "P2P_SKIP_UPDATE=1")
}
