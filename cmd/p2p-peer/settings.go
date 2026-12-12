package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const settingsFileName = "p2p-peer-settings.json"

type clientSettings struct {
	AutoStart   bool `json:"auto_start"`
	AutoConnect bool `json:"auto_connect"`
	AutoUpdate  bool `json:"auto_update"`
}

func defaultClientSettings() clientSettings {
	return clientSettings{
		AutoConnect: true,
		AutoUpdate:  true,
	}
}

func clientSettingsPath(exePath string) string {
	if exePath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(exePath), settingsFileName)
}

func loadClientSettings(path string) (clientSettings, bool, error) {
	settings := defaultClientSettings()
	if path == "" {
		return settings, false, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return settings, false, nil
	}
	if err != nil {
		return settings, false, err
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return defaultClientSettings(), true, fmt.Errorf("parse %s: %w", path, err)
	}
	return settings, true, nil
}

func saveClientSettings(path string, settings clientSettings) error {
	if path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".p2p-peer-settings-*.tmp")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func startupArgs(args []string) []string {
	filtered := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		name := strings.TrimLeft(arg, "-")
		if strings.HasPrefix(name, "user=") || strings.HasPrefix(name, "pass=") {
			continue
		}
		if name == "user" || name == "pass" {
			if index+1 < len(args) {
				index++
			}
			continue
		}
		if name == "relogin" || name == "update" || name == "no-auto-update" {
			if index+1 < len(args) && (strings.EqualFold(args[index+1], "true") || strings.EqualFold(args[index+1], "false")) {
				index++
			}
			continue
		}
		if strings.HasPrefix(name, "relogin=") || strings.HasPrefix(name, "update=") || strings.HasPrefix(name, "no-auto-update=") {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}
