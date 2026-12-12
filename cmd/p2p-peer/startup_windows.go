//go:build windows

package main

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	autoStartKeyPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	autoStartValueName = "MeshLink"
)

func startupCommand(exePath string, args []string) string {
	parts := []string{`"` + strings.ReplaceAll(exePath, `"`, `\"`) + `"`}
	for _, arg := range startupArgs(args) {
		parts = append(parts, windows.EscapeArg(arg))
	}
	return strings.Join(parts, " ")
}

func setAutoStart(enabled bool, exePath string, args []string) error {
	if exePath == "" {
		return errors.New("无法确定程序路径")
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, autoStartKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开开机自启注册表项: %w", err)
	}
	defer key.Close()
	if !enabled {
		if err := key.DeleteValue(autoStartValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("删除开机自启注册表项: %w", err)
		}
		return nil
	}
	if err := key.SetStringValue(autoStartValueName, startupCommand(exePath, args)); err != nil {
		return fmt.Errorf("写入开机自启注册表项: %w", err)
	}
	return nil
}

func isAutoStartEnabled(exePath string, args []string) bool {
	if exePath == "" {
		return false
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, autoStartKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetStringValue(autoStartValueName)
	return err == nil && value == startupCommand(exePath, args)
}
