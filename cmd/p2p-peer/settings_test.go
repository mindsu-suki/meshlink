package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mindsu-suki/meshlink/internal/peer"
	"github.com/mindsu-suki/meshlink/internal/proto"
)

func TestClientSettingsDefaultsAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), settingsFileName)
	settings, exists, err := loadClientSettings(path)
	if err != nil || exists {
		t.Fatalf("missing settings: exists=%v err=%v", exists, err)
	}
	if !settings.AutoConnect || !settings.AutoUpdate || settings.AutoStart {
		t.Fatalf("unexpected defaults: %+v", settings)
	}
	settings.AutoStart = true
	settings.AutoConnect = false
	settings.AutoUpdate = false
	if err := saveClientSettings(path, settings); err != nil {
		t.Fatal(err)
	}
	loaded, exists, err := loadClientSettings(path)
	if err != nil || !exists {
		t.Fatalf("saved settings: exists=%v err=%v", exists, err)
	}
	if loaded != settings {
		t.Fatalf("settings changed: got %+v want %+v", loaded, settings)
	}
}

func TestClientSettingsRejectsInvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), settingsFileName)
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := loadClientSettings(path); err == nil || !exists {
		t.Fatalf("invalid settings accepted: exists=%v err=%v", exists, err)
	}
}

func TestStartupArgsExcludeCredentials(t *testing.T) {
	args := []string{"-server", "https://p2p.example.com", "-user", "admin", "-pass=secret", "-name", "desktop", "-relogin", "false", "-update=true", "--no-auto-update"}
	want := []string{"-server", "https://p2p.example.com", "-name", "desktop"}
	got := startupArgs(args)
	if len(got) != len(want) {
		t.Fatalf("startup args: got %v want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("startup args: got %v want %v", got, want)
		}
	}
}

func TestTrayCloseMenuStateAndStatusText(t *testing.T) {
	stopped := buildTrayCloseMenuState(false, peer.AppSnapshot{})
	if !stopped.AllDisabled || !stopped.EmptyVisible || len(stopped.Peers) != 0 {
		t.Fatalf("unexpected stopped state: %+v", stopped)
	}

	snap := peer.AppSnapshot{
		Connected: true,
		Role:      proto.RoleConnector,
		Peers: []peer.PeerSnapshot{
			{ID: "d1", Name: "家里主机", Online: true, Mode: "p2p", RTTMs: 14, LinkAllowed: true},
			{ID: "d2", Name: "实验室", Online: true, Mode: "disconnected", LinkAllowed: true, Disconnected: true, DisconnectedBySelf: true},
			{ID: "d3", Name: "另一台连接端", Online: true, Mode: "idle", LinkAllowed: false},
		},
	}
	status := trayStatusText(snap)
	if !strings.Contains(status, "连接端") || !strings.Contains(status, "1 台在线") || !strings.Contains(status, "1 台已关闭") {
		t.Fatalf("unexpected trayStatusText: %q", status)
	}

	menu := buildTrayCloseMenuState(true, snap)
	if menu.AllChecked || menu.AllDisabled || menu.AllIsReconnect || menu.EmptyVisible {
		t.Fatalf("unexpected active menu header: %+v", menu)
	}
	if len(menu.Peers) != 2 {
		t.Fatalf("role-incompatible peer should be excluded, got %+v", menu.Peers)
	}
	if menu.Peers[0].PeerID != "d1" || menu.Peers[0].Disconnected || !strings.Contains(menu.Peers[0].Title, "P2P 14ms") {
		t.Fatalf("unexpected peer[0]: %+v", menu.Peers[0])
	}
	if menu.Peers[1].PeerID != "d2" || !menu.Peers[1].Disconnected || !strings.Contains(menu.Peers[1].Title, "已关闭") {
		t.Fatalf("unexpected peer[1]: %+v", menu.Peers[1])
	}

	snap.DisconnectAll = true
	allClosed := buildTrayCloseMenuState(true, snap)
	if !allClosed.AllChecked || !allClosed.AllIsReconnect || allClosed.AllDisabled {
		t.Fatalf("expected all-closed toggle state, got %+v", allClosed)
	}
	if !strings.Contains(trayStatusText(snap), "已关闭所有连接") {
		t.Fatalf("unexpected disconnect-all status: %q", trayStatusText(snap))
	}
}
