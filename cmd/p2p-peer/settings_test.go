package main

import (
	"os"
	"path/filepath"
	"testing"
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
