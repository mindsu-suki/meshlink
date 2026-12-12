package mobile

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/mindsu-suki/meshlink/internal/peer"
)

func TestFetchUpdateChecksContentsAndReusesVerifiedDownload(t *testing.T) {
	const release = "new apk"
	var corrupt atomic.Bool
	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" || r.URL.RawQuery != "os=android&arch=arm64" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/mesh/update/check":
			fmt.Fprintf(w, `{"available":true,"size":%d,"sha256":"%x"}`, len(release), sha256.Sum256([]byte(release)))
		case "/api/mesh/update/download":
			downloads.Add(1)
			if corrupt.Load() {
				fmt.Fprint(w, "bad apk")
				return
			}
			fmt.Fprint(w, release)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	destination := filepath.Join(dir, "update.apk")
	if err := peer.SaveConfig(config, &peer.PeerConfig{Server: server.URL, DeviceToken: "test-token"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("prior download"), 0600); err != nil {
		t.Fatal(err)
	}
	corrupt.Store(true)
	if available, err := FetchUpdate(config, "", destination); err == nil || available {
		t.Fatalf("accepted corrupted APK: %v, %v", available, err)
	}
	if saved, err := os.ReadFile(destination); err != nil || string(saved) != "prior download" {
		t.Fatalf("previous file lost: %q, %v", saved, err)
	}
	corrupt.Store(false)
	for attempt := 0; attempt < 2; attempt++ {
		if available, err := FetchUpdate(config, "", destination); err != nil || !available {
			t.Fatalf("expected verified APK: %v, %v", available, err)
		}
	}
	if available, err := FetchUpdate(config, destination, destination); err != nil || available {
		t.Fatalf("installed release offered again: %v, %v", available, err)
	}
	if count := downloads.Load(); count != 2 {
		t.Fatalf("expected two downloads, got %d", count)
	}
}

func TestFetchUpdateRequiresBinding(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	destination := filepath.Join(dir, "update.apk")
	if available, err := FetchUpdate(config, "", destination); err == nil || available {
		t.Fatalf("missing config accepted: %v, %v", available, err)
	}
	if err := peer.SaveConfig(config, &peer.PeerConfig{Server: "https://p2p.example.com"}); err != nil {
		t.Fatal(err)
	}
	if available, err := FetchUpdate(config, "", destination); err == nil || available {
		t.Fatalf("missing device token accepted: %v, %v", available, err)
	}
}
