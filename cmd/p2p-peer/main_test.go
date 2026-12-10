package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestSelfUpdateCheckDownloadAndChecksumGuard(t *testing.T) {
	dir := t.TempDir()
	curExe := filepath.Join(dir, "p2p-peer")
	if err := os.WriteFile(curExe, []byte("old-binary-v1"), 0755); err != nil {
		t.Fatal(err)
	}
	newBin := []byte("brand-new-binary-v2-payload")
	newTmp := filepath.Join(dir, "server-bin")
	if err := os.WriteFile(newTmp, newBin, 0644); err != nil {
		t.Fatal(err)
	}
	wantSHA, err := fileSHA256Hex(newTmp)
	if err != nil {
		t.Fatal(err)
	}

	serveBadHash := false
	mux := http.NewServeMux()
	mux.HandleFunc("/api/mesh/update/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dev-tok" {
			http.Error(w, "unauth", 401)
			return
		}
		hash := wantSHA
		if serveBadHash {
			hash = "0000000000000000000000000000000000000000000000000000000000000000"
		}
		_ = json.NewEncoder(w).Encode(updateCheckResp{
			Available: true,
			Filename:  "p2p-peer-linux-amd64",
			SHA256:    hash,
			Size:      int64(len(newBin)),
		})
	})
	mux.HandleFunc("/api/mesh/update/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dev-tok" {
			http.Error(w, "unauth", 401)
			return
		}
		_, _ = w.Write(newBin)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Corrupted checksum must be rejected and leave original binary untouched
	serveBadHash = true
	updated, _, err := checkAndSelfUpdate(ts.URL, "dev-tok", curExe, "linux", "amd64")
	if err == nil || updated {
		t.Fatalf("expected checksum mismatch error, got updated=%v err=%v", updated, err)
	}
	gotBytes, _ := os.ReadFile(curExe)
	if string(gotBytes) != "old-binary-v1" {
		t.Fatalf("original binary was modified on bad hash: %q", string(gotBytes))
	}

	// 2. Valid update replaces binary atomically (Unix path)
	serveBadHash = false
	updated, sha, err := checkAndSelfUpdate(ts.URL, "dev-tok", curExe, "linux", "amd64")
	if err != nil || !updated || sha != wantSHA {
		t.Fatalf("expected update success, got updated=%v sha=%q err=%v", updated, sha, err)
	}
	gotBytes, _ = os.ReadFile(curExe)
	if string(gotBytes) != string(newBin) {
		t.Fatalf("binary content mismatch after update: %q", string(gotBytes))
	}

	// 3. Second check sees identical SHA256 -> no-op
	updated, _, err = checkAndSelfUpdate(ts.URL, "dev-tok", curExe, "linux", "amd64")
	if err != nil || updated {
		t.Fatalf("expected already-up-to-date no-op, got updated=%v err=%v", updated, err)
	}

	// 4. Windows rename-to-.old swap path + cleanupOldBinary
	winExe := filepath.Join(dir, "p2p-peer.exe")
	_ = os.WriteFile(winExe, []byte("old-win-exe"), 0755)
	updated, _, err = checkAndSelfUpdate(ts.URL, "dev-tok", winExe, "windows", "amd64")
	if err != nil || !updated {
		t.Fatalf("windows swap failed: updated=%v err=%v", updated, err)
	}
	if _, err := os.Stat(winExe + ".old"); err != nil {
		t.Fatalf("expected .old backup on windows swap: %v", err)
	}
	cleanupOldBinary(winExe)
	if _, err := os.Stat(winExe + ".old"); !os.IsNotExist(err) {
		t.Fatal("expected cleanupOldBinary to remove .old")
	}
}

