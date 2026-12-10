package mobile

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestMobileLoginProfileAndClearBinding(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/device/login", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		if req["username"] != "alice" || req["password"] != "secret" {
			http.Error(w, `{"error":"invalid credentials"}`, 401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"device_id":    "dev-phone-1",
			"device_name":  req["name"],
			"device_token": "tok-123456",
			"account_key":  "acc-key-999",
			"username":     "alice",
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cfgPath := filepath.Join(t.TempDir(), "p2p-config.json")

	// Initially unbound
	var prof profileDTO
	if err := json.Unmarshal([]byte(LoadProfileJSON(cfgPath)), &prof); err != nil {
		t.Fatal(err)
	}
	if prof.Bound {
		t.Fatalf("expected initially unbound, got %+v", prof)
	}

	// Direct login succeeds and persists config
	out, err := LoginDirect(ts.URL, "alice", "secret", "Pixel-Test", cfgPath)
	if err != nil {
		t.Fatalf("LoginDirect failed: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &prof); err != nil {
		t.Fatal(err)
	}
	if !prof.Bound || prof.DeviceID != "dev-phone-1" || prof.DeviceName != "Pixel-Test" || prof.Username != "alice" {
		t.Fatalf("unexpected profile after login: %+v", prof)
	}

	// ClearBinding removes token while keeping server URL
	if err := ClearBinding(cfgPath); err != nil {
		t.Fatalf("ClearBinding failed: %v", err)
	}
	if err := json.Unmarshal([]byte(LoadProfileJSON(cfgPath)), &prof); err != nil {
		t.Fatal(err)
	}
	if prof.Bound || prof.Server != ts.URL {
		t.Fatalf("unexpected profile after clear: %+v", prof)
	}
}

func TestMobileDeviceCodeFlow(t *testing.T) {
	polls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/device/code", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code": "dc-xyz",
			"user_code":   "ABCD-1234",
			"expires_in":  300,
			"approve_url": "https://example.com/approve?code=ABCD-1234",
		})
	})
	mux.HandleFunc("/api/device/poll", func(w http.ResponseWriter, r *http.Request) {
		polls++
		if polls == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":       "approved",
			"device_id":    "dev-phone-2",
			"device_name":  "Galaxy-S24",
			"device_token": "tok-approved",
			"account_key":  "acc-key-2",
			"username":     "bob",
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cfgPath := filepath.Join(t.TempDir(), "p2p-config.json")
	codeJSON, err := StartDeviceCode(ts.URL, "Galaxy-S24")
	if err != nil {
		t.Fatalf("StartDeviceCode failed: %v", err)
	}
	var codeResp struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	if err := json.Unmarshal([]byte(codeJSON), &codeResp); err != nil {
		t.Fatal(err)
	}
	if codeResp.UserCode != "ABCD-1234" {
		t.Fatalf("unexpected user_code: %+v", codeResp)
	}

	p1, err := PollDeviceCode(ts.URL, codeResp.DeviceCode, cfgPath)
	if err != nil || p1 == "" {
		t.Fatalf("first poll failed: %v", err)
	}
	p2, err := PollDeviceCode(ts.URL, codeResp.DeviceCode, cfgPath)
	if err != nil {
		t.Fatalf("second poll failed: %v", err)
	}
	var pollRes struct {
		Status   string `json:"status"`
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(p2), &pollRes); err != nil {
		t.Fatal(err)
	}
	if pollRes.Status != "approved" || pollRes.DeviceID != "dev-phone-2" {
		t.Fatalf("unexpected approved poll result: %+v", pollRes)
	}

	// Check state JSON is valid while stopped
	var st stateDTO
	if err := json.Unmarshal([]byte(GetStateJSON()), &st); err != nil {
		t.Fatalf("GetStateJSON invalid: %v", err)
	}
	if st.Running {
		t.Fatal("expected not running")
	}
}
