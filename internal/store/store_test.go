package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreAccountDeviceLimitAndPersistence(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	st, err := Open(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	created, err := st.EnsureInitialAdmin("admin", "secret123")
	if err != nil || !created {
		t.Fatalf("EnsureInitialAdmin: created=%v err=%v", created, err)
	}

	u, err := st.AuthenticateUser("admin", "secret123")
	if err != nil {
		t.Fatalf("auth admin failed: %v", err)
	}
	if !u.IsAdmin || u.AccountKey == "" {
		t.Fatalf("unexpected admin user: %+v", u)
	}
	if _, err := st.AuthenticateUser("admin", "wrong"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("expected ErrInvalidCreds, got %v", err)
	}

	// Bind 5 devices -> must succeed
	var devIDs []string
	var firstTok string
	for i := 0; i < MaxDevicesPerUser; i++ {
		d, tok, key, err := st.BindDevice(u.ID, "PC-"+string(rune('A'+i)), "linux", "amd64", "1.2.3.4")
		if err != nil {
			t.Fatalf("bind device %d failed: %v", i+1, err)
		}
		if key != u.AccountKey || tok == "" {
			t.Fatalf("unexpected credentials for device %d", i+1)
		}
		devIDs = append(devIDs, d.ID)
		if i == 0 {
			firstTok = tok
		}
	}

	// 6th device -> MUST be rejected with ErrDeviceLimit
	if _, _, _, err := st.BindDevice(u.ID, "PC-6", "windows", "amd64", "1.2.3.5"); !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("expected ErrDeviceLimit for 6th device, got %v", err)
	}

	// Device auth lookup
	d0, u0, ok := st.AuthenticateDevice(firstTok)
	if !ok || d0.ID != devIDs[0] || u0.ID != u.ID {
		t.Fatalf("AuthenticateDevice failed: ok=%v d=%+v", ok, d0)
	}

	// Rule creation
	rule, err := st.CreateRule(u.ID, devIDs[0], "127.0.0.1:2222", devIDs[1], "ssh")
	if err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}

	// Delete device[0] -> rule must be cleaned up and 1 slot freed for Device Code flow
	if err := st.DeleteDevice(u.ID, devIDs[0]); err != nil {
		t.Fatalf("DeleteDevice failed: %v", err)
	}
	if _, _, ok := st.AuthenticateDevice(firstTok); ok {
		t.Fatal("deleted device token must no longer authenticate")
	}
	if len(st.ListUserRules(u.ID)) != 0 {
		t.Fatalf("expected rule %s to be deleted with device", rule.ID)
	}

	// Device Code browser approval flow
	pending := st.CreateDeviceAuthCode("Laptop-Win", "windows", "amd64", "5.6.7.8")
	if _, err := st.LookupPendingByUserCode(pending.UserCode); err != nil {
		t.Fatalf("LookupPendingByUserCode failed: %v", err)
	}
	approvedDev, err := st.ApproveDeviceAuthCode(u.ID, pending.UserCode, "公司笔记本")
	if err != nil {
		t.Fatalf("ApproveDeviceAuthCode failed: %v", err)
	}
	if approvedDev.Name != "公司笔记本" {
		t.Fatalf("got name %q", approvedDev.Name)
	}
	polled, err := st.PollDeviceAuthCode(pending.DeviceCode)
	if err != nil || !polled.Approved || polled.DeviceToken == "" || polled.DeviceID != approvedDev.ID {
		t.Fatalf("PollDeviceAuthCode failed: %+v err=%v", polled, err)
	}

	// Reload from disk and verify everything persisted
	st2, err := Open(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if st2.CountUserDevices(u.ID) != MaxDevicesPerUser {
		t.Fatalf("reloaded device count=%d want %d", st2.CountUserDevices(u.ID), MaxDevicesPerUser)
	}
	if _, _, ok := st2.AuthenticateDevice(polled.DeviceToken); !ok {
		t.Fatal("approved device token failed after reload")
	}

	// Rate limiter
	for i := 0; i < 3; i++ {
		st2.RecordAuthFailure("9.9.9.9")
	}
	if err := st2.CheckRateLimit("9.9.9.9", 3, time.Minute); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	st2.ClearAuthFailure("9.9.9.9")
	if err := st2.CheckRateLimit("9.9.9.9", 3, time.Minute); err != nil {
		t.Fatalf("expected clear rate limit, got %v", err)
	}
}
