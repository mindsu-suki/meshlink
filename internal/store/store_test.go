package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mindsu-suki/meshlink/internal/proto"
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

func TestStoreRolesAndLinkPolicies(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	st, err := Open(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureInitialAdmin("admin", "secret123"); err != nil {
		t.Fatal(err)
	}
	u, err := st.AuthenticateUser("admin", "secret123")
	if err != nil {
		t.Fatal(err)
	}

	dA, _, _, err := st.BindDevice(u.ID, "Client-A", "windows", "amd64", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	dB, _, _, err := st.BindDevice(u.ID, "Server-B", "linux", "amd64", "2.2.2.2")
	if err != nil {
		t.Fatal(err)
	}
	dC, _, _, err := st.BindDevice(u.ID, "Client-C", "windows", "amd64", "3.3.3.3")
	if err != nil {
		t.Fatal(err)
	}

	// Update roles & reject invalid role
	badRole := "router"
	if _, err := st.UpdateDevice(u.ID, dA.ID, nil, nil, &badRole); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad role, got %v", err)
	}
	connRole := proto.RoleConnector
	tgtRole := proto.RoleTarget
	if dev, err := st.UpdateDevice(u.ID, dA.ID, nil, nil, &connRole); err != nil || dev.Role != proto.RoleConnector {
		t.Fatalf("UpdateDevice A connector failed: dev=%+v err=%v", dev, err)
	}
	if dev, err := st.UpdateDevice(u.ID, dB.ID, nil, nil, &tgtRole); err != nil || dev.Role != proto.RoleTarget {
		t.Fatalf("UpdateDevice B target failed: dev=%+v err=%v", dev, err)
	}
	if _, err := st.UpdateDevice(u.ID, dC.ID, nil, nil, &connRole); err != nil {
		t.Fatal(err)
	}

	// Role compatibility checks
	if ok, roleOK, disc := st.CheckPairLinkPolicy(u.ID, dA.ID, dB.ID); !ok || !roleOK || disc {
		t.Fatalf("connector<->target should be allowed: ok=%v roleOK=%v disc=%v", ok, roleOK, disc)
	}
	if ok, roleOK, _ := st.CheckPairLinkPolicy(u.ID, dA.ID, dC.ID); !ok || roleOK {
		t.Fatalf("connector<->connector must be disallowed: ok=%v roleOK=%v", ok, roleOK)
	}

	// Rule creation enforces role direction
	if _, err := st.CreateRule(u.ID, dB.ID, "127.0.0.1:2222", dA.ID, "ssh"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("target as source must fail, got %v", err)
	}
	if _, err := st.CreateRule(u.ID, dA.ID, "127.0.0.1:2222", dC.ID, "ssh"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("connector as target must fail, got %v", err)
	}
	if _, err := st.CreateRule(u.ID, dA.ID, "127.0.0.1:2222", dB.ID, "ssh"); err != nil {
		t.Fatalf("connector -> target rule should succeed, got %v", err)
	}

	// Disconnect single pair A <-> B
	if err := st.SetDeviceLinkPolicy(u.ID, dA.ID, "disconnect", dB.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, disc := st.CheckPairLinkPolicy(u.ID, dA.ID, dB.ID); !disc {
		t.Fatal("expected A<->B disconnected")
	}
	// Reconnect from B side should clear A's block on B
	if err := st.SetDeviceLinkPolicy(u.ID, dB.ID, "reconnect", dA.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, disc := st.CheckPairLinkPolicy(u.ID, dA.ID, dB.ID); disc {
		t.Fatal("expected A<->B reconnected")
	}

	// Disconnect all on B, then selectively reconnect only A<->B -> C<->B remains disconnected
	if err := st.SetDeviceLinkPolicy(u.ID, dB.ID, "disconnect", "", true); err != nil {
		t.Fatal(err)
	}
	if _, _, disc := st.CheckPairLinkPolicy(u.ID, dA.ID, dB.ID); !disc {
		t.Fatal("expected A<->B disconnected after B disconnect all")
	}
	if _, _, disc := st.CheckPairLinkPolicy(u.ID, dC.ID, dB.ID); !disc {
		t.Fatal("expected C<->B disconnected after B disconnect all")
	}
	if err := st.SetDeviceLinkPolicy(u.ID, dB.ID, "reconnect", dA.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, disc := st.CheckPairLinkPolicy(u.ID, dA.ID, dB.ID); disc {
		t.Fatal("expected A<->B reconnected")
	}
	if _, _, disc := st.CheckPairLinkPolicy(u.ID, dC.ID, dB.ID); !disc {
		t.Fatal("expected C<->B to remain disconnected after selective reconnect")
	}

	// Reload from disk and verify persistence
	st2, err := Open(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	reloadedA, ok := st2.GetDevice(u.ID, dA.ID)
	if !ok || reloadedA.Role != proto.RoleConnector {
		t.Fatalf("persisted role lost: %+v", reloadedA)
	}
	if _, _, disc := st2.CheckPairLinkPolicy(u.ID, dC.ID, dB.ID); !disc {
		t.Fatal("expected C<->B disconnect policy persisted")
	}

	// Account-wide disconnect & reconnect
	if err := st2.SetAccountLinkPolicy(u.ID, "disconnect"); err != nil {
		t.Fatal(err)
	}
	if _, _, disc := st2.CheckPairLinkPolicy(u.ID, dA.ID, dB.ID); !disc {
		t.Fatal("expected A<->B disconnected after account disconnect")
	}
	if err := st2.SetAccountLinkPolicy(u.ID, "reconnect"); err != nil {
		t.Fatal(err)
	}
	if _, _, disc := st2.CheckPairLinkPolicy(u.ID, dA.ID, dB.ID); disc {
		t.Fatal("expected A<->B reconnected after account reconnect")
	}

	// Delete device prunes DisconnectedPeers
	if err := st2.SetDeviceLinkPolicy(u.ID, dB.ID, "disconnect", dC.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := st2.DeleteDevice(u.ID, dC.ID); err != nil {
		t.Fatal(err)
	}
	reloadedB, _ := st2.GetDevice(u.ID, dB.ID)
	if len(reloadedB.DisconnectedPeers) != 0 {
		t.Fatalf("expected deleted peer pruned from DisconnectedPeers, got %v", reloadedB.DisconnectedPeers)
	}
}
