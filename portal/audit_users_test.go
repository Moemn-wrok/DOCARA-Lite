package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newTestPortalForUsers() (*Portal, string) {
	tok := "test-admin-tok"
	p := &Portal{
		dryRun:         true,
		usersCfg:       make(map[string]UserConfig),
		sessions:       make(map[string]*Session),
		logoutReceipts: make(map[string]*LogoutReceipt),
		userBaseUsed:   make(map[string]uint64),
		blockedDnIPs:   make(map[string]time.Time),
		vpnLimiters:    make(map[string]*userRateLimiter),
		userBudgets:    make(map[string]*userQuotaBudget),
		userMarkID:     make(map[string]int),
		nextMarkID:     10,
		devNames:       make(map[string]string),
		adminTokens:    map[string]time.Time{tok: time.Now().Add(time.Hour)},
		state: PersistentState{
			Users:   make(map[string]*UserState),
			Cookies: make(map[string]*HotspotCookie),
		},
		cfg: AppConfig{
			RouterIP:      "10.0.0.1",
			ListenPort:    8080,
			VPNProxyPort:  8443,
			BrandSubtitle: "HOME WI-FI",
			AdminUser:     "admin",
			AdminPass:     "secret",
		},
	}
	return p, tok
}

func doAdminJSON(t *testing.T, handler http.HandlerFunc, tok string, payload map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/api/test", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestBugA_UserCreateAndEditUniqueness(t *testing.T) {
	p, tok := newTestPortalForUsers()

	// 1. Create "ahmed" with password "123", quota 30 GB
	rec := doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":         "create",
		"username":     "ahmed",
		"password":     "123",
		"quota_gb":     30,
		"used_mb":      0,
		"shared_users": 3,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create ahmed: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// Simulate consumed quota and saved auto-login cookie and userBaseUsed
	p.mu.Lock()
	p.state.Users["ahmed"].UsedBytes = 500 * mbBytes
	p.state.Users["ahmed"].UsedDnBytes = 500 * mbBytes
	p.state.Cookies["AA:BB:CC:DD:EE:01"] = &HotspotCookie{
		Token:    "cookie-tok-1",
		MAC:      "AA:BB:CC:DD:EE:01",
		Username: "ahmed",
	}
	p.userBaseUsed["ahmed"] = 100 * mbBytes
	p.mu.Unlock()

	// 2. Exact duplicate create -> 409 Conflict, original intact
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":     "create",
		"username": "ahmed",
		"password": "1234",
		"quota_gb": 10,
		"used_mb":  0,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("exact duplicate create: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	if got := p.usersCfg["ahmed"].Password; got != "123" {
		t.Fatalf("duplicate create overwrote password: got %q, want %q", got, "123")
	}
	if got := p.state.Users["ahmed"].UsedBytes; got != 500*mbBytes {
		t.Fatalf("duplicate create wiped used_bytes: got %d, want %d", got, 500*mbBytes)
	}
	if _, ok := p.state.Cookies["AA:BB:CC:DD:EE:01"]; !ok {
		t.Fatalf("duplicate create erased existing auto-login cookie")
	}

	// 3. Case-variant duplicate create -> 409 Conflict
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":     "create",
		"username": "AhMeD",
		"password": "999",
		"quota_gb": 10,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("case-variant duplicate create: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	if len(p.usersCfg) != 1 {
		t.Fatalf("case-variant duplicate inserted second user: count=%d", len(p.usersCfg))
	}

	// 4. Whitespace-padded duplicate create -> 409 Conflict
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":     "create",
		"username": "  AHMED  ",
		"password": "999",
		"quota_gb": 10,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("whitespace-padded duplicate create: got %d (%s), want 409", rec.Code, rec.Body.String())
	}

	// 5. Omitted mode defaults to "create" -> 409 Conflict
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"username": "ahmed",
		"password": "999",
		"quota_gb": 10,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("omitted mode on existing user: got %d (%s), want 409", rec.Code, rec.Body.String())
	}

	// 6. Invalid mode -> 400 Bad Request
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":     "upsert",
		"username": "bob",
		"password": "123",
		"quota_gb": 10,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid mode: got %d (%s), want 400", rec.Code, rec.Body.String())
	}

	// 7. Missing edit target -> 404 Not Found
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":     "edit",
		"username": "ghost",
		"password": "123",
		"quota_gb": 10,
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("edit missing user: got %d (%s), want 404", rec.Code, rec.Body.String())
	}

	// 8. Valid edit preserving password & usage & cookie
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":         "edit",
		"username":     "ahmed",
		"password":     "",
		"quota_gb":     50,
		"shared_users": 4,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid edit (blank pass): got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if p.usersCfg["ahmed"].Password != "123" || p.usersCfg["ahmed"].QuotaGB != 50 {
		t.Fatalf("edit did not preserve password or update quota: %+v", p.usersCfg["ahmed"])
	}
	if p.state.Users["ahmed"].UsedBytes != 500*mbBytes {
		t.Fatalf("edit unexpectedly altered used_bytes: %d", p.state.Users["ahmed"].UsedBytes)
	}
	if _, ok := p.state.Cookies["AA:BB:CC:DD:EE:01"]; !ok {
		t.Fatalf("edit with unchanged password erased cookie")
	}

	// 9. Valid edit changing password + manual used_mb clears cookies & userBaseUsed (F-25)
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":         "edit",
		"username":     "ahmed",
		"password":     "newpass",
		"quota_gb":     50,
		"used_mb":      120,
		"shared_users": 4,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid edit (new pass + used_mb): got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if p.usersCfg["ahmed"].Password != "newpass" {
		t.Fatalf("edit did not update password")
	}
	if _, ok := p.state.Cookies["AA:BB:CC:DD:EE:01"]; ok {
		t.Fatalf("edit with changed password failed to erase cookie")
	}
	if _, ok := p.userBaseUsed["ahmed"]; ok {
		t.Fatalf("manual used_mb edit failed to clear userBaseUsed")
	}

	// 10. Delete missing -> 404; delete with surrounding whitespace -> 200 (F-25)
	rec = doAdminJSON(t, p.handleAdminUserDelete, tok, map[string]interface{}{"username": "nonexistent"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing: got %d (%s), want 404", rec.Code, rec.Body.String())
	}
	rec = doAdminJSON(t, p.handleAdminUserDelete, tok, map[string]interface{}{"username": "  ahmed  "})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete trimmed ahmed: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if _, ok := p.usersCfg["ahmed"]; ok {
		t.Fatalf("ahmed still present after delete")
	}
}

func TestBugA_ImportMikrotikCanonicalizesCase(t *testing.T) {
	p, _ := newTestPortalForUsers()
	p.usersCfg["ahmed"] = UserConfig{Username: "ahmed", Password: "123", QuotaGB: 30, SharedUsers: 2}
	p.state.Users["ahmed"] = &UserState{UsedBytes: 100, QuotaBytes: 30 * gbBytes}
	p.state.UserOrder = []string{"ahmed"}

	mp, err := parseMikrotikContent("DOCARA:AHMED~2000~500:|SYS=123|SEQ=10|END")
	if err != nil {
		t.Fatalf("parseMikrotikContent: %v", err)
	}
	added := p.importMikrotikLocked(mp, nil, nil)
	if added != 0 {
		t.Fatalf("expected 0 new users on case-variant import, got %d", added)
	}
	if len(p.usersCfg) != 1 || len(p.state.Users) != 1 {
		t.Fatalf("expected 1 canonical user, got cfg=%d state=%d", len(p.usersCfg), len(p.state.Users))
	}
	if p.state.Users["ahmed"].UsedBytes != 500 || p.state.Users["ahmed"].QuotaBytes != 2500 {
		t.Fatalf("unexpected imported bytes: %+v", p.state.Users["ahmed"])
	}
}

func TestTokenGeneratorsNonEmpty(t *testing.T) {
	if tok := newAdminToken(); len(tok) != 48 {
		t.Fatalf("unexpected admin token length: %d", len(tok))
	}
	if tok := newHotspotToken(); len(tok) != 40 {
		t.Fatalf("unexpected hotspot token length: %d", len(tok))
	}
}
