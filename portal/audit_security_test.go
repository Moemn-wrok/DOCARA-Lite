package main

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestF07_CSRFAndMethodEnforcement(t *testing.T) {
	p, tok := newTestPortalForUsers()

	// Wrong HTTP method -> 405 (not silent 200 empty body)
	req := httptest.NewRequest(http.MethodGet, "/admin/api/user/save", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec := httptest.NewRecorder()
	p.handleAdminUserSave(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /admin/api/user/save: got %d, want 405", rec.Code)
	}

	// Cross-origin Origin header -> 403
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/user/reset", strings.NewReader(`{"all":true}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Origin", "http://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminUserReset(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST: got %d, want 403", rec.Code)
	}

	// Missing/non-JSON Content-Type on JSON POST -> 415
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/user/reset", strings.NewReader(`{"all":true}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Content-Type", "text/plain")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminUserReset(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST: got %d, want 415", rec.Code)
	}

	// Same-origin + application/json succeeds
	p.state.Users["u1"] = &UserState{UsedBytes: 100, QuotaBytes: 1000}
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/user/reset", strings.NewReader(`{"username":"u1"}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Origin", "http://10.0.0.1:8080")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminUserReset(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin JSON POST: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// OTA endpoints enforce 405 and Origin
	req = httptest.NewRequest(http.MethodGet, "/admin/api/ota/apply", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminOTAApply(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /admin/api/ota/apply: got %d, want 405", rec.Code)
	}

	// GET /logout still works cleanly (redirects when no session)
	req = httptest.NewRequest(http.MethodGet, "http://10.0.0.1:8080/logout", nil)
	rec = httptest.NewRecorder()
	p.handleLogout(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("GET /logout without session: got %d, want 302", rec.Code)
	}
}

func TestF08_ProbeRateLimiterCap(t *testing.T) {
	rl := &probeRateLimiter{history: make(map[string][]time.Time)}
	ip := "10.0.0.99"
	for i := 0; i < probeMaxPerMinute; i++ {
		if !rl.allow(ip) {
			t.Fatalf("probe #%d unexpectedly denied (limit=%d)", i+1, probeMaxPerMinute)
		}
	}
	if rl.allow(ip) {
		t.Fatalf("probe #%d should be rate-limited at %d/min", probeMaxPerMinute+1, probeMaxPerMinute)
	}
	if probeMaxPerMinute > 10 {
		t.Fatalf("expected tightened probeMaxPerMinute <= 10, got %d", probeMaxPerMinute)
	}
}

func TestF09_RejectOversizedJSONBody(t *testing.T) {
	p, tok := newTestPortalForUsers()
	big := `{"mode":"create","username":"u1","password":"` + strings.Repeat("a", 300<<10) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/admin/api/user/save", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec := httptest.NewRecorder()
	p.handleAdminUserSave(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized JSON body: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
}

func TestF11_ConcurrentSaveEventsToVault(t *testing.T) {
	dir := t.TempDir()
	p, _ := newTestPortalForUsers()
	p.cfg.StateDir = dir
	p.events = []EventEntry{{ID: 1, Time: "2026-01-01 00:00:00", Router: "sys", Category: "portal", Level: "ok", Message: "boot"}}

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.saveEventsToVault(true); err != nil {
				t.Errorf("saveEventsToVault failed: %v", err)
			}
		}()
	}
	wg.Wait()

	data, err := os.ReadFile(filepath.Join(dir, eventsLogFile))
	if err != nil || len(data) == 0 {
		t.Fatalf("events_log.json missing or empty: err=%v len=%d", err, len(data))
	}
}

func TestF14_SafeAddQuotaBytesAndHandlers(t *testing.T) {
	// NaN / Inf / overflow
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1e12, -1e12} {
		if _, ok := safeAddQuotaBytes(10*gbBytes, bad); ok {
			t.Fatalf("safeAddQuotaBytes accepted invalid delta %v", bad)
		}
	}
	// Overflow when current + delta exceeds maxQuotaGB
	if _, ok := safeAddQuotaBytes(uint64(maxQuotaGB)*gbBytes, 1); ok {
		t.Fatalf("safeAddQuotaBytes accepted sum exceeding maxQuotaGB")
	}
	// Valid negative clamp to zero
	if got, ok := safeAddQuotaBytes(2*gbBytes, -5); !ok || got != 0 {
		t.Fatalf("safeAddQuotaBytes(2GB, -5) = (%d, %v), want (0, true)", got, ok)
	}
	// Valid positive add
	wantBytes := uint64(5500) * uint64(mbBytes)
	if got, ok := safeAddQuotaBytes(2*gbBytes, 3.5); !ok || got != wantBytes {
		t.Fatalf("safeAddQuotaBytes(2GB, 3.5) = (%d, %v), want (%d, true)", got, ok, wantBytes)
	}

	p, tok := newTestPortalForUsers()
	p.usersCfg["u1"] = UserConfig{Username: "u1", Password: "123", QuotaGB: 10, SharedUsers: 2}
	p.state.Users["u1"] = &UserState{QuotaBytes: 10 * gbBytes}

	// Delta handler rejects huge value
	rec := doAdminJSON(t, p.handleAdminUserDelta, tok, map[string]interface{}{
		"username": "u1",
		"delta_gb": 1e12,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("delta 1e12: got %d, want 400", rec.Code)
	}
	// Extend handler rejects extreme days
	rec = doAdminJSON(t, p.handleAdminUserExtend, tok, map[string]interface{}{
		"username": "u1",
		"mode":     "extend",
		"add_days": 1e9,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("extend 1e9 days: got %d, want 400", rec.Code)
	}
	// Save handler rejects extreme quota_gb
	rec = doAdminJSON(t, p.handleAdminUserSave, tok, map[string]interface{}{
		"mode":     "edit",
		"username": "u1",
		"quota_gb": 1e9,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("save quota_gb 1e9: got %d, want 400", rec.Code)
	}
}

func TestF17_ArabicBrandSubtitleTruncation(t *testing.T) {
	orig := getBrandSubtitle()
	defer setBrandSubtitle(orig)

	longArabic := strings.Repeat("شبكة-", 15) // 75 runes, >120 bytes
	setBrandSubtitle(longArabic)
	got := getBrandSubtitle()
	if !utf8.ValidString(got) {
		t.Fatalf("brand subtitle produced invalid UTF-8: %q", got)
	}
	if rc := len([]rune(got)); rc != 42 {
		t.Fatalf("expected 42 runes, got %d (%q)", rc, got)
	}
}

func TestF18_BuildStatusPayloadNilUserSafe(t *testing.T) {
	p, _ := newTestPortalForUsers()
	p.sessions["10.0.0.50"] = &Session{
		Username: "deleted_user",
		IP:       "10.0.0.50",
		MAC:      "AA:BB:CC:DD:EE:50",
	}
	payload := p.buildStatusPayload("10.0.0.50")
	if payload.Active {
		t.Fatalf("expected Active=false when user state is missing")
	}
}

func TestF19_HandleLoginMethodAndRateLimit(t *testing.T) {
	p, _ := newTestPortalForUsers()
	p.usersCfg["user1"] = UserConfig{Username: "user1", Password: "correct", QuotaGB: 10, SharedUsers: 1}
	p.state.Users["user1"] = &UserState{QuotaBytes: 10 * gbBytes}

	// PUT -> 405
	req := httptest.NewRequest(http.MethodPut, "/login", nil)
	rec := httptest.NewRecorder()
	p.handleLogin(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /login: got %d, want 405", rec.Code)
	}

	// Brute-force lockout on unique test IP
	testIP := "10.0.0.244:12345"
	hotspotLoginLimiter.clear("10.0.0.244")
	defer hotspotLoginLimiter.clear("10.0.0.244")

	for i := 0; i < hotspotLoginMaxFails; i++ {
		form := url.Values{"username": {"user1"}, "password": {"wrong"}}
		req = httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(form.Encode()))
		req.RemoteAddr = testIP
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		p.handleLogin(rec, req)
	}
	form := url.Values{"username": {"user1"}, "password": {"correct"}}
	req = httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(form.Encode()))
	req.RemoteAddr = testIP
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	p.handleLogin(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d failed logins, got %d", hotspotLoginMaxFails, rec.Code)
	}
}

func TestF20_BackupDownloadRejectsHeaderInjectionNames(t *testing.T) {
	p, tok := newTestPortalForUsers()
	for _, bad := range []string{`foo";bar`, "../secret.xml", `a\b.xml`, "bad\r\n.xml", "bad\x00.xml"} {
		req := httptest.NewRequest(http.MethodGet, "/admin/api/router/backup/download?name="+url.QueryEscape(bad), nil)
		req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
		rec := httptest.NewRecorder()
		p.handleAdminRouterBackupDownload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("name=%q: got %d, want 400", bad, rec.Code)
		}
	}
}
