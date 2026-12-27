package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBugB_VaultResolveESSIDAndMismatch(t *testing.T) {
	if got := resolveESSIDVault("NewWE", "OldWE"); got != "NewWE" {
		t.Fatalf("expected DB value NewWE, got %q", got)
	}
	if got := resolveESSIDVault("***", "LiveWE"); got != "LiveWE" {
		t.Fatalf("expected iwconfig fallback LiveWE, got %q", got)
	}
	if got := resolveESSIDVault("", "LiveWE"); got != "LiveWE" {
		t.Fatalf("expected iwconfig fallback LiveWE, got %q", got)
	}
	live, pending := computeSSIDMismatchVault("NewWE", "OldWE", "NewWE")
	if !pending || live != "OldWE" {
		t.Fatalf("expected pending=true live=OldWE, got pending=%v live=%q", pending, live)
	}
}

func TestF12_FileWriteBlocksExecutablesAndTFTPAllowlist(t *testing.T) {
	v := &Vault{}
	blocked := []string{"docara_portal", "DOCARA_PORTAL", "docara_vault", "watchdog.sh", "fsck.fat", "evil.sh", "docara_portal.prev"}
	for _, name := range blocked {
		req := httptest.NewRequest(http.MethodPost, "/file?name="+name, strings.NewReader("payload"))
		rec := httptest.NewRecorder()
		v.handleFile(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST /file?name=%s: got %d (%s), want 403", name, rec.Code, rec.Body.String())
		}
	}

	// TFTP allowlist strictly permits only docara_a.txt and docara_b.txt
	for _, okName := range []string{"docara_a.txt", "DOCARA_B.TXT"} {
		if !isAllowedTFTPName(okName) {
			t.Fatalf("expected %q to be allowed on TFTP", okName)
		}
	}
	for _, secret := range []string{"config.json", "routers_auth.json", "events_log.json", "state_A.json", "state_B.json", "dhcp_leases.json", "docara_portal", "watchdog.sh"} {
		if isAllowedTFTPName(secret) {
			t.Fatalf("secret/binary %q must NOT be allowed on TFTP", secret)
		}
	}
}

func TestF20_SanitizeNameRejectsHeaderAndPathInjection(t *testing.T) {
	for _, bad := range []string{"", "../etc/passwd", `a\b`, `foo";bar`, "a\r\nb", "a\x00b"} {
		if _, err := sanitizeName(bad); err == nil {
			t.Fatalf("sanitizeName(%q) unexpectedly succeeded", bad)
		}
	}
	if got, err := sanitizeName("we_db_user_cfg_20260101_000000.xml"); err != nil || got != "we_db_user_cfg_20260101_000000.xml" {
		t.Fatalf("sanitizeName valid backup failed: got=%q err=%v", got, err)
	}
}

func TestF01_WithAuthBackwardCompatAndTokenCheck(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Empty token -> backward-compatible pass-through
	vNoTok := &Vault{authToken: ""}
	req := httptest.NewRequest(http.MethodGet, "/list", nil)
	rec := httptest.NewRecorder()
	vNoTok.withAuth(okHandler).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty token mode: got %d, want 200", rec.Code)
	}

	// Non-empty token -> enforces X-Vault-Token
	vTok := &Vault{authToken: "super-secret"}
	rec = httptest.NewRecorder()
	vTok.withAuth(okHandler).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token: got %d, want 401", rec.Code)
	}
	req.Header.Set("X-Vault-Token", "super-secret")
	rec = httptest.NewRecorder()
	vTok.withAuth(okHandler).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token: got %d, want 200", rec.Code)
	}
}

func TestF09_VaultRejectsOversizedJSON(t *testing.T) {
	v := &Vault{}
	rc := NewRouterController(v, "br0")
	big := `{"target":"we","action":"db_batch","pad":"` + strings.Repeat("x", 300<<10) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/router/apply", strings.NewReader(big))
	rec := httptest.NewRecorder()
	rc.handleApply(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("handleApply oversized body: got %d, want 400", rec.Code)
	}

	bigTime := `{"time":"2026-01-01 00:00:00","pad":"` + strings.Repeat("x", 20<<10) + `"}`
	req = httptest.NewRequest(http.MethodPost, "/time/sync", strings.NewReader(bigTime))
	rec = httptest.NewRecorder()
	v.handleTimeSync(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("handleTimeSync oversized body: got %d, want 400", rec.Code)
	}
}

func TestBugB_VaultReconcileESSID_MaskedPendingAndAutoClear(t *testing.T) {
	entry := PendingSSIDEntry{ESSID: "DOCARA2", LiveAtApply: "DOCARA", UpdatedAt: 1700000000}

	// Masked DB ("***" for VF and "******" for WE) + stale iwconfig -> cached DOCARA2 + pending_reboot=true
	for _, masked := range []string{"***", "******"} {
		essid, live, pending, clear := reconcileESSIDVault(masked, "DOCARA", entry, true)
		if essid != "DOCARA2" || live != "DOCARA" || !pending || clear {
			t.Fatalf("masked=%q: got %q/%q/%v/%v, want DOCARA2/DOCARA/true/false", masked, essid, live, pending, clear)
		}
	}

	// Post-reboot: live iwconfig matches cached DOCARA2 -> auto-clear cache, pending_reboot=false
	essid, live, pending, clear := reconcileESSIDVault("******", "DOCARA2", entry, true)
	if essid != "DOCARA2" || live != "DOCARA2" || pending || !clear {
		t.Fatalf("post-reboot: got %q/%q/%v/%v, want DOCARA2/DOCARA2/false/true", essid, live, pending, clear)
	}

	// External change: live iwconfig differs from LiveAtApply -> auto-clear cache, return OTHER, pending_reboot=false
	essid, live, pending, clear = reconcileESSIDVault("***", "OTHER", entry, true)
	if essid != "OTHER" || live != "OTHER" || pending || !clear {
		t.Fatalf("external change: got %q/%q/%v/%v, want OTHER/OTHER/false/true", essid, live, pending, clear)
	}

	// Empty live iwconfig -> keep cache, no false pending_reboot
	essid, live, pending, clear = reconcileESSIDVault("******", "", entry, true)
	if essid != "DOCARA2" || live != "" || pending || clear {
		t.Fatalf("empty live: got %q/%q/%v/%v, want DOCARA2/''/false/false", essid, live, pending, clear)
	}

	// Unmasked DB overrides and clears stale cache
	essid, live, pending, clear = reconcileESSIDVault("FromDB", "DOCARA", entry, true)
	if essid != "FromDB" || live != "DOCARA" || !pending || !clear {
		t.Fatalf("unmasked DB: got %q/%q/%v/%v, want FromDB/DOCARA/true/true", essid, live, pending, clear)
	}
}

func TestBugB_HandleSSIDCacheAndJSONCompat(t *testing.T) {
	// Verify omitempty backward compatibility on RouterAuthConfig
	emptyCfg := RouterAuthConfig{VFHost: "10.0.0.1", VFUser: "admin"}
	rawEmpty, err := json.Marshal(emptyCfg)
	if err != nil {
		t.Fatalf("marshal emptyCfg failed: %v", err)
	}
	if strings.Contains(string(rawEmpty), "ssid_cache") {
		t.Fatalf("empty SSIDCache should be omitted in JSON: %s", string(rawEmpty))
	}

	v := &Vault{}
	rc := NewRouterController(v, "br0")

	// Method not allowed
	req := httptest.NewRequest(http.MethodDelete, "/router/ssid_cache", nil)
	rec := httptest.NewRecorder()
	rc.handleSSIDCache(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /router/ssid_cache: got %d, want 405", rec.Code)
	}

	// Validation errors
	badPayloads := []string{
		`{"action":"set","target":"bad","row":0,"essid":"DOCARA2"}`,
		`{"action":"set","target":"vf","row":999,"essid":"DOCARA2"}`,
		`{"action":"set","target":"vf","row":0,"essid":"***"}`,
		`{"action":"set","target":"vf","row":0,"essid":"DOCARA\nBAD"}`,
		`{"action":"set","target":"vf","row":0,"essid":"DOCARA2","live_at_apply":"OLD\r"}`,
	}
	for _, body := range badPayloads {
		req = httptest.NewRequest(http.MethodPost, "/router/ssid_cache", strings.NewReader(body))
		rec = httptest.NewRecorder()
		rc.handleSSIDCache(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST %s: got %d (%s), want 400", body, rec.Code, rec.Body.String())
		}
	}

	// Valid POST set
	req = httptest.NewRequest(http.MethodPost, "/router/ssid_cache", strings.NewReader(`{"action":"set","target":"vf","row":0,"essid":"DOCARA2","live_at_apply":"DOCARA"}`))
	rec = httptest.NewRecorder()
	rc.handleSSIDCache(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST set: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// GET returns cached entry
	req = httptest.NewRequest(http.MethodGet, "/router/ssid_cache", nil)
	rec = httptest.NewRecorder()
	rc.handleSSIDCache(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: got %d, want 200", rec.Code)
	}
	var got struct {
		OK    bool                        `json:"ok"`
		Cache map[string]PendingSSIDEntry `json:"cache"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || !got.OK {
		t.Fatalf("GET decode failed: %v body=%s", err, rec.Body.String())
	}
	if got.Cache["vf:0"].ESSID != "DOCARA2" || got.Cache["vf:0"].LiveAtApply != "DOCARA" {
		t.Fatalf("unexpected GET cache entry: %+v", got.Cache)
	}

	// Setting essid == live_at_apply clears the pending entry
	rc.setPendingSSID("vf", 0, "DOCARA", "DOCARA")
	if _, ok := rc.getAuth().SSIDCache["vf:0"]; ok {
		t.Fatalf("expected vf:0 cleared when essid equals liveAtApply")
	}

	// Explicit POST delete removes an existing entry
	rc.setPendingSSID("we", 0, "WE_NEW", "WE_OLD")
	req = httptest.NewRequest(http.MethodPost, "/router/ssid_cache", strings.NewReader(`{"action":"delete","target":"we","row":0}`))
	rec = httptest.NewRecorder()
	rc.handleSSIDCache(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST delete: got %d, want 200", rec.Code)
	}
	if _, ok := rc.getAuth().SSIDCache["we:0"]; ok {
		t.Fatalf("expected we:0 deleted after POST delete")
	}
}
