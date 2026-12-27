package main

import (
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
