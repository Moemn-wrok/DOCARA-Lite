package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPersistAPI_AuthCSRFMethodAndPayloadGuards(t *testing.T) {
	p, tok := newTestPortalForUsers()
	p.cfg.RouterIP = "10.0.0.1"
	p.cfg.ListenPort = 8080
	p.cfg.AdminPass = "SuperSecretAdmin999!"
	p.cfg.VaultToken = "SuperSecretVaultTok888!"

	// 1. Unauthenticated requests -> 401
	for _, tc := range []struct {
		method, path string
		fn           http.HandlerFunc
	}{
		{http.MethodGet, "/admin/api/persist/status", p.handleAdminPersistStatus},
		{http.MethodPost, "/admin/api/persist/install", p.handleAdminPersistInstall},
		{http.MethodPost, "/admin/api/persist/uninstall", p.handleAdminPersistUninstall},
		{http.MethodGet, "/admin/api/persist/autowake?os=windows", p.handleAdminPersistAutoWake},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		tc.fn(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: got %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// 2. Wrong HTTP methods -> 405
	for _, tc := range []struct {
		method, path string
		fn           http.HandlerFunc
	}{
		{http.MethodPost, "/admin/api/persist/status", p.handleAdminPersistStatus},
		{http.MethodGet, "/admin/api/persist/install", p.handleAdminPersistInstall},
		{http.MethodGet, "/admin/api/persist/uninstall", p.handleAdminPersistUninstall},
		{http.MethodPost, "/admin/api/persist/autowake", p.handleAdminPersistAutoWake},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
		rec := httptest.NewRecorder()
		tc.fn(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("wrong method %s %s: got %d, want 405", tc.method, tc.path, rec.Code)
		}
	}

	// 3. Cross-origin CSRF -> 403
	req := httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/persist/install", strings.NewReader(`{"allow_rootfs":false}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Origin", "http://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec := httptest.NewRecorder()
	p.handleAdminPersistInstall(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF install: got %d, want 403", rec.Code)
	}

	// 4. Non-JSON Content-Type -> 415
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/persist/uninstall", strings.NewReader(`{"allow_rootfs":false}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Content-Type", "text/plain")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminPersistUninstall(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON uninstall: got %d, want 415", rec.Code)
	}

	// 5. Unknown JSON field rejected -> 400
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/persist/install", strings.NewReader(`{"allow_rootfs":false,"injected":true}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Origin", "http://10.0.0.1:8080")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminPersistInstall(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field install: got %d, want 400", rec.Code)
	}

	// 6. Authenticated GET status -> 200 valid JSON
	req = httptest.NewRequest(http.MethodGet, "/admin/api/persist/status", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminPersistStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status: got %d, want 200", rec.Code)
	}
	var stResp struct {
		OK          bool              `json:"ok"`
		Persistence PersistenceStatus `json:"persistence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stResp); err != nil || !stResp.OK || stResp.Persistence.Tier < 1 || stResp.Persistence.Tier > 4 {
		t.Fatalf("invalid status JSON: err=%v body=%s", err, rec.Body.String())
	}

	// 7. Auto-Wake downloads (Windows & Linux) must NEVER leak secrets
	for _, tc := range []struct {
		q, wantFile, wantBody string
	}{
		{"os=windows", "docara_autowake.ps1", "Export-Clixml"},
		{"os=linux", "docara_autowake.sh", "chmod 600"},
	} {
		req = httptest.NewRequest(http.MethodGet, "/admin/api/persist/autowake?"+tc.q, nil)
		req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
		rec = httptest.NewRecorder()
		p.handleAdminPersistAutoWake(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("autowake %s: got %d, want 200", tc.q, rec.Code)
		}
		cd := rec.Header().Get("Content-Disposition")
		if !strings.Contains(cd, tc.wantFile) || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("autowake %s bad headers: CD=%q XCTO=%q", tc.q, cd, rec.Header().Get("X-Content-Type-Options"))
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.wantBody) || !strings.Contains(body, "10.0.0.1") {
			t.Fatalf("autowake %s missing expected content", tc.q)
		}
		if strings.Contains(body, p.cfg.AdminPass) || strings.Contains(body, p.cfg.VaultToken) {
			t.Fatalf("autowake %s leaked secret credentials!", tc.q)
		}
	}
}

func TestPersistUI_TemplateAndScriptIntegrity(t *testing.T) {
	rec := httptest.NewRecorder()
	renderAdminPage(rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("renderAdminPage code=%d, want 200", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`id="persist_card"`,
		`id="ps_tier"`,
		`id="ps_allow_rootfs"`,
		`/admin/api/persist/autowake?os=windows`,
		`/admin/api/persist/autowake?os=linux`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("admin HTML missing %q", want)
		}
	}
	for _, wantJS := range []string{
		`renderPersistence(d.persistence);`,
		`function renderPersistence(ps)`,
		`/admin/api/persist/status`,
		`/admin/api/persist/install`,
		`/admin/api/persist/uninstall`,
	} {
		if !strings.Contains(adminJSBlock, wantJS) {
			t.Fatalf("adminJSBlock missing %q", wantJS)
		}
	}
}
