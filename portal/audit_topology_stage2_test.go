package main

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStage2API_SecurityGuardsPairingCRUDAndZeroLockout(t *testing.T) {
	p, tok := newTestPortalForUsers()
	p.cfg.RouterIP = "10.0.0.1"

	// 1. Unauthenticated -> 401
	for _, tc := range []struct {
		m, path string
		fn      http.HandlerFunc
	}{
		{http.MethodGet, "/admin/api/topology/nodes", p.handleAdminTopologyNodes},
		{http.MethodPost, "/admin/api/topology/nodes/pair", p.handleAdminTopologyPairNode},
		{http.MethodPost, "/admin/api/topology/nodes/unpair", p.handleAdminTopologyUnpairNode},
		{http.MethodPost, "/admin/api/topology/demote-ap", p.handleAdminTopologyDemoteAP},
	} {
		req := httptest.NewRequest(tc.m, tc.path, nil)
		rec := httptest.NewRecorder()
		tc.fn(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: got %d, want 401", tc.m, tc.path, rec.Code)
		}
	}

	// 2. Wrong method -> 405
	req := httptest.NewRequest(http.MethodPost, "/admin/api/topology/nodes", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec := httptest.NewRecorder()
	p.handleAdminTopologyNodes(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /nodes: got %d, want 405", rec.Code)
	}

	// 3. Cross-origin CSRF -> 403
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/topology/demote-ap", strings.NewReader(`{"ip":"10.0.0.3","dry_run":true}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Origin", "http://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologyDemoteAP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF /demote-ap: got %d, want 403", rec.Code)
	}

	// 4. Non-JSON Content-Type -> 415
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/topology/nodes/pair", strings.NewReader(`{"ip":"10.0.0.3","role":"managed_ap"}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Content-Type", "text/plain")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologyPairNode(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON /nodes/pair: got %d, want 415", rec.Code)
	}

	authedPost := func(path, body string, fn http.HandlerFunc) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080"+path, strings.NewReader(body))
		r.Host = "10.0.0.1:8080"
		r.Header.Set("Origin", "http://10.0.0.1:8080")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
		w := httptest.NewRecorder()
		fn(w, r)
		return w
	}

	// 5. Reject SSRF, local IP pairing, invalid role, unknown fields -> 400
	for _, bad := range []string{
		`{"ip":"8.8.8.8","role":"managed_ap"}`,
		`{"ip":"10.0.0.1","role":"managed_ap"}`,
		`{"ip":"10.0.0.3","role":"hacker"}`,
		`{"ip":"10.0.0.3","role":"managed_ap","extra":1}`,
	} {
		if w := authedPost("/admin/api/topology/nodes/pair", bad, p.handleAdminTopologyPairNode); w.Code != http.StatusBadRequest {
			t.Fatalf("pair bad %s: got %d, want 400", bad, w.Code)
		}
	}

	// 6. Full Pair -> List -> Unpair -> 404 CRUD lifecycle
	w := authedPost("/admin/api/topology/nodes/pair", `{"ip":"10.0.0.3","mac":"aa:bb:cc:dd:ee:03","name":"Room AP","role":"managed_ap","vendor":"ZTE / ZXIC","tier":2,"ram_total_mb":96}`, p.handleAdminTopologyPairNode)
	if w.Code != http.StatusOK {
		t.Fatalf("pair valid node: got %d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/admin/api/topology/nodes", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologyNodes(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"10.0.0.3"`) {
		t.Fatalf("GET /nodes after pair: code=%d body=%s", rec.Code, rec.Body.String())
	}

	w = authedPost("/admin/api/topology/nodes/unpair", `{"ip":"10.0.0.3"}`, p.handleAdminTopologyUnpairNode)
	if w.Code != http.StatusOK {
		t.Fatalf("unpair valid node: got %d body=%s", w.Code, w.Body.String())
	}
	w = authedPost("/admin/api/topology/nodes/unpair", `{"ip":"10.0.0.3"}`, p.handleAdminTopologyUnpairNode)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unpair missing node: got %d, want 404", w.Code)
	}

	// 7. Zero-Lockout on /demote-ap: missing confirm -> 400; targeting local active Portal -> 409 Conflict
	w = authedPost("/admin/api/topology/demote-ap", `{"ip":"10.0.0.3","username":"admin","password":"x","dry_run":false,"confirm":false}`, p.handleAdminTopologyDemoteAP)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("demote without confirm: got %d, want 400", w.Code)
	}
	w = authedPost("/admin/api/topology/demote-ap", `{"ip":"10.0.0.1","username":"admin","password":"x","dry_run":false,"confirm":true}`, p.handleAdminTopologyDemoteAP)
	if w.Code != http.StatusConflict {
		t.Fatalf("Zero-Lockout local portal demote: got %d, want 409 body=%s", w.Code, w.Body.String())
	}
}

func TestStage2_LiveMockTelnetDemotion_EndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Stateful simulated ZTE router: starts with Portal running, DOCARA chains active, DHCP4sServer Enable=1
	var mu sync.Mutex
	portalRunning := true
	fwDirty := true
	dhcpEnabled := true
	dbSaved := false

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
				_, _ = conn.Write([]byte{255, 253, 1, 255, 251, 3})
				_, _ = conn.Write([]byte("ZTE\r\nLogin: "))
				rd := bufio.NewReader(conn)
				readCleanLine := func() string {
					line, _ := rd.ReadString('\n')
					clean, _ := filterTelnetIAC([]byte(line))
					return strings.TrimSpace(string(clean))
				}
				u := readCleanLine()
				_, _ = conn.Write([]byte("Password: "))
				pw := readCleanLine()
				if u != "admin" || pw != "secret123" {
					_, _ = conn.Write([]byte("\r\nLogin incorrect\r\nLogin: "))
					return
				}
				_, _ = conn.Write([]byte("\r\n/ # "))
				for {
					cmd := readCleanLine()
					if cmd == "" || cmd == "exit" {
						return
					}
					_, _ = conn.Write([]byte("/ # " + cmd + "\r\n"))
					secName := ""
					if p := strings.Index(cmd, `===SEC"":`); p >= 0 {
						rest := cmd[p+9:]
						if q := strings.Index(rest, "==="); q > 0 {
							secName = rest[:q]
						}
					}
					idxStr := ""
					if p := strings.Index(cmd, `__DOCARA_SOK""_`); p >= 0 {
						rest := cmd[p+15:]
						if q := strings.Index(rest, "__"); q > 0 {
							idxStr = rest[:q]
						}
					}
					if secName == "" || idxStr == "" {
						continue
					}

					var body string
					mu.Lock()
					switch secName {
					case "STOP_PORTAL":
						portalRunning = false
						body = "STOP_P_DONE"
					case "FW_NAT_X":
						fwDirty = false
					case "DHCP_ZTE4":
						if strings.Contains(cmd, "DHCP4sServer 0 Enable 0") {
							dhcpEnabled = false
						}
						body = "ZTE_D4_SET"
					case "DHCP_ZTE6":
						if strings.Contains(cmd, "sendcmd 1 DB save") {
							dbSaved = true
						}
						body = "ZTE_DB_SAVED"
					case "V_PS":
						if portalRunning {
							body = "1234 root /var/apps/docara_portal"
						}
					case "V_IPT":
						if fwDirty {
							body = "DOCARA_NAT\r\nDOCARA_FWD"
						}
					case "V_DHCP":
						v := "0"
						if dhcpEnabled {
							v = "1"
						}
						body = `ZTE_D4: <DM defval="1" isSave="1" name="Enable" val="` + v + `"/>`
					}
					mu.Unlock()

					_, _ = conn.Write([]byte("===SEC:" + secName + "===\r\n"))
					if body != "" {
						_, _ = conn.Write([]byte(body + "\r\n"))
					}
					_, _ = conn.Write([]byte(topoStepOKPrefix + idxStr + "__\r\n/ # "))
				}
			}(c)
		}
	}()

	target := &NodeProfile{IP: "10.0.0.3", Reachable: true, EUID: 0, HasSendcmd: true}
	opts := APDemotionOptions{DisableDHCP: true, StopPortal: true, CleanFirewall: true, ConfirmZeroLockin: true}
	steps := buildPureAPDemotionSteps(target, opts)

	rawExec, err := runTelnetStepsAddr(ln.Addr().String(), "admin", "secret123", steps, 12*time.Second)
	if err != nil {
		t.Fatalf("live stateful mock demotion failed: %v", err)
	}
	verify := parseAPDemotionVerifyResult(rawExec, target, opts)
	if !verify.VerifiedClean || !verify.PortalStopped || !verify.FirewallClean || !verify.DHCPDisabled || verify.AdapterUsed != "zte-sendcmd" {
		t.Fatalf("expected 100%% verified clean AP demotion, got: %+v", verify)
	}
	mu.Lock()
	saved := dbSaved
	mu.Unlock()
	if !saved {
		t.Fatal("expected sendcmd 1 DB save to be executed on ZTE router")
	}
	if b, err := json.Marshal(verify); err != nil || !strings.Contains(string(b), `"verified_clean":true`) {
		t.Fatalf("verify JSON marshal failed: err=%v", err)
	}
}

func TestStage2UI_TemplateAndScriptIntegrity(t *testing.T) {
	rec := httptest.NewRecorder()
	renderAdminPage(rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("renderAdminPage code=%d, want 200", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`id="topo_stage2_actions"`,
		`id="topo_pair_name"`,
		`id="topo_pair_role"`,
		`onclick="pairProbedTopologyNode()"`,
		`onclick="previewAPDemotion()"`,
		`id="topo_ap_plan_box"`,
		`id="topo_ap_verify_box"`,
		`id="topo_paired_body"`,
		`onclick="loadPairedTopologyNodes(false)"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("admin HTML missing Stage 2 element %q", want)
		}
	}
	for _, wantJS := range []string{
		`async function pairProbedTopologyNode()`,
		`async function previewAPDemotion()`,
		`async function executeAPDemotion()`,
		`async function unpairTopologyNode(idx)`,
		`/admin/api/topology/nodes/pair`,
		`/admin/api/topology/nodes/unpair`,
		`/admin/api/topology/demote-ap`,
	} {
		if !strings.Contains(adminJSBlock, wantJS) {
			t.Fatalf("adminJSBlock missing Stage 2 JS %q", wantJS)
		}
	}
}
