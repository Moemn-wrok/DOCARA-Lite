package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStage3API_SecurityGuardsAndEphemeralStagingPinning(t *testing.T) {
	p, tok := newTestPortalForUsers()
	p.cfg.RouterIP = "10.0.0.1"

	// 1. /admin/api/topology/switch-mode security checks
	req := httptest.NewRequest(http.MethodPost, "/admin/api/topology/switch-mode", nil)
	rec := httptest.NewRecorder()
	p.handleAdminTopologySwitchMode(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth switch-mode: got %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/admin/api/topology/switch-mode", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologySwitchMode(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET switch-mode: got %d, want 405", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/topology/switch-mode", strings.NewReader(`{"target_mode":"single-direct","dry_run":true}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Origin", "http://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologySwitchMode(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF switch-mode: got %d, want 403", rec.Code)
	}

	authedPost := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/topology/switch-mode", strings.NewReader(body))
		r.Host = "10.0.0.1:8080"
		r.Header.Set("Origin", "http://10.0.0.1:8080")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
		w := httptest.NewRecorder()
		p.handleAdminTopologySwitchMode(w, r)
		return w
	}

	for _, bad := range []string{
		`{"target_mode":"single-direct","dry_run":false,"confirm":false}`,
		`{"target_mode":"invalid-mode","dry_run":true}`,
		`{"target_mode":"single-direct","execution_scope":"remote_migrate","target_ip":"8.8.8.8","dry_run":true}`,
		`{"target_mode":"single-direct","execution_scope":"remote_migrate","target_ip":"10.0.0.1","dry_run":true}`,
		`{"target_mode":"single-direct","dry_run":true,"unknown_field":1}`,
	} {
		if w := authedPost(bad); w.Code != http.StatusBadRequest {
			t.Fatalf("bad payload %s: got %d, want 400 body=%s", bad, w.Code, w.Body.String())
		}
	}

	// 2. /topo-stg/ ephemeral staging endpoint strict IP + token + filename pinning
	rec = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/topo-stg/anytok/config.json", nil)
	r.RemoteAddr = "10.0.0.2:44321"
	p.handleTopoStageServe(rec, r)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("inactive staging must return 404, got %d", rec.Code)
	}

	tmpBin := filepath.Join(t.TempDir(), "docara_portal")
	_ = os.WriteFile(tmpBin, []byte("ELF-BIN-DATA"), 0755)
	p.setTopoStageSession(&topoStageSession{
		Token:      "0123456789abcdef0123456789abcdef",
		AllowedIP:  "10.0.0.2",
		ExpiresAt:  time.Now().Add(2 * time.Minute),
		BinaryPath: tmpBin,
		MemFiles:   map[string][]byte{"config.json": []byte(`{"ok":true}`)},
	})
	defer p.clearTopoStageSession()

	// Wrong IP -> 403
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/topo-stg/0123456789abcdef0123456789abcdef/config.json", nil)
	r.RemoteAddr = "10.0.0.55:12345"
	p.handleTopoStageServe(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong IP staging: got %d, want 403", rec.Code)
	}

	// Wrong token -> 404
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/topo-stg/ffffffffffffffffffffffffffffffff/config.json", nil)
	r.RemoteAddr = "10.0.0.2:12345"
	p.handleTopoStageServe(rec, r)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("wrong token staging: got %d, want 404", rec.Code)
	}

	// Disallowed filename -> 400
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/topo-stg/0123456789abcdef0123456789abcdef/shadow", nil)
	r.RemoteAddr = "10.0.0.2:12345"
	p.handleTopoStageServe(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("disallowed filename staging: got %d, want 400", rec.Code)
	}

	// Valid IP + token + mem file -> 200
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/topo-stg/0123456789abcdef0123456789abcdef/config.json", nil)
	r.RemoteAddr = "10.0.0.2:12345"
	p.handleTopoStageServe(rec, r)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("valid mem staging: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Valid IP + token + binary stream -> 200
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/topo-stg/0123456789abcdef0123456789abcdef/docara_portal", nil)
	r.RemoteAddr = "10.0.0.2:12345"
	p.handleTopoStageServe(rec, r)
	if rec.Code != http.StatusOK || rec.Body.String() != "ELF-BIN-DATA" {
		t.Fatalf("valid binary staging: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestStage3_LiveMockRemoteMigration_E2E(t *testing.T) {
	// 1. Real staging HTTP server serving all 8 artifacts
	filesData := map[string][]byte{
		"docara_portal":   []byte("FAKE-ARMV5-PORTAL-BINARY-CONTENT-V790"),
		"config.json":     []byte(`{"router_ip":"10.0.0.2","topology_mode":"single-direct","memory_profile":"compact-96m"}`),
		"state_A.json":    []byte(`{"version":42,"users":{"ahmed":123456}}`),
		"state_B.json":    []byte(`{"version":42,"users":{"ahmed":123456}}`),
		"vouchers.json":   []byte(`{"version":5,"vouchers":{}}`),
		"events_log.json": []byte(`[{"msg":"ok"}]`),
		"docara_a.txt":    []byte("SEQ=99\n"),
		"docara_b.txt":    []byte("SEQ=99\n"),
	}
	fileOrder := []string{"docara_portal", "config.json", "state_A.json", "state_B.json", "vouchers.json", "events_log.json", "docara_a.txt", "docara_b.txt"}
	expectedSHA := make(map[string]string, len(filesData))
	sizes := make(map[string]int64, len(filesData))
	for k, v := range filesData {
		s := sha256.Sum256(v)
		expectedSHA[k] = hex.EncodeToString(s[:])
		sizes[k] = int64(len(v))
	}

	tok := "abcdef0123456789abcdef0123456789"
	stgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := "/topo-stg/" + tok + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		fn := strings.TrimPrefix(r.URL.Path, prefix)
		b, ok := filesData[fn]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer stgSrv.Close()

	// 2. Real /healthz target server (activates ONLY when C_RUN executes!)
	var mu sync.Mutex
	targetPortalBooted := false
	vaultStopped := false
	watchdogStopped := false
	corruptOneFile := false
	stagedBytes := make(map[string][]byte)

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		booted := targetPortalBooted
		mu.Unlock()
		if !booted {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer healthSrv.Close()

	// 3. Real stateful TCP mock ZTE Telnet router that ACTUALLY downloads over HTTP and computes real SHA-256!
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				_, _ = conn.Write([]byte("F670L\r\nLogin: "))
				rd := bufio.NewReader(conn)
				readLine := func() string {
					line, _ := rd.ReadString('\n')
					clean, _ := filterTelnetIAC([]byte(line))
					return strings.TrimSpace(string(clean))
				}
				_ = readLine()
				_, _ = conn.Write([]byte("Password: "))
				_ = readLine()
				_, _ = conn.Write([]byte("\r\n/ # "))

				baseURL := ""
				for {
					cmd := readLine()
					if cmd == "" || cmd == "exit" {
						return
					}
					_, _ = conn.Write([]byte("/ # " + cmd + "\r\n"))
					secName, idxStr := "", ""
					if p := strings.Index(cmd, `===SEC"":`); p >= 0 {
						rest := cmd[p+9:]
						if q := strings.Index(rest, "==="); q > 0 {
							secName = rest[:q]
						}
					}
					if p := strings.Index(cmd, `__DOCARA_SOK""_`); p >= 0 {
						rest := cmd[p+15:]
						if q := strings.Index(rest, "__"); q > 0 {
							idxStr = rest[:q]
						}
					}
					if secName == "" || idxStr == "" {
						continue
					}

					body := ""
					switch secName {
					case "M_URL":
						if i := strings.Index(cmd, `U="`); i >= 0 {
							rest := cmd[i+3:]
							if j := strings.IndexByte(rest, '"'); j > 0 {
								baseURL = rest[:j]
							}
						}
						body = "URL_OK"
					case "M_DL":
						for _, fn := range fileOrder {
							if strings.Contains(cmd, "$U/"+fn) {
								resp, err := http.Get(baseURL + "/" + fn)
								if err == nil {
									raw, _ := io.ReadAll(resp.Body)
									_ = resp.Body.Close()
									mu.Lock()
									if corruptOneFile && fn == "state_A.json" && len(raw) > 0 {
										raw[0] ^= 0xff
									}
									stagedBytes[fn] = raw
									mu.Unlock()
								}
								break
							}
						}
					case "M_EXEC":
						body = "DOCARA-Lite Portal v7.9.0"
					case "M_SHA":
						arg := cmd
						if idx := strings.Index(cmd, "-sha256 "); idx >= 0 {
							arg = cmd[idx+8:]
						}
						for _, fn := range fileOrder {
							if strings.Contains(arg, "$S/"+fn) {
								mu.Lock()
								raw := stagedBytes[fn]
								mu.Unlock()
								sum := sha256.Sum256(raw)
								body = hex.EncodeToString(sum[:]) + "  /mnt/usb1_1/apps/.stg/" + fn
								break
							}
						}
					case "M_STOP_WD", "C_STOP_WD":
						mu.Lock()
						watchdogStopped = true
						mu.Unlock()
						body = "WD_STOP"
					case "M_FREE_V", "C_STOP_V":
						mu.Lock()
						vaultStopped = true
						mu.Unlock()
						body = "V_STOP"
					case "C_RUN":
						mu.Lock()
						targetPortalBooted = true
						mu.Unlock()
						body = "Started detached daemon PID 9999"
					case "C_PS":
						body = "9999 root /mnt/usb1_1/apps/docara_portal"
					}

					_, _ = conn.Write([]byte("===SEC:" + secName + "===\r\n"))
					if body != "" {
						_, _ = conn.Write([]byte(body + "\r\n"))
					}
					_, _ = conn.Write([]byte(topoStepOKPrefix + idxStr + "__\r\n/ # "))
				}
			}(c)
		}
	}()

	// CASE 1: Tamper test (1 flipped byte on state_A.json) -> MUST FAIL SHA-256 verification & NEVER boot target!
	mu.Lock()
	corruptOneFile = true
	mu.Unlock()
	stageSteps, err := buildRemoteMigrationStageSteps(stgSrv.URL+"/topo-stg/"+tok, "/mnt/usb1_1_1", "/var/apps", fileOrder, true, true, true, true)
	if err != nil {
		t.Fatalf("buildRemoteMigrationStageSteps failed: %v", err)
	}
	rawTamper, err := runTelnetStepsAddrWithStepTimeout(ln.Addr().String(), "admin", "secret", stageSteps, 12*time.Second, 5*time.Second)
	if err != nil {
		t.Fatalf("tamper stage run failed: %v", err)
	}
	_, okTamper := verifyMigrationSHAMap(expectedSHA, sizes, parseMigrationSHAResults(rawTamper))
	if okTamper {
		t.Fatal("1-byte corruption in state_A.json MUST fail SHA-256 verification")
	}
	// /healthz gate MUST fail because cutover was never executed
	if waitForHealthzGate(healthSrv.Client(), healthSrv.URL+"/healthz", 1200*time.Millisecond) {
		t.Fatal("/healthz gate should fail before cutover")
	}

	// CASE 2: Clean End-to-End migration -> 8/8 SHA-256 match -> cutover stops Vault + boots Portal -> /healthz HTTP 200 ok!
	mu.Lock()
	corruptOneFile = false
	mu.Unlock()
	rawGood, err := runTelnetStepsAddrWithStepTimeout(ln.Addr().String(), "admin", "secret", stageSteps, 12*time.Second, 5*time.Second)
	if err != nil {
		t.Fatalf("clean stage run failed: %v", err)
	}
	checks, okGood := verifyMigrationSHAMap(expectedSHA, sizes, parseMigrationSHAResults(rawGood))
	if !okGood || len(checks) != 8 {
		t.Fatalf("expected 8/8 SHA-256 match, got ok=%v checks=%+v", okGood, checks)
	}

	cutSteps, err := buildRemoteMigrationCutoverSteps("/mnt/usb1_1_1", "/var/apps", true, true)
	if err != nil {
		t.Fatalf("buildRemoteMigrationCutoverSteps failed: %v", err)
	}
	if _, err := runTelnetStepsAddrWithStepTimeout(ln.Addr().String(), "admin", "secret", cutSteps, 12*time.Second, 5*time.Second); err != nil {
		t.Fatalf("cutover run failed: %v", err)
	}
	if !waitForHealthzGate(healthSrv.Client(), healthSrv.URL+"/healthz", 4*time.Second) {
		t.Fatal("expected /healthz gate to return HTTP 200 ok after cutover")
	}
	mu.Lock()
	vStopped := vaultStopped
	wStopped := watchdogStopped
	mu.Unlock()
	if !vStopped || !wStopped {
		t.Fatalf("expected watchdog.sh and docara_vault to be stopped during compact-96m noexec cutover (wd=%v vault=%v)", wStopped, vStopped)
	}
}

func TestStage3UI_TemplateAndScriptIntegrity(t *testing.T) {
	rec := httptest.NewRecorder()
	renderAdminPage(rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("renderAdminPage code=%d, want 200", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`id="topo_mode_switcher_box"`,
		`id="topo_sw_mode"`,
		`id="topo_sw_scope"`,
		`id="topo_sw_mem"`,
		`id="topo_sw_new_ip"`,
		`id="topo_sw_vault_url"`,
		`id="topo_sw_usb"`,
		`id="topo_sw_upstream_ip"`,
		`id="topo_sw_target_ip"`,
		`onclick="fillSwitchTargetFromProbe()"`,
		`onclick="previewTopologySwitch()"`,
		`id="topo_sw_plan_box"`,
		`id="topo_sw_verify_box"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("admin HTML missing Stage 3 element %q", want)
		}
	}
	for _, wantJS := range []string{
		`function updateTopologySwitchUI()`,
		`function fillSwitchTargetFromProbe()`,
		`async function previewTopologySwitch()`,
		`async function executeTopologySwitch()`,
		`/admin/api/topology/switch-mode`,
	} {
		if !strings.Contains(adminJSBlock, wantJS) {
			t.Fatalf("adminJSBlock missing Stage 3 JS %q", wantJS)
		}
	}
}
