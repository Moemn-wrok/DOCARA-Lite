package main

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTopologyAPI_SecurityGuardsAndSSRF(t *testing.T) {
	p, tok := newTestPortalForUsers()
	p.cfg.RouterIP = "10.0.0.1"

	// 1. Unauthenticated -> 401
	for _, tc := range []struct {
		m, path string
		fn      http.HandlerFunc
	}{
		{http.MethodGet, "/admin/api/topology/scan", p.handleAdminTopologyScan},
		{http.MethodPost, "/admin/api/topology/probe", p.handleAdminTopologyProbe},
	} {
		req := httptest.NewRequest(tc.m, tc.path, nil)
		rec := httptest.NewRecorder()
		tc.fn(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: got %d, want 401", tc.m, tc.path, rec.Code)
		}
	}

	// 2. Wrong method -> 405
	req := httptest.NewRequest(http.MethodPost, "/admin/api/topology/scan", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec := httptest.NewRecorder()
	p.handleAdminTopologyScan(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /scan: got %d, want 405", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/admin/api/topology/probe", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologyProbe(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /probe: got %d, want 405", rec.Code)
	}

	// 3. Cross-origin CSRF -> 403
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/topology/probe", strings.NewReader(`{"ip":"10.0.0.2","username":"admin","password":"x"}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Origin", "http://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologyProbe(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF /probe: got %d, want 403", rec.Code)
	}

	// 4. Non-JSON Content-Type -> 415
	req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/topology/probe", strings.NewReader(`{"ip":"10.0.0.2"}`))
	req.Host = "10.0.0.1:8080"
	req.Header.Set("Content-Type", "text/plain")
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
	rec = httptest.NewRecorder()
	p.handleAdminTopologyProbe(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON /probe: got %d, want 415", rec.Code)
	}

	// 5. Unknown field, public SSRF IP, loopback IP, broadcast IP, and CR/LF credential injection -> 400
	badPayloads := []string{
		`{"ip":"10.0.0.2","username":"admin","password":"x","extra":1}`,
		`{"ip":"8.8.8.8","username":"admin","password":"x"}`,
		`{"ip":"127.0.0.1","username":"admin","password":"x"}`,
		`{"ip":"10.0.0.255","username":"admin","password":"x"}`,
		`{"ip":"10.0.0.2","username":"admin\nid","password":"x"}`,
		`{"ip":"10.0.0.2","username":"admin","password":"p\r\nid"}`,
	}
	for _, body := range badPayloads {
		req = httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8080/admin/api/topology/probe", strings.NewReader(body))
		req.Host = "10.0.0.1:8080"
		req.Header.Set("Origin", "http://10.0.0.1:8080")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: adminCookieName, Value: tok})
		rec = httptest.NewRecorder()
		p.handleAdminTopologyProbe(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("payload %s: got %d, want 400", body, rec.Code)
		}
	}
}

func TestTopology_LiveMockTelnetClient_EchoImmunityAndAuthFail(t *testing.T) {
	// Mock 1: Stripped BusyBox WE F670L with heavy echo, no uname, no id, and 180-line rcS
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	longRCS := "#!/bin/sh\n" + strings.Repeat("# vendor init line\n", 180) + "[ -f /userconfig/watchdog.sh ] && /bin/sh /userconfig/watchdog.sh &\n"
	stepReplies := map[string]string{
		"ID":     "/bin/sh: id: not found\r\nPROC_UID:0",
		"UNAME":  "/bin/sh: uname: not found\r\n/bin/sh: uname: not found\r\nLinux version 4.1.25 (gcc 4.8.3) #1 SMP",
		"MODEL":  "ZTE F670L",
		"OSREL":  "",
		"ELF":    "0000000 7f 45 4c 46 01 01 01 00 00 00 00 00 00 00 00 00\r\n0000020 02 00 28 00",
		"CPU":    "processor : 0\r\nmodel name : ARMv7 Processor rev 1 (v7l)\r\nprocessor : 1\r\nHardware : ZTE ZX279128S",
		"MEM":    "MemTotal: 98304 kB\r\nMemFree: 30720 kB",
		"MOUNTS": "/dev/root / jffs2 ro 0 0\r\n/dev/mtdblock5 /userconfig jffs2 rw 0 0\r\n/dev/sda1 /mnt/usb1_1 vfat rw 0 0",
		"DF":     "Filesystem 1K-blocks Used Available Use% Mounted on\r\n/dev/root 16384 6896 9488 42% /\r\n/dev/sda1 7366656 100000 7266656 2% /mnt/usb1_1",
		"WDIRS":  "W:/userconfig",
		"BINS":   "BIN:iptables\r\nBIN:sendcmd\r\nNONEMPTY:/userconfig/watchdog.sh",
		"IPT":    "NAT:Chain PREROUTING (policy ACCEPT)\r\nFWD:Chain FORWARD (policy ACCEPT)",
		"USB":    "USB:/mnt/usb1_1:w=1",
		"PS":     " 23962 root /var/docara_vault -port 9090",
		"RCS":    strings.ReplaceAll(longRCS, "\n", "\r\n"),
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = conn.Write([]byte{255, 253, 1, 255, 251, 3})
				_, _ = conn.Write([]byte("F670L\r\nLogin: "))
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
				_, _ = conn.Write([]byte("\r\nBusyBox v1.17.2\r\n/ # "))
				for {
					cmd := readCleanLine()
					if cmd == "" || cmd == "exit" {
						return
					}
					// Echo exact wire command back with prompt (stress-testing echo immunity!)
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
					if secName != "" && idxStr != "" {
						_, _ = conn.Write([]byte("===SEC:" + secName + "===\r\n"))
						if body := stepReplies[secName]; body != "" {
							_, _ = conn.Write([]byte(body + "\r\n"))
						}
						_, _ = conn.Write([]byte(topoStepOKPrefix + idxStr + "__\r\n/ # "))
					}
				}
			}(c)
		}
	}()

	// Case 1: Stripped BusyBox + heavy echo + 180-line rcS -> MUST parse Tier 2, armv5, clean UnameMachine!
	raw, err := runReadOnlyTelnetProbeAddr(ln.Addr().String(), "admin", "secret123", 10*time.Second)
	if err != nil {
		t.Fatalf("lockstep mock telnet probe failed: %v", err)
	}
	np := parseTelnetProbeOutput("10.0.0.2", raw, false)
	if !np.Reachable || np.EUID != 0 || np.RAMTotalMB != 96 || np.BinaryTarget != "armv5" {
		t.Fatalf("unexpected lockstep profile core fields: %+v", np)
	}
	if strings.Contains(np.UnameMachine, "echo") || strings.Contains(np.UnameMachine, "SEC") {
		t.Fatalf("command echo leaked into UnameMachine: %q", np.UnameMachine)
	}
	if np.Persistence.Tier != 2 || np.Persistence.Mode != "existing-hook" || !np.Advice.CanBePortal || !np.Advice.CanBeVault {
		t.Fatalf("expected WE F670L Tier 2 existing-hook on 180-line rcS, got tier=%d mode=%s", np.Persistence.Tier, np.Persistence.Mode)
	}

	// Case 2: Wrong password detected immediately
	if _, err := runReadOnlyTelnetProbeAddr(ln.Addr().String(), "admin", "wrongpass", 5*time.Second); err == nil {
		t.Fatal("expected auth failure on wrong password")
	}

	// Case 3: Non-Linux CLI fast-fail (e.g., MikroTik/VxWorks)
	ln2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2 failed: %v", err)
	}
	defer func() { _ = ln2.Close() }()
	go func() {
		c, err := ln2.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("RouterOS> "))
		rd := bufio.NewReader(c)
		_, _ = rd.ReadString('\n')
		_, _ = c.Write([]byte("bad command name echo\r\nRouterOS> "))
		time.Sleep(5 * time.Second)
	}()
	if _, err := runReadOnlyTelnetProbeAddr(ln2.Addr().String(), "", "", 6*time.Second); err == nil || !strings.Contains(err.Error(), "POSIX") {
		t.Fatalf("expected clear non-POSIX CLI error, got: %v", err)
	}

	if b, err := json.Marshal(np); err != nil || !strings.Contains(string(b), `"tier":2`) {
		t.Fatalf("json marshal failed: err=%v", err)
	}
}
func TestTopologyUI_TemplateAndScriptIntegrity(t *testing.T) {
	rec := httptest.NewRecorder()
	renderAdminPage(rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("renderAdminPage code=%d, want 200", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`id="topology_card"`,
		`id="topo_peers_body"`,
		`id="topo_ip"`,
		`id="topo_pass"`,
		`id="topo_report_box"`,
		`onclick="scanTopologyPeers()"`,
		`onclick="probeTopologyNode(true)"`,
		`onclick="probeTopologyNode(false)"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("admin HTML missing topology element %q", want)
		}
	}
	for _, wantJS := range []string{
		`async function scanTopologyPeers()`,
		`async function probeTopologyNode(forceLocal)`,
		`function renderTopologyProfile(np)`,
		`/admin/api/topology/scan`,
		`/admin/api/topology/probe`,
	} {
		if !strings.Contains(adminJSBlock, wantJS) {
			t.Fatalf("adminJSBlock missing topology JS %q", wantJS)
		}
	}
}
