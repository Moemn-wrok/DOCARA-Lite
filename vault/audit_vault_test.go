package main

import (
	"encoding/json"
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

func TestF05_USBIOGate_WaitThenHealAndTimeout(t *testing.T) {
	v := &Vault{}

	// 1. Normal wait-then-heal succeeds once active reader closes
	if !v.beginUSBIO() {
		t.Fatalf("expected initial beginUSBIO to succeed")
	}
	done := make(chan error, 1)
	go func() {
		done <- v.acquireHealGate(2 * time.Second)
	}()
	time.Sleep(60 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("acquireHealGate returned prematurely while IO active: %v", err)
	default:
	}
	// New reader while healing is active should fail cleanly after short wait
	if v.ioGate.beginUSBIO(60 * time.Millisecond) {
		t.Fatalf("expected beginUSBIO to reject while heal gate is waiting/active")
	}
	v.endUSBIO()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("acquireHealGate failed after reader closed: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("acquireHealGate did not wake after reader closed")
	}
	v.releaseHealGate()

	// 2. Stalled reader hits timeout cleanly and resets healing=false
	if !v.beginUSBIO() {
		t.Fatalf("expected beginUSBIO after releaseHealGate to succeed")
	}
	start := time.Now()
	err := v.acquireHealGate(120 * time.Millisecond)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "usb busy") {
		t.Fatalf("expected usb busy timeout error, got %v", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("acquireHealGate timeout took too long: %v", elapsed)
	}
	// healing must be reset to false so new transfers are not permanently blocked
	if !v.ioGate.beginUSBIO(50 * time.Millisecond) {
		t.Fatalf("expected beginUSBIO to succeed after timed-out heal reset healing=false")
	}
	v.endUSBIO()
	v.endUSBIO()

	// 3. Concurrent readers + healers complete without deadlock
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if v.ioGate.beginUSBIO(20 * time.Millisecond) {
					time.Sleep(1 * time.Millisecond)
					v.endUSBIO()
				}
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if err := v.acquireHealGate(40 * time.Millisecond); err == nil {
					time.Sleep(2 * time.Millisecond)
					v.releaseHealGate()
				}
			}
		}()
	}
	wg.Wait()
}

func TestF05_HasOpenFDLinkOnMount(t *testing.T) {
	fakeFDDir := t.TempDir()
	for _, n := range []string{"0", "1", "2"} {
		if err := os.WriteFile(filepath.Join(fakeFDDir, n), nil, 0600); err != nil {
			t.Fatalf("write fake fd %s: %v", n, err)
		}
	}
	links := map[string]string{
		filepath.Join(fakeFDDir, "0"): "/var/docara_vault",
		filepath.Join(fakeFDDir, "1"): filepath.Join("/mnt/usb1_1_10", "apps", "other"),
		filepath.Join(fakeFDDir, "2"): filepath.Join("/mnt/usb1_1_1", "apps", "state_A.json") + " (deleted)",
	}
	rl := func(p string) (string, error) {
		return links[p], nil
	}
	if !hasOpenFDLinkOnMount(fakeFDDir, "/mnt/usb1_1_1", rl) {
		t.Fatalf("expected open deleted file on /mnt/usb1_1_1 to be detected")
	}
	// Sibling prefix /mnt/usb1_1_10 must not falsely match /mnt/usb1_1_1
	delete(links, filepath.Join(fakeFDDir, "2"))
	if hasOpenFDLinkOnMount(fakeFDDir, "/mnt/usb1_1_1", rl) {
		t.Fatalf("sibling mount /mnt/usb1_1_10 must not match /mnt/usb1_1_1")
	}
	// Exact mount directory match
	links[filepath.Join(fakeFDDir, "2")] = filepath.Clean("/mnt/usb1_1_1")
	if !hasOpenFDLinkOnMount(fakeFDDir, "/mnt/usb1_1_1", rl) {
		t.Fatalf("expected exact mount match to return true")
	}

	// Real /proc/self/fd check when running on Linux
	tmpMnt := t.TempDir()
	f, err := os.Create(filepath.Join(tmpMnt, "active.bin"))
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer f.Close()
	if _, serr := os.Stat("/proc/self/fd"); serr == nil {
		if !selfHasOpenFDOnMount(tmpMnt) {
			t.Fatalf("expected selfHasOpenFDOnMount to detect open temp file on Linux")
		}
	} else {
		_ = selfHasOpenFDOnMount(tmpMnt) // must return false cleanly when /proc/self/fd is absent
	}
}

func TestF26_DHCPBoundsAndValidation(t *testing.T) {
	v := &Vault{}
	d := &DHCPServer{
		vault:       v,
		cfg:         defaultDHCPConfig("br0"),
		leases:      make(map[string]*DHCPLease),
		declinedIPs: make(map[string]time.Time),
		saveCh:      make(chan struct{}, 1),
	}

	// 1. Out-of-subnet pool rejected
	for _, body := range []string{
		`{"enabled":false,"iface":"br0","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"192.168.1.50","pool_end":"192.168.1.100"}`,
		`{"enabled":false,"iface":"br0","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"10.0.0.0","pool_end":"10.0.0.20"}`,
		`{"enabled":false,"iface":"br0","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"10.0.0.200","pool_end":"10.0.0.255"}`,
		`{"enabled":false,"iface":"br0","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"10.0.0.200","pool_end":"10.0.0.50"}`,
		`{"enabled":false,"iface":"br0","gateway":"10.0.0.1","subnet_mask":"255.0.255.0","pool_start":"10.0.0.50","pool_end":"10.0.0.100"}`,
		`{"enabled":false,"iface":"br0;rm","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"10.0.0.50","pool_end":"10.0.0.100"}`,
		`{"enabled":false,"iface":"../eth0","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"10.0.0.50","pool_end":"10.0.0.100"}`,
		`{"enabled":false,"iface":"interfacenametoolong","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"10.0.0.50","pool_end":"10.0.0.100"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/dhcp/config", strings.NewReader(body))
		rec := httptest.NewRecorder()
		d.handleConfig(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /dhcp/config %s: got %d (%s), want 400", body, rec.Code, rec.Body.String())
		}
	}

	// 2. DNS > 4 is capped cleanly in normalizeDHCPConfig and handleConfig
	validBody := `{"enabled":false,"iface":"br0","gateway":"10.0.0.1","subnet_mask":"255.255.255.0","pool_start":"10.0.0.50","pool_end":"10.0.0.220","dns":["1.1.1.1","8.8.8.8","9.9.9.9","8.8.4.4","1.0.0.1","4.2.2.2"]}`
	req := httptest.NewRequest(http.MethodPost, "/dhcp/config", strings.NewReader(validBody))
	rec := httptest.NewRecorder()
	d.handleConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid POST /dhcp/config: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK     bool       `json:"ok"`
		Config DHCPConfig `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("decode valid config resp: %v (%s)", err, rec.Body.String())
	}
	if len(resp.Config.DNS) != 4 {
		t.Fatalf("expected DNS capped to 4, got %d (%v)", len(resp.Config.DNS), resp.Config.DNS)
	}

	// 3. Invalid iface in normalizeDHCPConfig falls back safely
	badCfg := DHCPConfig{Iface: "eth0;id", DNS: []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "8.8.4.4", "1.0.0.1"}}
	normalizeDHCPConfig(&badCfg, "br0")
	if badCfg.Iface != "br0" || len(badCfg.DNS) != 4 {
		t.Fatalf("normalizeDHCPConfig fallback failed: %+v", badCfg)
	}

	// 4. buildDHCPReply caps option 6 to <= 4 DNS IPs (16 bytes) even with unnormalized input
	pkt := make([]byte, 244)
	copy(pkt[236:240], dhcpMagicCookie)
	unnorm := defaultDHCPConfig("br0")
	for i := 0; i < 80; i++ {
		unnorm.DNS = append(unnorm.DNS, "1.1.1.1")
	}
	reply := buildDHCPReply(pkt, dhcpOffer, net.ParseIP("10.0.0.60").To4(), unnorm, true)
	opts := parseDHCPOptions(reply[240:])
	if len(opts[6]) != 16 {
		t.Fatalf("expected DHCP option 6 capped at 16 bytes, got %d", len(opts[6]))
	}
}
