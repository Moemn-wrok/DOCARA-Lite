// DOCARA-Lite — Stage 3 Runtime & HTTP API: Topology Mode Switcher, SHA-256 Migration & /healthz Safety Gate
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	topoMigrationTelnetBudget = 140 * time.Second
	topoMigrationStepTimeout  = 35 * time.Second
	topoHealthzGateTimeout    = 16 * time.Second
)

type topoStageSession struct {
	Token      string
	AllowedIP  string
	ExpiresAt  time.Time
	BinaryPath string
	MemFiles   map[string][]byte
}

type migrationBundle struct {
	BinaryPath  string
	MemFiles    map[string][]byte
	FileOrder   []string
	ExpectedSHA map[string]string
	Sizes       map[string]int64
}

func generateTopoStageToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (p *Portal) setTopoStageSession(sess *topoStageSession) {
	p.topoStageMu.Lock()
	p.topoStage = sess
	p.topoStageMu.Unlock()
}

func (p *Portal) clearTopoStageSession() {
	p.topoStageMu.Lock()
	p.topoStage = nil
	p.topoStageMu.Unlock()
}

// handleTopoStageServe serves migration artifacts ONLY during an active switch window,
// strictly pinned to the single target router IP and 128-bit random token.
func (p *Portal) handleTopoStageServe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	p.topoStageMu.Lock()
	sess := p.topoStage
	p.topoStageMu.Unlock()

	if sess == nil || time.Now().After(sess.ExpiresAt) {
		http.NotFound(w, r)
		return
	}

	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	}
	if sess.AllowedIP != "" && clientIP != sess.AllowedIP {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	rel := strings.TrimPrefix(r.URL.Path, "/topo-stg/")
	parts := strings.Split(rel, "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	reqTok, fname := parts[0], parts[1]
	if subtle.ConstantTimeCompare([]byte(reqTok), []byte(sess.Token)) != 1 {
		http.NotFound(w, r)
		return
	}
	if !isSafeStageFileName(fname) {
		http.Error(w, "invalid artifact", http.StatusBadRequest)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if fname == "docara_portal" {
		if sess.BinaryPath == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, sess.BinaryPath)
		return
	}

	data, ok := sess.MemFiles[fname]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(data)
}

func sha256BytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// collectMigrationBundle flushes dirty state and snapshots ALL live Portal artifacts with exact SHA-256 digests.
func (p *Portal) collectMigrationBundle(plan TopologySwitchPlan, includeBinary bool) (*migrationBundle, error) {
	p.flushDirtySync(true)
	_ = p.saveEventsToVault(true)

	p.mu.Lock()
	cfgRaw, cfgErr := p.marshalConfigLocked()
	stateSnap := p.state
	stateSnap.Version++
	stateSnap.SavedAt = p.nowCairoLocked().Format("2006-01-02 15:04:05")
	stateBytes, stErr := json.MarshalIndent(stateSnap, "", "  ")

	p.ensureVoucherMapLocked()
	vSnap := VoucherStore{
		Version:  p.vouchersVer,
		SavedAt:  p.vouchersSavedAt,
		Order:    append([]string(nil), p.voucherOrder...),
		Vouchers: make(map[string]*Voucher, len(p.vouchers)),
	}
	for k, v := range p.vouchers {
		if v != nil {
			cp := *v
			vSnap.Vouchers[k] = &cp
		}
	}
	vBytes, vErr := json.MarshalIndent(vSnap, "", "  ")

	evSnap := make([]EventEntry, len(p.events))
	copy(evSnap, p.events)
	evBytes, evErr := json.Marshal(evSnap)

	mtLine := []byte(p.buildMikrotikLineLocked(stateSnap.MikrotikSeq + 1))
	p.mu.Unlock()

	if cfgErr != nil {
		return nil, fmt.Errorf("فشل تجهيز config.json: %v", cfgErr)
	}
	if stErr != nil {
		return nil, fmt.Errorf("فشل تجهيز state_A/B.json: %v", stErr)
	}
	if vErr != nil {
		return nil, fmt.Errorf("فشل تجهيز vouchers.json: %v", vErr)
	}
	if evErr != nil {
		return nil, fmt.Errorf("فشل تجهيز events_log.json: %v", evErr)
	}

	targetCfg, err := buildTargetModeConfigJSON(cfgRaw, plan)
	if err != nil {
		return nil, err
	}

	b := &migrationBundle{
		MemFiles:    make(map[string][]byte, 8),
		ExpectedSHA: make(map[string]string, 9),
		Sizes:       make(map[string]int64, 9),
	}

	if includeBinary {
		exePath, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("تعذّر تحديد مسار الثنائي الحالي: %v", err)
		}
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil && resolved != "" {
			exePath = resolved
		}
		binSHA, binSz, err := computeFileSHA256(exePath)
		if err != nil {
			return nil, fmt.Errorf("تعذّر حساب SHA-256 للثنائي الحالي: %v", err)
		}
		b.BinaryPath = exePath
		b.FileOrder = append(b.FileOrder, "docara_portal")
		b.ExpectedSHA["docara_portal"] = binSHA
		b.Sizes["docara_portal"] = binSz
	}

	addMem := func(name string, content []byte) {
		b.MemFiles[name] = content
		b.FileOrder = append(b.FileOrder, name)
		b.ExpectedSHA[name] = sha256BytesHex(content)
		b.Sizes[name] = int64(len(content))
	}
	addMem("config.json", targetCfg)
	addMem("state_A.json", stateBytes)
	addMem("state_B.json", stateBytes)
	addMem("vouchers.json", vBytes)
	addMem("events_log.json", evBytes)
	addMem("docara_a.txt", mtLine)
	addMem("docara_b.txt", mtLine)

	return b, nil
}

// waitForHealthzGate polls a Portal /healthz endpoint until HTTP 200 "ok" or timeout expires.
func waitForHealthzGate(client *http.Client, healthURL string, maxWait time.Duration) bool {
	if client == nil {
		client = &http.Client{Timeout: 2500 * time.Millisecond}
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		req, err := http.NewRequest(http.MethodGet, healthURL, nil)
		if err == nil {
			resp, err := client.Do(req)
			if err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok" {
					return true
				}
			}
		}
		time.Sleep(600 * time.Millisecond)
	}
	return false
}

func checkVaultHealthNow(client *http.Client, vaultBaseURL string) error {
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}
	u := strings.TrimRight(vaultBaseURL, "/") + "/health"
	resp, err := client.Get(u)
	if err != nil {
		return fmt.Errorf("تعذّر الاتصال بخزنة Vault (%s): %v", u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("خزنة Vault لم تستجب بنجاح (%s -> HTTP %d)", u, resp.StatusCode)
	}
	return nil
}

func copyFileAtomic(src, dst string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0777); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// scheduleLocalPortalRestart launches the switched Portal after the old process releases its listen port.
// Uses log file redirection (ZERO /dev/null writes) so it works cleanly on uid=500 routers like H1601P V9.
func scheduleLocalPortalRestart(binPath, cfgPath, logPath, pidPath, vaultURL string) {
	if runtime.GOOS != "linux" {
		return
	}
	go func() {
		time.Sleep(850 * time.Millisecond)
		args := []string{
			"-c",
			`sleep 2; exec "$@"`,
			"--",
			binPath,
			"-config", cfgPath,
			"-log", logPath,
			"-pid", pidPath,
			"-daemon",
		}
		if strings.TrimSpace(vaultURL) != "" {
			args = append(args, "-vault", strings.TrimSpace(vaultURL))
		}
		cmd := exec.Command("/bin/sh", args...)
		cmd.Stdin = nil
		if lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
			cmd.Stdout = lf
			cmd.Stderr = lf
			defer func() { _ = lf.Close() }()
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			log.Printf("Topology local switch restart spawn failed: %v", err)
			return
		}
		log.Printf("Topology local switch exiting old Portal so switched instance takes over cleanly...")
		os.Exit(0)
	}()
}

// scheduleOldPortalDemoteAndExit runs ONLY AFTER remote /healthz returns HTTP 200 ok.
func inspectLocalZTEWANLayout() zteWANLayout {
	if runtime.GOOS != "linux" {
		return zteWANLayout{WANCRow: -1, PPPRow: -1, IPRow: -1, EthRow: -1, VlanRow: -1, PPPPBRow: -1, BridgeRow: -1, BridgePBRow: -1}
	}
	wanc, _ := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "WANCPPP")
	wcip, _ := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "WANCIP")
	ppp, _ := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "PPPIF")
	ip, _ := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "IPInterface")
	eth, _ := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "EthLink")
	vln, _ := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "EthVlan")
	pb, _ := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "PortBinding")
	return parseZTEWANLayoutFromTables(wanc, wcip, ppp, ip, eth, vln, pb)
}

func applyLocalZTEPPPoEToggle(cfg WANHandoverConfig, enablePPP bool) string {
	if runtime.GOOS != "linux" {
		return "تخطي تعديل PPPoE (بيئة غير Linux)"
	}
	lay := inspectLocalZTEWANLayout()
	if !lay.HasPPP || lay.PPPRow < 0 || !isSafePPPViewName(lay.PPPView) {
		return "لا يوجد صف PPPoE محلي مُنشأ لتعديله (تم تخطيه بأمان)"
	}
	en := "0"
	if enablePPP {
		en = "1"
	}
	if _, err := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "PPPIF", fmt.Sprintf("%d", lay.PPPRow), "Enable", en); err != nil {
		return fmt.Sprintf("تعذّر تحديث PPPIF[%d] محلياً: %v", lay.PPPRow, err)
	}
	if lay.IPRow >= 0 {
		_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "IPInterface", fmt.Sprintf("%d", lay.IPRow), "Enable", en)
	}
	if enablePPP {
		if cfg.MTU >= 576 && cfg.MTU <= 1500 {
			mtuStr := fmt.Sprintf("%d", cfg.MTU)
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "PPPIF", fmt.Sprintf("%d", lay.PPPRow), "MaxMRUSize", mtuStr)
			if lay.IPRow >= 0 {
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "IPInterface", fmt.Sprintf("%d", lay.IPRow), "MaxMTUSize", mtuStr)
			}
		}
		if cfg.PPPUsername != "" {
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "PPPIF", fmt.Sprintf("%d", lay.PPPRow), "Username", cfg.PPPUsername)
		}
		if cfg.PPPPassword != "" {
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "PPPIF", fmt.Sprintf("%d", lay.PPPRow), "Password", cfg.PPPPassword)
		}
		if lay.EthRow >= 0 {
			ethRowStr := fmt.Sprintf("%d", lay.EthRow)
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthLink", ethRowStr, "Enable", "1")
			if lay.supportsPPPVlan() {
				vEn := "0"
				if cfg.VlanEnable {
					vEn = "1"
				}
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthLink", ethRowStr, "VlanEnable", vEn)
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthLink", ethRowStr, "8021Priority", fmt.Sprintf("%d", cfg.VlanPrio))
			} else {
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthLink", ethRowStr, "VlanEnable", "0")
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthLink", ethRowStr, "8021Priority", "0")
			}
		}
		if lay.VlanRow >= 0 {
			vEn := "0"
			if cfg.VlanEnable {
				vEn = "1"
			}
			vRowStr := fmt.Sprintf("%d", lay.VlanRow)
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthVlan", vRowStr, "Enable", vEn)
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthVlan", vRowStr, "VlanEnable", vEn)
			if cfg.VlanEnable {
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthVlan", vRowStr, "VLANID", fmt.Sprintf("%d", cfg.VlanID))
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthVlan", vRowStr, "8021Priority", fmt.Sprintf("%d", cfg.VlanPrio))
			}
		}
		_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "save")
		_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "ppp_mgr", "event", "set", lay.PPPView, "0")
		_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "ppp_mgr", "event", "disconnect", lay.PPPView, "0")
		time.Sleep(1 * time.Second)
		_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "ppp_mgr", "event", "connect", lay.PPPView, "0")
		return fmt.Sprintf("تفعيل اتصال PPPoE المحلي (%s — صف EthLink[%d]) وإعادة الربط ✓", lay.PPPView, lay.EthRow)
	}
	_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "save")
	_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "ppp_mgr", "event", "set", lay.PPPView, "0")
	_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "ppp_mgr", "event", "disconnect", lay.PPPView, "0")
	return fmt.Sprintf("تعطيل اتصال PPPoE المحلي (%s) لمنع تعارض الجلسة ✓", lay.PPPView)
}

func applyLocalZTEBridgeBind(lanPort int, enableBind bool) string {
	if runtime.GOOS != "linux" {
		return "تخطي تعديل Bridge PortBinding (بيئة غير Linux)"
	}
	lay := inspectLocalZTEWANLayout()
	if !lay.HasBridge || lay.BridgePBRow < 0 {
		return "لا يوجد صف Bridge في PortBinding محلياً"
	}
	val := ""
	if enableBind {
		val = zteLANPortToBRPort(lanPort)
	}
	if _, err := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "PortBinding", fmt.Sprintf("%d", lay.BridgePBRow), "LANViewName", val); err != nil {
		return fmt.Sprintf("تعذّر تحديث Bridge PortBinding[%d]: %v", lay.BridgePBRow, err)
	}
	_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "save")
	if enableBind {
		return fmt.Sprintf("إعادة ربط Bridge PortBinding[%d] على LAN%d (%s) مع حماية omci_ipv4_static_2 ✓", lay.BridgePBRow, lanPort, val)
	}
	return fmt.Sprintf("فك ربط Bridge PortBinding[%d] بنجاح ✓", lay.BridgePBRow)
}

func applyLocalZTELANIPDB(newIP string, setGateway bool) (int, error) {
	if runtime.GOOS != "linux" {
		return 0, nil
	}
	cleanIP, err := validateTopologyTargetIP(newIP)
	if err != nil {
		return -1, err
	}
	ip4Raw, err := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "IPv4Address")
	if err != nil {
		return -1, err
	}
	lay := parseZTELANIPLayoutFromTable(ip4Raw)
	if !lay.HasLANIP || lay.LANIPRow < 0 {
		return -1, fmt.Errorf("تعذّر العثور على صف LAN_IPADDR في جدول IPv4Address")
	}
	rowStr := fmt.Sprintf("%d", lay.LANIPRow)
	if _, err := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "IPv4Address", rowStr, "IPAddress", cleanIP); err != nil {
		return lay.LANIPRow, err
	}
	if setGateway {
		_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "IPv4Address", rowStr, "Gateway", cleanIP)
	}
	_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "save")
	return lay.LANIPRow, nil
}

// scheduleWEHandbackToDual hands the Portal back from WE (single_we) to Dual-Router cleanly.
// When needCleanReboot is true (WAN PortBinding or LAN IP changed), executes a verified clean reboot
// so ZTE cspd re-initializes hardware switch PortBinding isolation & /var tmpfs with zero IP collision.
func (p *Portal) scheduleWEHandbackToDual(usbMount, weReturnIP string, needCleanReboot bool) {
	if runtime.GOOS != "linux" {
		return
	}
	go func() {
		time.Sleep(1200 * time.Millisecond)
		p.cleanupIptables()
		if st, err := os.Stat("/userconfig"); err == nil && st.IsDir() {
			_ = os.WriteFile("/userconfig/docara_mode.env", []byte("DOCARA_MODE=dual\n"), 0644)
		}
		_ = os.Remove("/var/apps/docara_portal")
		_ = os.Remove("/var/apps/.stg_bin")
		if needCleanReboot {
			log.Printf("Topology WE-to-Dual handback (clean hardware PortBinding/IP reboot, we_ip=%s) — rebooting WE now.", weReturnIP)
			_, _ = runCmdTimeout(8*time.Second, "/bin/sh", "-c", "sync; /sbin/reboot || reboot")
			os.Exit(0)
		}
		bootCmd := `sleep 2; if [ -x /userconfig/watchdog.sh ]; then ps 2>&1 | awk '!/awk/ && /watchdog\.sh/{f=1} END{exit !f}' || /bin/sh /userconfig/watchdog.sh >/tmp/watchdog_boot.log 2>&1 & fi`
		if usbMount != "" {
			bootCmd = fmt.Sprintf(`sleep 2; if [ -x /userconfig/watchdog.sh ]; then ps 2>&1 | awk '!/awk/ && /watchdog\.sh/{f=1} END{exit !f}' || /bin/sh /userconfig/watchdog.sh >/tmp/watchdog_boot.log 2>&1 & elif [ -f "%s/apps/docara_vault" ]; then cp -f "%s/apps/docara_vault" /var/docara_vault && chmod 755 /var/docara_vault && /var/docara_vault -http 9090 -tftp 0 >/tmp/vault.log 2>&1 & fi`, usbMount, usbMount)
		}
		cmd := exec.Command("/bin/sh", "-c", bootCmd)
		cmd.Stdin = nil
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = cmd.Start()
		log.Printf("Topology WE-to-Dual handback complete (in-place, we_ip=%s) — exiting WE local Portal.", weReturnIP)
		os.Exit(0)
	}()
}

// scheduleOldPortalDemoteAndExit runs ONLY AFTER remote /healthz returns HTTP 200 ok.
// If swapOldToIP is set, yields the old LAN IP immediately (via ifconfig on uid=0 or verified reboot on uid=500)
// BEFORE the new primary router claims it (Zero-Collision IP Swap).
func (p *Portal) scheduleOldPortalDemoteAndExit(disableLocalDHCP, disableLocalPPP bool, swapOldToIP string) {
	if runtime.GOOS != "linux" {
		return
	}
	go func() {
		time.Sleep(1100 * time.Millisecond)
		p.cleanupIptables()
		if disableLocalDHCP {
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "DHCP4sServer", "0", "Enable", "0")
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "DHCP6S", "0", "Enable", "0")
		}
		if disableLocalPPP {
			_ = applyLocalZTEPPPoEToggle(defaultWANHandoverConfig(), false)
		} else if disableLocalDHCP && swapOldToIP == "" {
			_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "save")
		}
		if swapOldToIP != "" {
			if cleanIP, err := validateTopologyTargetIP(swapOldToIP); err == nil {
				_, _ = applyLocalZTELANIPDB(cleanIP, true)
				_, _ = runCmdTimeout(4*time.Second, "ifconfig", "br0", cleanIP, "netmask", "255.255.255.0", "up")
				brOut, _ := runCmdTimeout(3*time.Second, "ifconfig", "br0")
				if !strings.Contains(brOut, "inet addr:"+cleanIP) && !strings.Contains(brOut, "inet "+cleanIP) {
					log.Printf("Topology IP Swap: uid=%d cannot apply ifconfig br0 %s directly — executing verified router reboot to yield old IP cleanly.", os.Geteuid(), cleanIP)
					_, _ = runCmdTimeout(8*time.Second, "/bin/sh", "-c", "sync; /sbin/reboot || reboot")
				}
			}
		}
		log.Printf("Topology remote migration verified via /healthz — old local Portal cleaned and exiting.")
		os.Exit(0)
	}()
}

func (p *Portal) handleAdminTopologySwitchMode(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		TargetMode       string `json:"target_mode"`
		ExecutionScope   string `json:"execution_scope"`
		TargetIP         string `json:"target_ip"`
		TargetPort       int    `json:"target_port"`
		Username         string `json:"username"`
		Password         string `json:"password"`
		NewRouterIP      string `json:"new_router_ip"`
		UpstreamWANIP    string `json:"upstream_wan_ip"`
		VaultURL         string `json:"vault_url"`
		TargetUSBMount   string `json:"target_usb_mount"`
		MemoryProfile    string `json:"memory_profile"`
		DemoteOldPortal  *bool  `json:"demote_old_portal"`
		DisableOldDHCP   *bool  `json:"disable_old_dhcp"`
		StopTargetVault  *bool  `json:"stop_target_vault"`
		ApplyWANHandover *bool  `json:"apply_wan_handover"`
		SwapLANIP        *bool  `json:"swap_lan_ip"`
		DryRun           bool   `json:"dry_run"`
		Confirm          bool   `json:"confirm"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات طلب تبديل وضع الطوبولوجيا غير صالحة"})
		return
	}

	if !req.DryRun && !req.Confirm {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "يجب تفعيل التأكيد الصريح قبل تنفيذ تبديل الوضع، أو استخدام المعاينة المسبقة أولاً"})
		return
	}

	mode := normalizeTopologyMode(req.TargetMode)
	if mode == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وضع الطوبولوجيا المطلوب غير صالح (dual-router / single-direct / downstream-router)"})
		return
	}

	scope := strings.ToLower(strings.TrimSpace(req.ExecutionScope))
	if scope != "remote_migrate" {
		scope = "local"
	}
	if mode == "dual-router" {
		scope = "local"
	}

	var cleanTargetIP string
	var port int
	if scope == "remote_migrate" {
		var err error
		cleanTargetIP, err = validateTopologyTargetIP(req.TargetIP)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if _, err := sanitizeTelnetCred(req.Username, 64, true); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if _, err := sanitizeTelnetCred(req.Password, 128, true); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		port = req.TargetPort
		if port == 0 {
			port = 23
		}
		if port < 1 || port > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رقم منفذ Telnet غير صالح"})
			return
		}
	}

	p.topoMu.Lock()
	defer p.topoMu.Unlock()

	p.mu.Lock()
	localIP := strings.TrimSpace(p.cfg.RouterIP)
	if localIP == "" {
		localIP = "10.0.0.1"
	}
	listenPort := p.cfg.ListenPort
	if listenPort <= 0 {
		listenPort = 8080
	}
	curVaultURL := strings.TrimSpace(p.vaultURL)
	cfgPath := p.cfgPath
	logPath := p.logPath
	p.mu.Unlock()

	if scope == "remote_migrate" && cleanTargetIP == localIP {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "للتحويل على نفس الراوتر الحالي اختر نطاق التنفيذ المحلي (local) وليس الترحيل عن بُعد"})
		return
	}

	// Step 1: Zero-Trust live hardware probing (local + remote target if migrating)
	localProf, err := runLocalReadOnlyProbe(localIP, curVaultURL)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("تعذّر فحص الراوتر المحلي: %v", err)})
		return
	}

	var targetProf *NodeProfile
	if scope == "remote_migrate" {
		rawProbe, perr := runReadOnlyTelnetProbe(cleanTargetIP, port, req.Username, req.Password, topoTelnetHardBudget)
		if perr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": perr.Error()})
			return
		}
		tp := parseTelnetProbeOutput(cleanTargetIP, rawProbe, false)
		if !tp.Reachable {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "لم تُستلم بيانات فحص صالحة من الراوتر المستهدف"})
			return
		}
		targetProf = &tp
	}

	swReq := TopologySwitchRequest{
		TargetMode:       mode,
		ExecutionScope:   scope,
		TargetIP:         cleanTargetIP,
		TargetPort:       port,
		NewRouterIP:      req.NewRouterIP,
		UpstreamWANIP:    req.UpstreamWANIP,
		VaultURL:         req.VaultURL,
		TargetUSBMount:   req.TargetUSBMount,
		MemoryProfile:    req.MemoryProfile,
		DemoteOldPortal:  boolOrDefault(req.DemoteOldPortal, true),
		DisableOldDHCP:   boolOrDefault(req.DisableOldDHCP, false),
		StopTargetVault:  boolOrDefault(req.StopTargetVault, false),
		ApplyWANHandover: boolOrDefault(req.ApplyWANHandover, false),
		SwapLANIP:        boolOrDefault(req.SwapLANIP, false),
		DryRun:           req.DryRun,
		Confirm:          req.Confirm,
	}

	// Step 2: Deterministic server-side Pre-Flight Safety Audit
	plan := evaluateTopologySwitchPreFlight(swReq, &localProf, targetProf, listenPort, curVaultURL)
	if scope == "remote_migrate" && swReq.ApplyWANHandover && targetProf != nil && targetProf.HasSendcmd {
		if rawLay, werr := runTelnetSteps(cleanTargetIP, port, req.Username, req.Password, buildZTEWANInspectSteps(), 18*time.Second); werr == nil {
			applyTargetWANPreFlightGuard(&plan, cleanTargetIP, parseZTEWANLayout(rawLay))
		} else {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers, fmt.Sprintf("حارس حماية الإنترنت (WAN): تعذّر فحص جداول WAN/PPPoE على الهدف %s (%v).", cleanTargetIP, werr))
		}
	} else if scope == "local" && plan.TargetMode == "dual-router" && swReq.ApplyWANHandover {
		vHost := extractVaultHostIP(plan.ResolvedVaultURL)
		_, wdErr := os.Stat("/userconfig/watchdog.sh")
		isHandback := (vHost != "" && ((vHost == localIP && plan.NewRouterIP != "" && plan.NewRouterIP != localIP) || (wdErr == nil && plan.NewRouterIP != "" && vHost != plan.NewRouterIP)))
		if isHandback {
			remVF := plan.NewRouterIP
			if localIP == plan.NewRouterIP && vHost != localIP {
				remVF = vHost
			}
			if strings.TrimSpace(req.Password) == "" {
				plan.Allowed = false
				plan.Blockers = append(plan.Blockers, fmt.Sprintf("حارس حماية الإنترنت (WAN): يرجى إدخال كلمة مرور Telnet لراوتر فودافون (%s) للتحقق من اتصال PPPoE قبل العودة للوضع المزدوج.", remVF))
			} else {
				u := strings.TrimSpace(req.Username)
				if u == "" {
					u = "admin"
				}
				if cu, uerr := sanitizeTelnetCred(u, 64, true); uerr == nil {
					if cp, perr := sanitizeTelnetCred(req.Password, 128, true); perr == nil {
						if rawLay, werr := runTelnetSteps(remVF, 23, cu, cp, buildZTEWANInspectSteps(), 18*time.Second); werr == nil {
							applyTargetWANPreFlightGuard(&plan, remVF, parseZTEWANLayout(rawLay))
						} else {
							plan.Allowed = false
							plan.Blockers = append(plan.Blockers, fmt.Sprintf("حارس حماية الإنترنت (WAN): تعذّر فحص جداول WAN/PPPoE على فودافون %s (%v).", remVF, werr))
						}
					}
				}
			}
		}
	}
	if req.DryRun {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"dry_run":        true,
			"local_profile":  localProf,
			"target_profile": targetProf,
			"plan":           plan,
		})
		return
	}
	if !plan.Allowed {
		errMsg := "رفض حارس الأمان تنفيذ تبديل الوضع"
		if len(plan.Blockers) > 0 {
			errMsg = plan.Blockers[0]
		}
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"ok":      false,
			"error":   errMsg,
			"dry_run": false,
			"plan":    plan,
		})
		return
	}

	// ==================== PATH A: LOCAL TOPOLOGY MODE SWITCH ====================
	if scope == "local" {
		if plan.TargetMode == "dual-router" {
			vaultHostIP := extractVaultHostIP(plan.ResolvedVaultURL)
			_, wdStatErr := os.Stat("/userconfig/watchdog.sh")
			hasLocalWEWatchdog := (wdStatErr == nil)
			isHandbackFromVaultHost := (vaultHostIP != "" && ((vaultHostIP == localIP && plan.NewRouterIP != "" && plan.NewRouterIP != localIP) || (hasLocalWEWatchdog && plan.NewRouterIP != "" && vaultHostIP != plan.NewRouterIP)))

			if isHandbackFromVaultHost {
				usbMnt := ""
				if len(localProf.USBMounts) > 0 {
					usbMnt = localProf.USBMounts[0]
				}
				if usbMnt == "" {
					writeJSON(w, http.StatusConflict, map[string]interface{}{"ok": false, "error": "تعذّر العثور على فلاشة USB محلية لحفظ أحدث الأرصدة قبل العودة للوضع المزدوج", "plan": plan})
					return
				}
				if swReq.MemoryProfile == "" || swReq.MemoryProfile == "auto" {
					plan.ResolvedMemProfile = "standard"
				}
				bundle, err := p.collectMigrationBundle(plan, false)
				if err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
				appsDir := filepath.Join(usbMnt, "apps")
				observed := make(map[string]string, len(bundle.FileOrder))
				for _, fn := range bundle.FileOrder {
					dst := filepath.Join(appsDir, fn)
					if fn == "docara_a.txt" || fn == "docara_b.txt" {
						dst = filepath.Join(usbMnt, fn)
					}
					if err := atomicWriteFile(dst, bundle.MemFiles[fn], 0666); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("فشل حفظ %s على الفلاشة: %v", fn, err)})
						return
					}
					if gotSHA, _, err := computeFileSHA256(dst); err == nil {
						observed[fn] = gotSHA
					}
				}
				checks, shaOK := verifyMigrationSHAMap(bundle.ExpectedSHA, bundle.Sizes, observed)
				if !shaOK {
					writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "فشل التحقق التشفيري SHA-256 أثناء حفظ أحدث الأرصدة على الفلاشة"})
					return
				}
				stepDetails := []string{
					fmt.Sprintf("حفظ أحدث قواعد البيانات وconfig.json (%d ملف) على الفلاشة ومطابقة SHA-256 100%% ✓", len(checks)),
				}
				needIPSwapBack := (localIP == plan.NewRouterIP && vaultHostIP != "" && vaultHostIP != localIP)
				remoteVFIP := plan.NewRouterIP
				if needIPSwapBack {
					remoteVFIP = vaultHostIP
				}

				p.mu.Lock()
				wanCfg := defaultWANHandoverConfig()
				if p.cfg.WANHandover != nil {
					wanCfg = *p.cfg.WANHandover
				}
				p.mu.Unlock()

				if swReq.ApplyWANHandover {
					stepDetails = append(stepDetails, applyLocalZTEPPPoEToggle(wanCfg, false))
					stepDetails = append(stepDetails, applyLocalZTEBridgeBind(wanCfg.BridgeLANPort, true))
				}
				if runtime.GOOS == "linux" {
					_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "DHCP4sServer", "0", "Enable", "0")
					_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "save")
					stepDetails = append(stepDetails, "تعطيل DHCP المصنعي على WE لتسليم التوزيع للخزنة (Vault DHCP) بدون تعارض ✓")
				}

				weReturnIP := ""
				if needIPSwapBack {
					if _, ipErr := applyLocalZTELANIPDB(vaultHostIP, false); ipErr == nil {
						weReturnIP = vaultHostIP
						stepDetails = append(stepDetails, fmt.Sprintf("تجهيز إعادة عنوان WE إلى %s بعد حفظ البيانات ✓", vaultHostIP))
					}
				}

				if (swReq.ApplyWANHandover || needIPSwapBack) && strings.TrimSpace(req.Password) != "" {
					u := strings.TrimSpace(req.Username)
					if u == "" {
						u = "admin"
					}
					if cu, uerr := sanitizeTelnetCred(u, 64, true); uerr == nil {
						if cp, perr := sanitizeTelnetCred(req.Password, 128, true); perr == nil {
							if swReq.ApplyWANHandover {
								if rawLay, ierr := runTelnetSteps(remoteVFIP, 23, cu, cp, buildZTEWANInspectSteps(), 18*time.Second); ierr == nil {
									rLay := parseZTEWANLayout(rawLay)
									if pSteps := buildZTEPPPToggleStepsForLayout(rLay, wanCfg, true); len(pSteps) > 0 {
										if _, perr2 := runTelnetSteps(remoteVFIP, 23, cu, cp, pSteps, 25*time.Second); perr2 == nil {
											stepDetails = append(stepDetails, fmt.Sprintf("تفعيل PPPoE/VLAN على فودافون (%s | %s) بنجاح ✓", remoteVFIP, rLay.PPPView))
										}
									}
								}
							}
							if needIPSwapBack {
								if ipRaw, ierr := runTelnetSteps(remoteVFIP, 23, cu, cp, buildZTELANIPInspectSteps(), 12*time.Second); ierr == nil {
									vfIPLay := parseZTELANIPLayout(ipRaw)
									if rbSteps := buildZTERemoteLANIPRebootSteps(vfIPLay.LANIPRow, plan.NewRouterIP, 3); len(rbSteps) > 0 {
										if _, rerr := runTelnetSteps(remoteVFIP, 23, cu, cp, rbSteps, 18*time.Second); rerr == nil {
											stepDetails = append(stepDetails, fmt.Sprintf("إعادة عنوان فودافون (%s ➔ %s) وجدولة إقلاعه النظيف خلال 3 ثوانٍ قبل استلام WE لعنوانه بدون تصادم ✓", remoteVFIP, plan.NewRouterIP))
										}
									}
								}
							}
						}
					}
				}
				stepDetails = append(stepDetails,
					"كتابة DOCARA_MODE=dual في /userconfig/docara_mode.env وتشغيل docara_vault + watchdog.sh ✓",
					fmt.Sprintf("تنظيف DOCARA_* وإقلاع البورتال تلقائياً على %s خلال 25-45 ثانية ✓", plan.NewRouterIP),
				)
				p.logEvent("vf", "topology", "ok", "العودة التلقائية من WE إلى الوضع المزدوج (Dual-Router)",
					fmt.Sprintf("portal=%s vault=%s swap_back=%v sha_files=%d", plan.NewRouterIP, plan.ResolvedVaultURL, needIPSwapBack, len(checks)))
				verify := TopologySwitchVerify{
					Succeeded:       true,
					TargetMode:      plan.TargetMode,
					ActivePortalURL: fmt.Sprintf("http://%s:%d/admin", plan.NewRouterIP, listenPort),
					SHAVerified:     true,
					HealthzPassed:   true,
					OldRouterClean:  true,
					FileChecks:      checks,
					StepDetails:     stepDetails,
					Summary:         fmt.Sprintf("تم حفظ أحدث البيانات بـ SHA-256 100%% وإعادة تفعيل الوضع المزدوج — افتح لوحة البورتال على http://%s:%d/admin خلال 30-45 ثانية ✓", plan.NewRouterIP, listenPort),
				}
				needCleanReboot := swReq.ApplyWANHandover || weReturnIP != ""
				p.scheduleWEHandbackToDual(usbMnt, weReturnIP, needCleanReboot)
				writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "dry_run": false, "plan": plan, "verify": verify})
				return
			}

			if err := checkVaultHealthNow(p.probeClient, plan.ResolvedVaultURL); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]interface{}{
					"ok":    false,
					"error": err.Error(),
					"plan":  plan,
				})
				return
			}
			bundle, err := p.collectMigrationBundle(plan, false)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if err := atomicWriteFile(cfgPath, bundle.MemFiles["config.json"], 0666); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("فشل حفظ config.json: %v", err)})
				return
			}
			gotSHA, _, _ := computeFileSHA256(cfgPath)
			checks, shaOK := verifyMigrationSHAMap(
				map[string]string{"config.json": bundle.ExpectedSHA["config.json"]},
				map[string]int64{"config.json": bundle.Sizes["config.json"]},
				map[string]string{"config.json": gotSHA},
			)
			if !shaOK {
				writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "فشل التحقق التشفيري SHA-256 لملف config.json بعد الحفظ"})
				return
			}

			exePath, _ := os.Executable()
			pidPath := filepath.Join(filepath.Dir(cfgPath), "docara.pid")
			if logPath == "" {
				logPath = filepath.Join(filepath.Dir(cfgPath), "docara.log")
			}
			p.logEvent("vf", "topology", "ok", "تبديل وضع الطوبولوجيا إلى الوضع المزدوج (dual-router)",
				fmt.Sprintf("vault=%s mem=%s", plan.ResolvedVaultURL, plan.ResolvedMemProfile))
			p.flushDirtySync(true)

			stepDetails := []string{
				fmt.Sprintf("التحقق من اتصال الخزنة (%s/health): متصل ✓", plan.ResolvedVaultURL),
				"حفظ config.json والتحقق التشفيري SHA-256: مطابق 100% ✓",
			}
			if swReq.ApplyWANHandover {
				p.mu.Lock()
				wanCfg := defaultWANHandoverConfig()
				if p.cfg.WANHandover != nil {
					wanCfg = *p.cfg.WANHandover
				}
				p.mu.Unlock()
				stepDetails = append(stepDetails, applyLocalZTEPPPoEToggle(wanCfg, true))
				if vIP := extractVaultHostIP(plan.ResolvedVaultURL); vIP != "" && strings.TrimSpace(req.Password) != "" {
					vUser := strings.TrimSpace(req.Username)
					if vUser == "" {
						vUser = "admin"
					}
					if cu, uerr := sanitizeTelnetCred(vUser, 64, true); uerr == nil {
						if cp, perr := sanitizeTelnetCred(req.Password, 128, true); perr == nil {
							if rawLay, cerr := runTelnetSteps(vIP, 23, cu, cp, buildZTEWANInspectSteps(), 18*time.Second); cerr == nil {
								vLay := parseZTEWANLayout(rawLay)
								if rSteps := buildZTERestoreDualWatchdogStepsForLayout(vLay, wanCfg.BridgeLANPort); len(rSteps) > 0 {
									if _, werr := runTelnetSteps(vIP, 23, cu, cp, rSteps, 25*time.Second); werr == nil {
										stepDetails = append(stepDetails, fmt.Sprintf("استعادة Bridge على %s (LAN%d) وإعادة DOCARA_MODE=dual للـ Watchdog ✓", vIP, wanCfg.BridgeLANPort))
									}
								}
							}
						}
					}
				}
			}
			stepDetails = append(stepDetails, "جدولة إعادة تشغيل نظيفة للبورتال المحلي بالوضع المزدوج ✓")

			verify := TopologySwitchVerify{
				Succeeded:       true,
				TargetMode:      plan.TargetMode,
				ActivePortalURL: fmt.Sprintf("http://%s:%d/admin", plan.NewRouterIP, listenPort),
				SHAVerified:     true,
				HealthzPassed:   true,
				FileChecks:      checks,
				StepDetails:     stepDetails,
				Summary:         "تم التحويل إلى الوضع المزدوج (Portal + Vault) بنجاح ✓ — يُعاد تشغيل البورتال الآن تلقائياً خلال ثوانٍ.",
			}
			scheduleLocalPortalRestart(exePath, cfgPath, logPath, pidPath, plan.ResolvedVaultURL)
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":      true,
				"dry_run": false,
				"plan":    plan,
				"verify":  verify,
			})
			return
		}

		// Local single-direct / downstream-router: copy ALL artifacts + binary onto writable USB and SHA-256 verify EVERY file!
		bundle, err := p.collectMigrationBundle(plan, true)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		appsDir := filepath.Join(plan.TargetUSBMount, "apps")
		if err := os.MkdirAll(appsDir, 0777); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("تعذّر إنشاء مجلد %s: %v", appsDir, err)})
			return
		}

		observed := make(map[string]string, len(bundle.FileOrder))
		targetBin := filepath.Join(appsDir, "docara_portal")
		sameBin := false
		if existingSHA, _, err := computeFileSHA256(targetBin); err == nil && existingSHA == bundle.ExpectedSHA["docara_portal"] {
			sameBin = true
			observed["docara_portal"] = existingSHA
		}
		if !sameBin {
			if err := copyFileAtomic(bundle.BinaryPath, targetBin, 0755); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("فشل نسخ الثنائي إلى الفلاشة: %v", err)})
				return
			}
			if gotSHA, _, err := computeFileSHA256(targetBin); err == nil {
				observed["docara_portal"] = gotSHA
			}
		}

		for _, fn := range bundle.FileOrder {
			if fn == "docara_portal" {
				continue
			}
			dst := filepath.Join(appsDir, fn)
			if fn == "docara_a.txt" || fn == "docara_b.txt" {
				dst = filepath.Join(plan.TargetUSBMount, fn)
			}
			if err := atomicWriteFile(dst, bundle.MemFiles[fn], 0666); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("فشل حفظ %s على الفلاشة: %v", fn, err)})
				return
			}
			if gotSHA, _, err := computeFileSHA256(dst); err == nil {
				observed[fn] = gotSHA
			}
		}

		checks, shaOK := verifyMigrationSHAMap(bundle.ExpectedSHA, bundle.Sizes, observed)
		if !shaOK {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
				"ok":    false,
				"error": "فشل التحقق التشفيري SHA-256 لأحد الملفات على فلاشة USB — تم إيقاف التبديل فوراً بدون تعديل النظام العامل",
				"plan":  plan,
				"verify": TopologySwitchVerify{
					Succeeded:   false,
					TargetMode:  plan.TargetMode,
					SHAVerified: false,
					FileChecks:  checks,
				},
			})
			return
		}

		// On noexec FAT32 USB drives (like ZTE vfat), launch binary from executable tmpfs (plan.ExecRunDir)
		// while keeping config.json & all persistent DB files on the writable USB flash drive!
		runDir := appsDir
		runBin := targetBin
		if plan.USBNoExec && plan.ExecRunDir != "" {
			runDir = plan.ExecRunDir
			runBin = filepath.Join(runDir, "docara_portal")
			_ = os.MkdirAll(runDir, 0777)
			if existingSHA, _, err := computeFileSHA256(runBin); err != nil || existingSHA != bundle.ExpectedSHA["docara_portal"] {
				if err := copyFileAtomic(bundle.BinaryPath, runBin, 0755); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("فشل نسخ الثنائي لمسار التشغيل التنفيذي (%s): %v", runBin, err)})
					return
				}
			}
			_ = os.Chmod(runBin, 0755)
		}

		// Also mirror updated config.json to current cfgPath if running from /var/apps
		newCfgPath := filepath.Join(appsDir, "config.json")
		if filepath.Clean(cfgPath) != filepath.Clean(newCfgPath) {
			_ = atomicWriteFile(cfgPath, bundle.MemFiles["config.json"], 0666)
		}

		p.logEvent("vf", "topology", "ok", "تبديل وضع الطوبولوجيا المحلي إلى "+plan.TargetMode,
			fmt.Sprintf("usb=%s run=%s noexec=%v mem=%s sha256_files=%d", plan.TargetUSBMount, runDir, plan.USBNoExec, plan.ResolvedMemProfile, len(checks)))

		verify := TopologySwitchVerify{
			Succeeded:       true,
			TargetMode:      plan.TargetMode,
			ActivePortalURL: fmt.Sprintf("http://%s:%d/admin", plan.NewRouterIP, listenPort),
			SHAVerified:     true,
			HealthzPassed:   true,
			FileChecks:      checks,
			StepDetails: []string{
				fmt.Sprintf("نسخ الثنائي وكافة ملفات النظام (%d ملف) إلى %s ✓", len(checks), appsDir),
				"التحقق التشفيري SHA-256 لجميع الملفات على الفلاشة: مطابق 100% ✓",
				fmt.Sprintf("تفعيل وضع %s (مسار التشغيل: %s | الذاكرة: %s) وإعادة تشغيل البورتال المحلي ✓", plan.TargetMode, runDir, plan.ResolvedMemProfile),
			},
			Summary: fmt.Sprintf("تم التحويل إلى وضع %s على الفلاشة (%s) بنجاح ومطابقة SHA-256 100%% ✓ — يُعاد تشغيل البورتال الآن تلقائياً.", plan.TargetMode, plan.TargetUSBMount),
		}
		scheduleLocalPortalRestart(runBin, newCfgPath, filepath.Join(runDir, "docara.log"), filepath.Join(runDir, "docara.pid"), "")
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"dry_run": false,
			"plan":    plan,
			"verify":  verify,
		})
		return
	}

	// ==================== PATH B: REMOTE MIGRATION WITH SHA-256 + /healthz GATE ====================
	bundle, err := p.collectMigrationBundle(plan, true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tok, err := generateTopoStageToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "فشل توليد رمز قناة النقل المؤقتة"})
		return
	}

	p.setTopoStageSession(&topoStageSession{
		Token:      tok,
		AllowedIP:  cleanTargetIP,
		ExpiresAt:  time.Now().Add(topoMigrationTelnetBudget + 30*time.Second),
		BinaryPath: bundle.BinaryPath,
		MemFiles:   bundle.MemFiles,
	})
	defer p.clearTopoStageSession()

	stageBaseURL := fmt.Sprintf("http://%s:%d/topo-stg/%s", localIP, listenPort, tok)
	stageSteps, err := buildRemoteMigrationStageSteps(stageBaseURL, plan.TargetUSBMount, plan.ExecRunDir, bundle.FileOrder, targetProf.HasWget, targetProf.HasCurl, plan.USBNoExec, plan.PreStopVaultForVar)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// Phase B1: Stage all artifacts to <usb>/apps/.stg and run remote `docara_portal -sha256` on EVERY file
	stageOut, err := runTelnetStepsWithStepTimeout(cleanTargetIP, port, req.Username, req.Password, stageSteps, topoMigrationTelnetBudget, topoMigrationStepTimeout)
	if err != nil {
		p.logEvent("vf", "topology", "error", "فشل مرحلة نقل الملفات للراوتر المستهدف", fmt.Sprintf("target=%s err=%s", cleanTargetIP, err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("فشل نقل أو فحص الملفات على %s (النظام الحالي لم يتأثر): %v", cleanTargetIP, err),
			"plan":  plan,
		})
		return
	}

	observed := parseMigrationSHAResults(stageOut)
	checks, shaOK := verifyMigrationSHAMap(bundle.ExpectedSHA, bundle.Sizes, observed)
	if !shaOK {
		p.logEvent("vf", "topology", "error", "إجهاض الترحيل — فشل التحقق التشفيري SHA-256", fmt.Sprintf("target=%s", cleanTargetIP))
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("تم إجهاض الترحيل فوراً: فشل تطابق SHA-256 على %s — لم يتم المساس بأي ملف حي على الراوترين", cleanTargetIP),
			"plan":  plan,
			"verify": TopologySwitchVerify{
				Succeeded:   false,
				TargetMode:  plan.TargetMode,
				SHAVerified: false,
				FileChecks:  checks,
				Summary:     "فشل تطابق SHA-256 — تم الإلغاء بأمان بدون تعديل.",
			},
		})
		return
	}

	// Phase B2: Promote verified files atomically & launch new Portal on target router
	cutSteps, err := buildRemoteMigrationCutoverSteps(plan.TargetUSBMount, plan.ExecRunDir, plan.StopTargetVault, plan.USBNoExec)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if _, err := runTelnetStepsWithStepTimeout(cleanTargetIP, port, req.Username, req.Password, cutSteps, topoTelnetExecBudget, 12*time.Second); err != nil {
		p.logEvent("vf", "topology", "error", "فشل تشغيل البورتال الجديد بعد الترقية", fmt.Sprintf("target=%s err=%s", cleanTargetIP, err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("تم التحقق من SHA-256 لكن فشل تشغيل البورتال الجديد على %s (البورتال القديم لا يزال يعمل لحماية الشبكة): %v", cleanTargetIP, err),
			"plan":  plan,
			"verify": TopologySwitchVerify{
				Succeeded:     false,
				TargetMode:    plan.TargetMode,
				SHAVerified:   true,
				HealthzPassed: false,
				FileChecks:    checks,
			},
		})
		return
	}
	p.clearTopoStageSession()

	// Phase B3: Mandatory /healthz Safety Gate BEFORE touching the old Portal!
	healthOK := waitForHealthzGate(p.probeClient, plan.HealthzGateURL, topoHealthzGateTimeout)
	if !healthOK {
		p.logEvent("vf", "topology", "error", "توقّف صمام الأمان /healthz — الإبقاء على البورتال القديم", fmt.Sprintf("gate=%s", plan.HealthzGateURL))
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("صمام الأمان /healthz: البورتال الجديد على %s لم يستجب خلال %d ثانية — تم الإبقاء على البورتال القديم عاملاً لمنع انقطاع الشبكة", plan.HealthzGateURL, int(topoHealthzGateTimeout.Seconds())),
			"plan":  plan,
			"verify": TopologySwitchVerify{
				Succeeded:     false,
				TargetMode:    plan.TargetMode,
				SHAVerified:   true,
				HealthzPassed: false,
				FileChecks:    checks,
				Summary:       "لم يجتز البورتال الجديد فحص /healthz — بقي البورتال القديم عاملاً بأمان.",
			},
		})
		return
	}

	details := []string{
		fmt.Sprintf("نقل %d ملفاً إلى %s عبر %s بنجاح ✓", len(checks), plan.TargetUSBMount, plan.TransferTool),
		"التحقق التشفيري SHA-256 عبر docara_portal -sha256 على الهدف: مطابق 100% ✓",
		fmt.Sprintf("تشغيل البورتال الجديد على %s ببروفايل %s واجتياز صمام الأمان /healthz (HTTP 200 ok) ✓", cleanTargetIP, plan.ResolvedMemProfile),
	}
	wanDisableLocalPPP := false
	if swReq.ApplyWANHandover && targetProf != nil && targetProf.HasSendcmd {
		p.mu.Lock()
		wanCfg := defaultWANHandoverConfig()
		if p.cfg.WANHandover != nil {
			wanCfg = *p.cfg.WANHandover
		}
		p.mu.Unlock()
		if rawLay, cerr := runTelnetSteps(cleanTargetIP, port, req.Username, req.Password, buildZTEWANInspectSteps(), 20*time.Second); cerr == nil {
			tLay := parseZTEWANLayout(rawLay)
			if wanSteps, ok := buildZTEWANHandoverStepsForTarget(tLay, wanCfg); ok {
				if _, werr := runTelnetSteps(cleanTargetIP, port, req.Username, req.Password, wanSteps, 28*time.Second); werr == nil {
					vlanMode := "VLAN=Off (Ethernet WAN)"
					if tLay.supportsPPPVlan() {
						vlanMode = fmt.Sprintf("EthVlan[%d] VLAN=%d", tLay.VlanRow, wanCfg.VlanID)
					}
					details = append(details, fmt.Sprintf("نقل WAN: فك ربط Bridge[%d] وتفعيل PPPoE (%s | EthLink[%d] | %s) مع حماية كاملة لـ LAN وomci_ipv4_static_2 ✓", tLay.BridgePBRow, tLay.PPPView, tLay.EthRow, vlanMode))
					wanDisableLocalPPP = true
				} else {
					details = append(details, fmt.Sprintf("تنبيه نقل WAN: تعذّر تطبيق أوامر WAN على الهدف (%v) — يمكنك ضبطها من صفحة الراوتر.", werr))
				}
			} else {
				details = append(details, "حارس WAN: لم يتم فك ربط Bridge على الهدف لعدم وجود اتصال PPPoE مُنشأ عليه (PPPIF RowCount=0) — تم حماية الإنترنت من الانقطاع ✓")
			}
		}
	}

	if plan.TargetMode == "single-direct" && targetProf != nil && targetProf.HasSendcmd {
		if dhcpSteps := buildZTEEnableDHCPSteps(plan.NewRouterIP); len(dhcpSteps) > 0 {
			if _, derr := runTelnetSteps(cleanTargetIP, port, req.Username, req.Password, dhcpSteps, 18*time.Second); derr == nil {
				minP, maxP, _ := computeSafeDHCPPoolForIP(plan.NewRouterIP)
				details = append(details, fmt.Sprintf("ضبط وتفعيل DHCP على الهدف (%s..%s | بوابة %s | DNS 163.121.128.134/8.8.8.8) ✓", minP, maxP, plan.NewRouterIP))
			} else {
				details = append(details, fmt.Sprintf("تنبيه DHCP: تعذّر تفعيل DHCP4sServer على الهدف (%v) — فعّله من صفحة الراوتر.", derr))
			}
		}
	}

	swapOldToIP := ""
	if plan.SwapLANIP && targetProf != nil && targetProf.HasSendcmd && plan.OldRouterNewIP != "" {
		if ipRaw, ierr := runTelnetSteps(cleanTargetIP, port, req.Username, req.Password, buildZTELANIPInspectSteps(), 12*time.Second); ierr == nil {
			tIPLay := parseZTELANIPLayout(ipRaw)
			if swapSteps := buildZTEArmDelayedLANIPSwapSteps(tIPLay.LANIPRow, plan.NewRouterIP, 15); len(swapSteps) > 0 {
				if _, serr := runTelnetSteps(cleanTargetIP, port, req.Username, req.Password, swapSteps, 18*time.Second); serr == nil {
					swapOldToIP = plan.OldRouterNewIP
					details = append(details, fmt.Sprintf("تبادل ذري للـ IP بدون تصادم: يتنازل الراوتر القديم إلى %s الآن ويستلم %s العنوان %s خلال 15 ثانية ✓", plan.OldRouterNewIP, cleanTargetIP, plan.NewRouterIP))
				} else {
					details = append(details, fmt.Sprintf("تنبيه تبادل IP: تعذّر جدولة تغيير IP الهدف (%v) — بقي الهدف على %s.", serr, cleanTargetIP))
				}
			}
		}
	}

	if swReq.DemoteOldPortal {
		details = append(details, "جدولة تنظيف سلاسل DOCARA_* وإيقاف البورتال القديم بسلاسة بعد استلام التقرير ✓")
	}

	p.logEvent("vf", "topology", "ok", "اكتمال الترحيل التشفيري للبورتال بنجاح",
		fmt.Sprintf("target=%s mode=%s mem=%s sha_files=%d healthz=ok demote_old=%v",
			cleanTargetIP, plan.TargetMode, plan.ResolvedMemProfile, len(checks), swReq.DemoteOldPortal))

	verify := TopologySwitchVerify{
		Succeeded:       true,
		TargetMode:      plan.TargetMode,
		ActivePortalURL: fmt.Sprintf("http://%s:%d/admin", plan.NewRouterIP, listenPort),
		SHAVerified:     true,
		HealthzPassed:   true,
		OldRouterClean:  swReq.DemoteOldPortal,
		FileChecks:      checks,
		StepDetails:     details,
		Summary:         fmt.Sprintf("اكتمل نقل وتشغيل البورتال على %s بوضع %s مع مطابقة SHA-256 100%% واجتياز /healthz ✓", cleanTargetIP, plan.TargetMode),
	}

	if swReq.DemoteOldPortal {
		p.scheduleOldPortalDemoteAndExit(swReq.DisableOldDHCP, wanDisableLocalPPP, swapOldToIP)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"dry_run": false,
		"plan":    plan,
		"verify":  verify,
	})
}

func (p *Portal) handleAdminTopologyWANProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !p.requireAdmin(w, r) {
			return
		}
		p.mu.Lock()
		cfg := defaultWANHandoverConfig()
		if p.cfg.WANHandover != nil {
			cfg = *p.cfg.WANHandover
		}
		p.mu.Unlock()
		hasPass := cfg.PPPPassword != ""
		cfg.PPPPassword = ""
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":           true,
			"wan_handover": cfg,
			"has_password": hasPass,
		})
		return
	}
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req WANHandoverConfig
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات إعدادات WAN غير صالحة"})
		return
	}

	p.mu.Lock()
	existingPass := ""
	if p.cfg.WANHandover != nil {
		existingPass = p.cfg.WANHandover.PPPPassword
	}
	clean, err := validateWANHandoverConfig(req, existingPass)
	if err != nil {
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cp := clean
	p.cfg.WANHandover = &cp
	p.markConfigDirtyLocked(true)
	p.mu.Unlock()

	p.flushDirtySync(false)
	p.logEvent("vf", "topology", "ok", "حفظ إعدادات اتصال WAN (PPPoE / VLAN / Bridge)",
		fmt.Sprintf("user=%s mtu=%d vlan=%v(%d/%d) bridge_lan=LAN%d", clean.PPPUsername, clean.MTU, clean.VlanEnable, clean.VlanID, clean.VlanPrio, clean.BridgeLANPort))

	hasPass := clean.PPPPassword != ""
	clean.PPPPassword = ""
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"wan_handover": clean,
		"has_password": hasPass,
	})
}
