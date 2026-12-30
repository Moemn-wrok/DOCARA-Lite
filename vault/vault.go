// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	vaultVersion       = "v7.8.0-public"
	defaultMountPoint  = "/mnt/usb1_1_1"
	defaultMountOpts   = "rw,nosuid,nodev,noexec,noatime,nodiratime,fmask=0111,dmask=0000,allow_utime=0022,codepage=936,iocharset=utf8,shortname=mixed,errors=remount-ro"
	maxUploadBytes     = 32 << 20 // 32 MB
	maxTFTPConcurrent  = 4
	maxTFTPPerMinIP    = 12
	usbHealGateTimeout = 10 * time.Second
	usbIOBeginTimeout  = 2 * time.Second
)

type usbIOGate struct {
	mu       sync.Mutex
	cond     *sync.Cond
	activeIO int
	healing  bool
}

func (g *usbIOGate) initLocked() {
	if g.cond == nil {
		g.cond = sync.NewCond(&g.mu)
	}
}

func (g *usbIOGate) beginUSBIO(wait time.Duration) bool {
	if wait <= 0 {
		wait = usbIOBeginTimeout
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	if g.healing {
		deadline := time.Now().Add(wait)
		timer := time.AfterFunc(wait, func() {
			g.mu.Lock()
			g.initLocked()
			g.cond.Broadcast()
			g.mu.Unlock()
		})
		defer timer.Stop()
		for g.healing && time.Now().Before(deadline) {
			g.cond.Wait()
		}
		if g.healing {
			return false
		}
	}
	g.activeIO++
	return true
}

func (g *usbIOGate) endUSBIO() {
	g.mu.Lock()
	g.initLocked()
	if g.activeIO > 0 {
		g.activeIO--
	}
	if g.activeIO == 0 {
		g.cond.Broadcast()
	}
	g.mu.Unlock()
}

func (g *usbIOGate) acquireHealGate(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = usbHealGateTimeout
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	deadline := time.Now().Add(timeout)
	timer := time.AfterFunc(timeout, func() {
		g.mu.Lock()
		g.initLocked()
		g.cond.Broadcast()
		g.mu.Unlock()
	})
	defer timer.Stop()

	for g.healing && time.Now().Before(deadline) {
		g.cond.Wait()
	}
	if g.healing {
		return errors.New("usb busy: heal already in progress")
	}
	g.healing = true
	for g.activeIO > 0 && time.Now().Before(deadline) {
		g.cond.Wait()
	}
	if g.activeIO > 0 {
		g.healing = false
		g.cond.Broadcast()
		return errors.New("usb busy: active transfer in progress")
	}
	return nil
}

func (g *usbIOGate) releaseHealGate() {
	g.mu.Lock()
	g.initLocked()
	g.healing = false
	g.cond.Broadcast()
	g.mu.Unlock()
}

func hasOpenFDLinkOnMount(fdDir, mnt string, readlink func(string) (string, error)) bool {
	cleanMnt := filepath.Clean(strings.TrimSpace(mnt))
	if cleanMnt == "" || cleanMnt == "." || cleanMnt == string(filepath.Separator) {
		return false
	}
	prefix := cleanMnt + string(filepath.Separator)
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		target, rerr := readlink(filepath.Join(fdDir, e.Name()))
		if rerr != nil {
			continue
		}
		target = strings.TrimSuffix(target, " (deleted)")
		if target == cleanMnt || strings.HasPrefix(target, prefix) {
			return true
		}
	}
	return false
}

func selfHasOpenFDOnMount(mnt string) bool {
	return hasOpenFDLinkOnMount("/proc/self/fd", mnt, os.Readlink)
}

type USBStatus struct {
	Version  string `json:"version,omitempty"`
	Author   string `json:"author,omitempty"`
	License  string `json:"license,omitempty"`
	Dev      string `json:"dev"`
	Mnt      string `json:"mnt"`
	OK       bool   `json:"ok"`
	Opts     string `json:"opts"`
	ReadOnly bool   `json:"read_only"`
	Error    string `json:"error,omitempty"`
}

type Vault struct {
	mu        sync.RWMutex
	ioGate    usbIOGate
	httpPort  int
	tftpPort  int
	authToken string
	fsckBin   string
	subDir    string
	lanIface  string
	lastHeal  time.Time
	dhcp      *DHCPServer
	ctrl      *RouterController
}

func (v *Vault) beginUSBIO() bool {
	return v.ioGate.beginUSBIO(usbIOBeginTimeout)
}

func (v *Vault) endUSBIO() {
	v.ioGate.endUSBIO()
}

func (v *Vault) acquireHealGate(timeout time.Duration) error {
	return v.ioGate.acquireHealGate(timeout)
}

func (v *Vault) releaseHealGate() {
	v.ioGate.releaseHealGate()
}

func main() {
	// Keep Go heap tight on 96MB F670L router
	debug.SetGCPercent(25)
	debug.SetMemoryLimit(24 << 20)

	httpPort := flag.Int("http", 9090, "HTTP listen port")
	tftpPort := flag.Int("tftp", 0, "TFTP UDP listen port (0 to disable; opt-in e.g. -tftp 69)")
	tokenFlag := flag.String("token", os.Getenv("VAULT_TOKEN"), "Optional shared secret token for X-Vault-Token HTTP authentication")
	requireToken := flag.Bool("require-token", false, "Refuse to start if VAULT_TOKEN / -token is empty")
	fsckBin := flag.String("fsck", "/userconfig/fsck.fat", "Path to fsck.fat binary")
	subDir := flag.String("dir", "apps", "Subdirectory inside USB mount")
	lanIface := flag.String("iface", "br0", "LAN bridge interface for DHCP and Layer-2 ARP probe")
	dhcpFlag := flag.Bool("dhcp", false, "Force-enable Auto-Static DHCP server on boot")
	showVer := flag.Bool("version", false, "Print version and license information")
	flag.Parse()

	if *showVer {
		fmt.Printf("DOCARA-Vault %s\nCopyright (c) 2026 Dr. Ahmed Reda Abdella\nLicense: GNU GPLv3 (https://github.com/DrAhmedReda/DOCARA-Lite)\n", vaultVersion)
		return
	}

	authToken := strings.TrimSpace(*tokenFlag)
	if authToken == "" {
		if *requireToken {
			log.Fatalf("SECURITY ERROR: -require-token is enabled but VAULT_TOKEN / -token is empty")
		}
		log.Printf("SECURITY WARNING: VAULT_TOKEN / -token is empty! Vault HTTP API (:%d) is UNAUTHENTICATED on the LAN — any client on br0 can read secrets or execute root OTA/router commands. Set VAULT_TOKEN in /userconfig/docara.env and config.json (and pass -require-token once configured).", *httpPort)
	}

	v := &Vault{
		httpPort:  *httpPort,
		tftpPort:  *tftpPort,
		authToken: authToken,
		fsckBin:   *fsckBin,
		subDir:    *subDir,
		lanIface:  *lanIface,
	}

	// Ensure USB is mounted RW and repaired BEFORE opening :9090 or reading state/leases
	st := v.ensureUSBHealthyOnBoot()

	v.dhcp = NewDHCPServer(v, *lanIface, *dhcpFlag)
	v.dhcp.LoadAndMaybeStart()

	v.ctrl = NewRouterController(v, *lanIface)
	v.ctrl.LoadAuth()

	if *tftpPort > 0 {
		go v.serveTFTP(*tftpPort)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", v.handleHealth)
	mux.HandleFunc("/file", v.handleFile)
	mux.HandleFunc("/state", v.handleState)
	mux.HandleFunc("/heal", v.handleHeal)
	mux.HandleFunc("/list", v.handleList)
	mux.HandleFunc("/probe", v.handleProbe)
	mux.HandleFunc("/ping", v.handlePing)
	mux.HandleFunc("/time/sync", v.handleTimeSync)

	// Auto-Static DHCP API
	mux.HandleFunc("/dhcp", v.dhcp.handleGet)
	mux.HandleFunc("/dhcp/config", v.dhcp.handleConfig)
	mux.HandleFunc("/dhcp/lease", v.dhcp.handleLease)

	// Dual-Router Backend Controller API (v7.0)
	mux.HandleFunc("/router/auth", v.ctrl.handleAuth)
	mux.HandleFunc("/router/psk_cache", v.ctrl.handlePSKCache)
	mux.HandleFunc("/router/ssid_cache", v.ctrl.handleSSIDCache)
	mux.HandleFunc("/router/status", v.ctrl.handleStatus)
	mux.HandleFunc("/router/apply", v.ctrl.handleApply)
	mux.HandleFunc("/router/db", v.ctrl.handleDBTable)
	mux.HandleFunc("/router/wifi_clients", v.ctrl.handleWiFiClients)
	mux.HandleFunc("/router/backup", v.ctrl.handleBackup)
	mux.HandleFunc("/router/backup/upload", v.ctrl.handleBackupUpload)
	mux.HandleFunc("/router/backups", v.ctrl.handleBackupsList)
	mux.HandleFunc("/router/backup/file", v.ctrl.handleBackupDownload)
	mux.HandleFunc("/router/pon_voip", v.ctrl.handlePONVoIP)
	mux.HandleFunc("/router/leds", v.ctrl.handleLEDs)
	mux.HandleFunc("/router/creds", v.ctrl.handleCreds)
	mux.HandleFunc("/router/test_vf", v.ctrl.handleTestVF)
	mux.HandleFunc("/router/reboot", v.ctrl.handleReboot)
	mux.HandleFunc("/router/wan_cache", v.ctrl.handleWANCache)
	mux.HandleFunc("/router/iface_cfg", v.ctrl.handleIfaceCfg)
	mux.HandleFunc("/router/iface_profile", v.ctrl.handleIfaceProfile)
	mux.HandleFunc("/router/seq_macs", v.ctrl.handleSeqMACs)

	// OTA System Upgrade & Rollback API (v7.1 — Zero-RAM Streaming)
	mux.HandleFunc("/ota/status", v.handleOTAStatus)
	mux.HandleFunc("/ota/upload", v.handleOTAUpload)
	mux.HandleFunc("/ota/clear", v.handleOTAClear)
	mux.HandleFunc("/ota/apply", v.handleOTAApply)
	mux.HandleFunc("/ota/rollback", v.handleOTARollback)

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", *httpPort),
		Handler:           v.withAuth(mux),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	authState := "disabled"
	if v.authToken != "" {
		authState = "enabled"
	}
	log.Printf("DOCARA-Vault %s started (HTTP :%d | TFTP :%d | Auth=%s | DHCP=%v | USB: %s | OK=%v)",
		vaultVersion, *httpPort, *tftpPort, authState, v.dhcp.IsRunning(), st.Mnt, st.OK)
	go v.ctrl.applySavedWEProfilesOnBoot()
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("HTTP server failed: %v", err)
	}
}

func (v *Vault) ensureUSBHealthyOnBoot() USBStatus {
	v.mu.RLock()
	st := detectUSB()
	v.mu.RUnlock()
	if st.OK && !st.ReadOnly && st.Mnt != "" {
		return st
	}
	log.Printf("Boot USB check: mounted=%q ro=%v err=%q -> running auto-heal before opening HTTP...",
		st.Mnt, st.ReadOnly, st.Error)
	if err := v.acquireHealGate(usbHealGateTimeout); err != nil {
		log.Printf("Boot USB auto-heal skipped: %v", err)
		return st
	}
	defer v.releaseHealGate()
	v.mu.Lock()
	healed, err := v.healUSBLocked(true)
	v.mu.Unlock()
	if err != nil {
		log.Printf("Boot USB auto-heal warning: %v", err)
		return healed
	}
	return healed
}

func isReadOnlyOpts(opts string) bool {
	for _, part := range strings.Split(opts, ",") {
		if strings.TrimSpace(part) == "ro" {
			return true
		}
	}
	return false
}

func findAllMountsForDev(dev string) []string {
	var mnts []string
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return mnts
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == dev {
			mnts = append(mnts, f[1])
		}
	}
	return mnts
}

func detectUSB() USBStatus {
	raw, err := os.ReadFile("/proc/mounts")
	if err == nil {
		var best *USBStatus
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			dev, mnt, fstype, opts := fields[0], fields[1], fields[2], fields[3]
			if strings.HasPrefix(mnt, "/mnt/usb") && (fstype == "vfat" || fstype == "fat" || fstype == "msdos") {
				ro := isReadOnlyOpts(opts)
				cand := USBStatus{
					Dev:      dev,
					Mnt:      mnt,
					OK:       !ro,
					Opts:     opts,
					ReadOnly: ro,
				}
				if best == nil || mnt == defaultMountPoint || (!ro && best.ReadOnly) {
					c := cand
					best = &c
				}
			}
		}
		if best != nil {
			return *best
		}
	}

	for _, cand := range []string{"/dev/sda1", "/dev/sdb1", "/dev/sdc1"} {
		if _, statErr := os.Stat(cand); statErr == nil {
			return USBStatus{
				Dev:      cand,
				Mnt:      "",
				OK:       false,
				ReadOnly: true,
				Error:    "usb device detected but not mounted",
			}
		}
	}

	return USBStatus{
		OK:       false,
		ReadOnly: true,
		Error:    "no usb storage detected",
	}
}

func sanitizeName(name string) (string, error) {
	name = strings.TrimPrefix(strings.TrimSpace(name), "/")
	if name == "" {
		return "", errors.New("empty filename")
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, `/\";`) {
		return "", errors.New("invalid filename")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("invalid filename")
		}
	}
	base := filepath.Base(name)
	if base == "." || base == ".." || base == "/" {
		return "", errors.New("invalid filename")
	}
	return base, nil
}

func isProtectedExecutableName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "docara_portal", "docara_vault", "watchdog.sh", "fsck.fat":
		return true
	}
	return strings.HasSuffix(low, ".sh") || strings.HasSuffix(low, ".prev")
}

func isAllowedTFTPName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "docara_a.txt" || low == "docara_b.txt"
}

func (v *Vault) readFileRaw(name string) ([]byte, error) {
	return v.readSubFileRaw("", name)
}

func (v *Vault) readSubFileRaw(subFolder, name string) ([]byte, error) {
	clean, err := sanitizeName(name)
	if err != nil {
		return nil, err
	}
	if subFolder != "" {
		subFolder, err = sanitizeName(subFolder)
		if err != nil {
			return nil, err
		}
	}
	v.mu.RLock()
	defer v.mu.RUnlock()

	st := detectUSB()
	if st.Mnt == "" {
		return nil, errors.New("usb not mounted")
	}
	dir := filepath.Join(st.Mnt, v.subDir)
	if subFolder != "" {
		dir = filepath.Join(dir, subFolder)
	}
	return os.ReadFile(filepath.Join(dir, clean))
}

func (v *Vault) healUSBLocked(force bool) (USBStatus, error) {
	if !force && time.Since(v.lastHeal) < 10*time.Second {
		st := detectUSB()
		if st.OK {
			return st, nil
		}
		return st, errors.New("heal cooldown active")
	}
	v.lastHeal = time.Now()

	st := detectUSB()
	if st.Dev == "" {
		_ = exec.Command("insmod", "/kmodule/usb-storage.ko").Run()
		time.Sleep(2 * time.Second)
		st = detectUSB()
	}
	if st.Dev == "" {
		return st, errors.New("no usb block device found to heal")
	}

	allMnts := findAllMountsForDev(st.Dev)
	if len(allMnts) == 0 && st.Mnt != "" {
		allMnts = []string{st.Mnt}
	}
	log.Printf("Healing USB %s (mounts=%v)...", st.Dev, allMnts)
	for _, m := range allMnts {
		if selfHasOpenFDOnMount(m) {
			log.Printf("Skipping fuser -km on %s: docara_vault still has an open fd on mount", m)
			return detectUSB(), fmt.Errorf("usb busy: docara_vault has open file descriptor on %s", m)
		}
	}
	for _, m := range allMnts {
		_ = exec.Command("fuser", "-km", m).Run()
	}
	time.Sleep(400 * time.Millisecond)
	for _, m := range allMnts {
		if err := exec.Command("umount", m).Run(); err != nil {
			_ = exec.Command("umount", "-l", m).Run()
		}
	}
	time.Sleep(500 * time.Millisecond)

	if v.fsckBin != "" {
		if _, err := os.Stat(v.fsckBin); err == nil {
			out, fsckErr := exec.Command(v.fsckBin, "-a", "-w", st.Dev).CombinedOutput()
			log.Printf("fsck.fat output (err=%v): %s", fsckErr, strings.TrimSpace(string(out)))
		} else {
			log.Printf("fsck.fat not found at %s, skipping filesystem repair", v.fsckBin)
		}
	}

	mnt := defaultMountPoint
	_ = os.MkdirAll(mnt, 0777)
	out, mountErr := exec.Command("mount", "-t", "vfat", "-o", defaultMountOpts, st.Dev, mnt).CombinedOutput()
	if mountErr != nil {
		log.Printf("remount failed: %v (%s)", mountErr, strings.TrimSpace(string(out)))
		return detectUSB(), fmt.Errorf("remount failed: %v", mountErr)
	}

	stAfter := detectUSB()
	log.Printf("USB heal completed: ok=%v ro=%v mnt=%s", stAfter.OK, stAfter.ReadOnly, stAfter.Mnt)
	if !stAfter.OK {
		return stAfter, errors.New("usb still read-only after heal")
	}
	return stAfter, nil
}

func (v *Vault) writeAtomicSubLocked(subFolder, name string, data []byte) error {
	st := detectUSB()
	if st.Mnt == "" || st.ReadOnly {
		return errors.New("usb not mounted or read-only")
	}
	dir := filepath.Join(st.Mnt, v.subDir)
	if subFolder != "" {
		dir = filepath.Join(dir, subFolder)
	}
	if err := os.MkdirAll(dir, 0777); err != nil {
		return err
	}
	target := filepath.Join(dir, name)
	tmp := target + ".tmp"

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, target)
}

func (v *Vault) writeSubFileWithHeal(subFolder, name string, data []byte) error {
	clean, err := sanitizeName(name)
	if err != nil {
		return err
	}
	if subFolder != "" {
		subFolder, err = sanitizeName(subFolder)
		if err != nil {
			return err
		}
	}

	v.mu.Lock()
	err = v.writeAtomicSubLocked(subFolder, clean, data)
	v.mu.Unlock()
	if err == nil {
		return nil
	}

	log.Printf("Write failed for %s/%s (%v) - attempting USB auto-heal", subFolder, clean, err)
	if gateErr := v.acquireHealGate(usbHealGateTimeout); gateErr != nil {
		return fmt.Errorf("write failed (%v); heal skipped (%v)", err, gateErr)
	}
	defer v.releaseHealGate()
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, healErr := v.healUSBLocked(false); healErr != nil {
		return fmt.Errorf("write failed (%v); heal failed (%v)", err, healErr)
	}
	return v.writeAtomicSubLocked(subFolder, clean, data)
}

func (v *Vault) writeFileWithHeal(name string, data []byte) error {
	return v.writeSubFileWithHeal("", name, data)
}

func (v *Vault) writeStreamFileWithHeal(subFolder, name string, src io.Reader, maxBytes int64) (int64, error) {
	clean, err := sanitizeName(name)
	if err != nil {
		return 0, err
	}
	if subFolder != "" {
		subFolder, err = sanitizeName(subFolder)
		if err != nil {
			return 0, err
		}
	}

	v.mu.RLock()
	st := detectUSB()
	v.mu.RUnlock()
	if st.Mnt == "" || st.ReadOnly {
		if gateErr := v.acquireHealGate(usbHealGateTimeout); gateErr != nil {
			return 0, fmt.Errorf("usb busy (%v)", gateErr)
		}
		v.mu.Lock()
		healed, healErr := v.healUSBLocked(false)
		v.mu.Unlock()
		v.releaseHealGate()
		if healErr != nil {
			return 0, fmt.Errorf("usb not writable (%v)", healErr)
		}
		st = healed
	}

	if !v.beginUSBIO() {
		return 0, errors.New("usb busy: repair in progress")
	}
	defer v.endUSBIO()

	v.mu.Lock()
	st = detectUSB()
	if st.Mnt == "" || st.ReadOnly {
		v.mu.Unlock()
		return 0, errors.New("usb not mounted or read-only")
	}
	dir := filepath.Join(st.Mnt, v.subDir)
	if subFolder != "" {
		dir = filepath.Join(dir, subFolder)
	}
	if err := os.MkdirAll(dir, 0777); err != nil {
		v.mu.Unlock()
		return 0, err
	}
	v.mu.Unlock()

	target := filepath.Join(dir, clean)
	tmp := fmt.Sprintf("%s.stream.%d.tmp", target, time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, 32*1024)
	n, copyErr := io.CopyBuffer(f, io.LimitReader(src, maxBytes+1), buf)
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		if copyErr != nil {
			return 0, copyErr
		}
		if syncErr != nil {
			return 0, syncErr
		}
		return 0, closeErr
	}
	if n > maxBytes {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("file exceeds max limit (%d bytes)", maxBytes)
	}

	v.mu.Lock()
	err = os.Rename(tmp, target)
	v.mu.Unlock()
	if err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return n, nil
}

func writeJSON(w http.ResponseWriter, code int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func (v *Vault) hasValidToken(r *http.Request) bool {
	if v.authToken == "" {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-Vault-Token"))
	return subtle.ConstantTimeCompare([]byte(got), []byte(v.authToken)) == 1
}

func (v *Vault) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v.authToken == "" || r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		if !v.hasValidToken(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (v *Vault) handleHealth(w http.ResponseWriter, r *http.Request) {
	v.mu.RLock()
	st := detectUSB()
	v.mu.RUnlock()
	code := http.StatusOK
	if !st.OK {
		code = http.StatusServiceUnavailable
	}
	// When auth token is configured, unauthenticated /health returns only minimal status
	if v.authToken != "" && !v.hasValidToken(r) {
		writeJSON(w, code, map[string]interface{}{"ok": st.OK})
		return
	}
	st.Version = vaultVersion
	st.Author = "Dr. Ahmed Reda Abdella"
	st.License = "GPL-3.0"
	writeJSON(w, code, st)
}

func (v *Vault) handleHeal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := v.acquireHealGate(usbHealGateTimeout); err != nil {
		st := detectUSB()
		st.Error = err.Error()
		writeJSON(w, http.StatusConflict, st)
		return
	}
	defer v.releaseHealGate()
	v.mu.Lock()
	st, err := v.healUSBLocked(true)
	v.mu.Unlock()
	if err != nil {
		st.Error = err.Error()
		writeJSON(w, http.StatusInternalServerError, st)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (v *Vault) handleList(w http.ResponseWriter, r *http.Request) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	st := detectUSB()
	if st.Mnt == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "usb not mounted"})
		return
	}
	dir := filepath.Join(st.Mnt, v.subDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	files := make([]map[string]interface{}, 0, len(entries))
	for _, e := range entries {
		info, infoErr := e.Info()
		if infoErr != nil || e.IsDir() {
			continue
		}
		files = append(files, map[string]interface{}{
			"name":     e.Name(),
			"size":     info.Size(),
			"mod_time": info.ModTime().Unix(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "dir": dir, "files": files})
}

func (v *Vault) handleFile(w http.ResponseWriter, r *http.Request) {
	name, err := sanitizeName(r.URL.Query().Get("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if !v.beginUSBIO() {
			http.Error(w, "usb busy: repair in progress", http.StatusServiceUnavailable)
			return
		}
		defer v.endUSBIO()

		v.mu.RLock()
		st := detectUSB()
		if st.Mnt == "" {
			v.mu.RUnlock()
			http.Error(w, "usb not mounted", http.StatusServiceUnavailable)
			return
		}
		fullPath := filepath.Join(st.Mnt, v.subDir, name)
		f, openErr := os.Open(fullPath)
		if openErr != nil {
			v.mu.RUnlock()
			if os.IsNotExist(openErr) {
				http.Error(w, "file not found", http.StatusNotFound)
			} else {
				http.Error(w, openErr.Error(), http.StatusInternalServerError)
			}
			return
		}
		info, statErr := f.Stat()
		v.mu.RUnlock()
		defer f.Close()

		if statErr != nil {
			http.Error(w, statErr.Error(), http.StatusInternalServerError)
			return
		}
		if info.IsDir() {
			http.Error(w, "invalid filename", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		_, _ = io.Copy(w, f)

	case http.MethodPost, http.MethodPut:
		if isProtectedExecutableName(name) {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"ok":    false,
				"error": "direct upload of executables/scripts via /file is blocked; use /ota/upload",
			})
			return
		}
		n, streamErr := v.writeStreamFileWithHeal("", name, r.Body, maxUploadBytes)
		if streamErr != nil {
			http.Error(w, streamErr.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "name": name, "size": n})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func extractStateVersion(data []byte) (int64, bool) {
	var meta struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return 0, false
	}
	return meta.Version, true
}

func (v *Vault) handleState(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		v.mu.RLock()
		defer v.mu.RUnlock()

		st := detectUSB()
		if st.Mnt == "" {
			http.Error(w, "usb not mounted", http.StatusServiceUnavailable)
			return
		}
		dir := filepath.Join(st.Mnt, v.subDir)
		type candidate struct {
			slot string
			data []byte
			ver  int64
			mod  time.Time
		}
		var best *candidate
		for _, item := range []struct {
			slot string
			file string
		}{
			{"A", "state_A.json"},
			{"B", "state_B.json"},
		} {
			p := filepath.Join(dir, item.file)
			info, statErr := os.Stat(p)
			if statErr != nil || info.Size() == 0 {
				continue
			}
			b, readErr := os.ReadFile(p)
			if readErr != nil || !json.Valid(b) {
				continue
			}
			ver, ok := extractStateVersion(b)
			if !ok {
				continue
			}
			if best == nil || ver > best.ver || (ver == best.ver && info.ModTime().After(best.mod)) {
				best = &candidate{slot: item.slot, data: b, ver: ver, mod: info.ModTime()}
			}
		}

		if best == nil {
			http.Error(w, "no valid state found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-State-Slot", best.slot)
		_, _ = w.Write(best.data)

	case http.MethodPost, http.MethodPut:
		data, readErr := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if readErr != nil {
			http.Error(w, readErr.Error(), http.StatusBadRequest)
			return
		}
		if !json.Valid(data) {
			http.Error(w, "invalid json payload", http.StatusBadRequest)
			return
		}

		pickStateTarget := func() (string, string) {
			st := detectUSB()
			targetFile := "state_A.json"
			targetSlot := "A"
			if st.Mnt != "" {
				dir := filepath.Join(st.Mnt, v.subDir)
				readVer := func(fn string) (int64, bool) {
					b, err := os.ReadFile(filepath.Join(dir, fn))
					if err != nil || len(b) == 0 || !json.Valid(b) {
						return -1, false
					}
					return extractStateVersion(b)
				}
				verA, okA := readVer("state_A.json")
				verB, okB := readVer("state_B.json")
				if okA && (!okB || verA >= verB) {
					targetFile = "state_B.json"
					targetSlot = "B"
				}
			}
			return targetFile, targetSlot
		}

		v.mu.Lock()
		targetFile, targetSlot := pickStateTarget()
		err := v.writeAtomicSubLocked("", targetFile, data)
		v.mu.Unlock()
		if err != nil {
			log.Printf("Write failed for /%s (%v) - attempting USB auto-heal", targetFile, err)
			if gateErr := v.acquireHealGate(usbHealGateTimeout); gateErr != nil {
				http.Error(w, fmt.Sprintf("write failed (%v); heal skipped (%v)", err, gateErr), http.StatusConflict)
				return
			}
			v.mu.Lock()
			if _, healErr := v.healUSBLocked(false); healErr != nil {
				v.mu.Unlock()
				v.releaseHealGate()
				http.Error(w, fmt.Sprintf("write failed (%v); heal failed (%v)", err, healErr), http.StatusInternalServerError)
				return
			}
			targetFile, targetSlot = pickStateTarget()
			err = v.writeAtomicSubLocked("", targetFile, data)
			v.mu.Unlock()
			v.releaseHealGate()
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "slot": targetSlot, "size": len(data)})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- Root ICMP Ping & Cairo Time Sync Endpoints ---

func parsePingFloatMs(out string) (float64, bool) {
	idx := strings.Index(out, "time=")
	if idx < 0 {
		return 0, false
	}
	rest := out[idx+5:]
	end := strings.IndexAny(rest, " \t\r\n")
	if end > 0 {
		rest = rest[:end]
	}
	rest = strings.TrimSuffix(rest, "ms")
	ms, err := strconv.ParseFloat(rest, 64)
	if err != nil || ms < 0 {
		return 0, false
	}
	return ms, true
}

func calcMedianFloat(vals []float64) float64 {
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	n := len(cp)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2.0
}

func (v *Vault) handlePing(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("host"))
	if target == "" || net.ParseIP(target).To4() == nil {
		target = "8.8.8.8"
	}
	samples := 4
	if sRaw := strings.TrimSpace(r.URL.Query().Get("samples")); sRaw != "" {
		if sv, err := strconv.Atoi(sRaw); err == nil && sv >= 1 && sv <= 5 {
			samples = sv
		}
	}

	var icmpVals []float64
	for i := 0; i < samples; i++ {
		if i > 0 {
			time.Sleep(60 * time.Millisecond)
		}
		out, err := exec.Command("ping", "-c", "1", "-W", "1", target).CombinedOutput()
		if err == nil {
			if ms, ok := parsePingFloatMs(string(out)); ok {
				icmpVals = append(icmpVals, ms)
			}
		}
	}
	if len(icmpVals) > 0 {
		sort.Float64s(icmpVals)
		med := calcMedianFloat(icmpVals)
		msInt := int(math.Round(med))
		if msInt < 1 {
			msInt = 1
		}
		lossPct := ((samples - len(icmpVals)) * 100) / samples
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":            true,
			"ms":            msInt,
			"exact_ms":      math.Round(med*10) / 10,
			"min_ms":        math.Round(icmpVals[0]*10) / 10,
			"max_ms":        math.Round(icmpVals[len(icmpVals)-1]*10) / 10,
			"loss_pct":      lossPct,
			"samples_ok":    len(icmpVals),
			"samples_total": samples,
			"method":        "icmp",
		})
		return
	}

	var tcpVals []float64
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(60 * time.Millisecond)
		}
		start := time.Now()
		c, derr := net.DialTimeout("tcp4", "1.1.1.1:443", 1500*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			tcpVals = append(tcpVals, float64(time.Since(start).Microseconds())/1000.0)
		}
	}
	if len(tcpVals) > 0 {
		med := calcMedianFloat(tcpVals)
		msInt := int(math.Round(med))
		if msInt < 1 {
			msInt = 1
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":         true,
			"ms":         msInt,
			"exact_ms":   math.Round(med*10) / 10,
			"samples_ok": len(tcpVals),
			"method":     "tcp",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": false, "ms": -1, "error": "timeout"})
}

func (v *Vault) handleTimeSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Time string `json:"time"` // "YYYY-MM-DD HH:MM:SS" (Cairo local time)
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid json"})
		return
	}
	ts := strings.TrimSpace(req.Time)
	parsed, err := time.Parse("2006-01-02 15:04:05", ts)
	if err != nil || parsed.Year() < 2024 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid time format"})
		return
	}
	out, err := exec.Command("date", "-s", parsed.Format("2006-01-02 15:04:05")).CombinedOutput()
	if err != nil {
		alt := parsed.Format("010215042006.05")
		out2, err2 := exec.Command("date", "-s", alt).CombinedOutput()
		if err2 != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
				"ok": false, "error": fmt.Sprintf("date -s failed: %v (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2))),
			})
			return
		}
	}
	log.Printf("WE system clock synced to Cairo time: %s", ts)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "now": time.Now().Format("2006-01-02 15:04:05")})
}

// --- Root Layer-2 ARP Reachability Probe for Vodafone Portal (uid=500) ---

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return *(*uint16)(unsafe.Pointer(&b[0]))
}

func probeARPRoot(ipStr, expectedMAC, lanIface string) (bool, error) {
	targetIP := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if targetIP == nil {
		return false, errors.New("invalid target IP")
	}
	if lanIface == "" {
		lanIface = "br0"
	}
	ifi, err := net.InterfaceByName(lanIface)
	if err != nil {
		return false, err
	}
	if len(ifi.HardwareAddr) != 6 {
		return false, fmt.Errorf("interface %s has invalid MAC", lanIface)
	}

	var srcIP net.IP
	if addrs, aerr := ifi.Addrs(); aerr == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if v4 := ipn.IP.To4(); v4 != nil {
					srcIP = v4
					break
				}
			}
		}
	}
	if srcIP == nil {
		return false, fmt.Errorf("no IPv4 on %s", lanIface)
	}

	var expMAC net.HardwareAddr
	if m := strings.TrimSpace(expectedMAC); m != "" {
		if parsed, perr := net.ParseMAC(m); perr == nil && len(parsed) == 6 {
			expMAC = parsed
		}
	}

	proto := htons(syscall.ETH_P_ARP)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(proto))
	if err != nil {
		return false, err
	}
	defer func() { _ = syscall.Close(fd) }()

	bindAddr := &syscall.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  ifi.Index,
	}
	if err := syscall.Bind(fd, bindAddr); err != nil {
		return false, err
	}

	tv := syscall.Timeval{Sec: 0, Usec: 200000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	bcastMAC := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	dstTargets := [][]byte{bcastMAC}
	if len(expMAC) == 6 {
		dstTargets = [][]byte{expMAC, bcastMAC}
	}

	var pkt [42]byte
	copy(pkt[6:12], ifi.HardwareAddr)
	pkt[12], pkt[13] = 0x08, 0x06
	pkt[14], pkt[15] = 0x00, 0x01
	pkt[16], pkt[17] = 0x08, 0x00
	pkt[18] = 6
	pkt[19] = 4
	pkt[20], pkt[21] = 0x00, 0x01
	copy(pkt[22:28], ifi.HardwareAddr)
	copy(pkt[28:32], srcIP)
	copy(pkt[38:42], targetIP)

	buf := make([]byte, 128)
	for _, dstMAC := range dstTargets {
		copy(pkt[0:6], dstMAC)
		dstLL := &syscall.SockaddrLinklayer{
			Protocol: proto,
			Ifindex:  ifi.Index,
			Halen:    6,
		}
		for i := 0; i < 6; i++ {
			dstLL.Addr[i] = dstMAC[i]
		}
		if err := syscall.Sendto(fd, pkt[:], 0, dstLL); err != nil {
			return false, err
		}

		deadline := time.Now().Add(550 * time.Millisecond)
		for time.Now().Before(deadline) {
			n, _, rerr := syscall.Recvfrom(fd, buf, 0)
			if rerr != nil {
				if rerr == syscall.EINTR || rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK {
					continue
				}
				break
			}
			if n >= 42 && buf[12] == 0x08 && buf[13] == 0x06 && buf[20] == 0x00 && buf[21] == 0x02 {
				if bytes.Equal(buf[28:32], targetIP) {
					if len(expMAC) == 6 {
						if bytes.Equal(buf[22:28], expMAC) {
							return true, nil
						}
					} else {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}

func (v *Vault) handleProbe(w http.ResponseWriter, r *http.Request) {
	ipStr := strings.TrimSpace(r.URL.Query().Get("ip"))
	macStr := strings.TrimSpace(r.URL.Query().Get("mac"))
	if net.ParseIP(ipStr).To4() == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "alive": false, "error": "invalid ip"})
		return
	}
	alive, err := probeARPRoot(ipStr, macStr, v.lanIface)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "alive": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "alive": alive})
}

// --- Minimal Read-Only RFC 1350 TFTP Server (Opt-In Fallback) ---

type tftpRateLimiter struct {
	mu      sync.Mutex
	history map[string][]time.Time
}

func (rl *tftpRateLimiter) allow(ip string) bool {
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	ts := rl.history[ip]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxTFTPPerMinIP {
		rl.history[ip] = kept
		return false
	}
	if len(kept) == 0 && len(rl.history) >= 128 {
		for k, list := range rl.history {
			if len(list) == 0 || list[len(list)-1].Before(cutoff) {
				delete(rl.history, k)
			}
		}
		if len(rl.history) >= 256 {
			return false
		}
	}
	rl.history[ip] = append(kept, now)
	return true
}

func (v *Vault) serveTFTP(port int) {
	addr := &net.UDPAddr{Port: port}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		log.Printf("TFTP listen :%d failed: %v", port, err)
		return
	}
	defer conn.Close()

	sem := make(chan struct{}, maxTFTPConcurrent)
	rl := &tftpRateLimiter{history: make(map[string][]time.Time)}
	buf := make([]byte, 1024)
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil || n < 4 {
			if err != nil {
				time.Sleep(50 * time.Millisecond)
			}
			continue
		}
		op := binary.BigEndian.Uint16(buf[0:2])
		if op != 1 {
			continue
		}
		end := bytes.IndexByte(buf[2:n], 0)
		if end <= 0 {
			continue
		}
		reqName := string(buf[2 : 2+end])
		if !rl.allow(clientAddr.IP.String()) {
			continue
		}
		select {
		case sem <- struct{}{}:
			go func(ca *net.UDPAddr, rn string) {
				defer func() { <-sem }()
				v.handleTFTPRead(ca, rn)
			}(clientAddr, reqName)
		default:
			sendTFTPError(conn, clientAddr, 0, "server busy")
		}
	}
}

func sendTFTPError(conn *net.UDPConn, addr *net.UDPAddr, code uint16, msg string) {
	pkt := make([]byte, 4+len(msg)+1)
	binary.BigEndian.PutUint16(pkt[0:2], 5)
	binary.BigEndian.PutUint16(pkt[2:4], code)
	copy(pkt[4:], msg)
	_, _ = conn.WriteToUDP(pkt, addr)
}

func (v *Vault) handleTFTPRead(clientAddr *net.UDPAddr, reqName string) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	name, err := sanitizeName(reqName)
	if err != nil {
		sendTFTPError(conn, clientAddr, 2, "invalid filename")
		return
	}
	if !isAllowedTFTPName(name) {
		sendTFTPError(conn, clientAddr, 2, "access denied")
		return
	}

	if !v.beginUSBIO() {
		sendTFTPError(conn, clientAddr, 0, "usb busy")
		return
	}
	defer v.endUSBIO()

	v.mu.RLock()
	st := detectUSB()
	if st.Mnt == "" {
		v.mu.RUnlock()
		sendTFTPError(conn, clientAddr, 1, "usb not mounted")
		return
	}
	f, err := os.Open(filepath.Join(st.Mnt, v.subDir, name))
	v.mu.RUnlock()
	if err != nil {
		sendTFTPError(conn, clientAddr, 1, "file not found")
		return
	}
	defer f.Close()

	block := uint16(1)
	chunk := make([]byte, 512)
	ackBuf := make([]byte, 64)

	for {
		n, rerr := io.ReadFull(f, chunk)
		if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
			sendTFTPError(conn, clientAddr, 0, "read error")
			return
		}

		pkt := make([]byte, 4+n)
		binary.BigEndian.PutUint16(pkt[0:2], 3)
		binary.BigEndian.PutUint16(pkt[2:4], block)
		copy(pkt[4:], chunk[:n])

		acked := false
		for retry := 0; retry < 5; retry++ {
			_, _ = conn.WriteToUDP(pkt, clientAddr)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			an, _, aerr := conn.ReadFromUDP(ackBuf)
			if aerr == nil && an >= 4 &&
				binary.BigEndian.Uint16(ackBuf[0:2]) == 4 &&
				binary.BigEndian.Uint16(ackBuf[2:4]) == block {
				acked = true
				break
			}
		}
		if !acked || n < 512 {
			return
		}
		block++
	}
}
