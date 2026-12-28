// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	otaStageSubDir  = "ota_stage"
	otaBackupSubDir = "ota_backup"
	otaLogPath      = "/tmp/ota_last.log"
	otaScriptPath   = "/tmp/docara_ota_apply.sh"
	watchdogBinPath = "/userconfig/watchdog.sh"

	otaMinBinaryBytes   = 1 << 20   // 1 MB
	otaMaxBinaryBytes   = 32 << 20  // 32 MB
	otaMinWatchdogBytes = 200       // 200 B
	otaMaxWatchdogBytes = 256 << 10 // 256 KB
)

// Built dynamically at runtime so docara_vault binary never embeds the contiguous portal marker
var (
	markerPortalOnly = append([]byte("/admin/api"), []byte("/overview")...)
	markerVaultOnly  = append([]byte("Auto-Static DHCP "), []byte("server listening on")...)
)

type otaFileMeta struct {
	Exists  bool   `json:"exists"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
	SHA256  string `json:"sha256,omitempty"`
}

type shaCacheEntry struct {
	size    int64
	modTime int64
	hash    string
}

var (
	otaShaMu    sync.Mutex
	otaShaCache = make(map[string]shaCacheEntry)
	otaApplyMu  sync.Mutex
)

func otaTargetFilename(target string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "portal":
		return "docara_portal", true
	case "vault":
		return "docara_vault", true
	case "watchdog":
		return "watchdog.sh", true
	default:
		return "", false
	}
}

func computeFileSHA256Cached(path string) (otaFileMeta, error) {
	info, err := os.Stat(path)
	if err != nil {
		return otaFileMeta{Exists: false, Name: filepath.Base(path)}, err
	}
	if info.IsDir() {
		return otaFileMeta{Exists: false, Name: filepath.Base(path)}, errors.New("is directory")
	}
	modUnix := info.ModTime().Unix()
	meta := otaFileMeta{
		Exists:  true,
		Name:    filepath.Base(path),
		Size:    info.Size(),
		ModTime: modUnix,
	}

	otaShaMu.Lock()
	if c, ok := otaShaCache[path]; ok && c.size == info.Size() && c.modTime == modUnix {
		meta.SHA256 = c.hash
		otaShaMu.Unlock()
		return meta, nil
	}
	otaShaMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return meta, err
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, 32*1024)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return meta, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	meta.SHA256 = sum

	otaShaMu.Lock()
	otaShaCache[path] = shaCacheEntry{size: info.Size(), modTime: modUnix, hash: sum}
	otaShaMu.Unlock()
	return meta, nil
}

func scanBinaryMarkers(path string) (hasPortal, hasVault bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, false, err
	}
	defer f.Close()

	const chunkSize = 64 * 1024
	const overlap = 128
	buf := make([]byte, overlap+chunkSize)
	carry := 0

	for {
		n, rerr := f.Read(buf[carry : carry+chunkSize])
		if n > 0 {
			window := buf[:carry+n]
			if !hasPortal && bytes.Contains(window, markerPortalOnly) {
				hasPortal = true
			}
			if !hasVault && bytes.Contains(window, markerVaultOnly) {
				hasVault = true
			}
			if hasPortal && hasVault {
				return true, true, nil
			}
			if len(window) > overlap {
				copy(buf[:overlap], window[len(window)-overlap:])
				carry = overlap
			} else {
				copy(buf[:len(window)], window)
				carry = len(window)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return hasPortal, hasVault, rerr
		}
	}
	return hasPortal, hasVault, nil
}

func expectedELFSpec(goarch string) (wantClass, wantData byte, wantMachine uint16, label string, ok bool) {
	switch goarch {
	case "arm":
		return 1, 1, 40, "ARM (32-bit LE)", true
	case "arm64":
		return 2, 1, 183, "ARM64 (64-bit LE)", true
	case "mips":
		return 1, 2, 8, "MIPS (32-bit BE)", true
	case "mipsle":
		return 1, 1, 8, "MIPSLE (32-bit LE)", true
	default:
		return 0, 0, 0, goarch, false
	}
}

func validateELFForArch(path, target string, size int64) error {
	wantClass, wantData, wantMachine, archLabel, ok := expectedELFSpec(runtime.GOARCH)
	if !ok {
		return fmt.Errorf("معمارية التشغيل الحالية (%s) غير مدعومة في فحص OTA", runtime.GOARCH)
	}
	if size < otaMinBinaryBytes {
		return fmt.Errorf("حجم الملف صغير جداً (%d بايت) — لا يمكن أن يكون بايناري DOCARA صالح", size)
	}
	if size > otaMaxBinaryBytes {
		return errors.New("حجم الملف يتجاوز الحد الأقصى المسموح (32 MB)")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	var hdr [20]byte
	_, rerr := io.ReadFull(f, hdr[:])
	_ = f.Close()
	if rerr != nil {
		return errors.New("فشل قراءة ترويسة الملف")
	}

	if hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return errors.New("الملف ليس برنامج Linux ELF صالح — تأكد من البناء بـ GOOS=linux (وليس ملف Windows .exe)")
	}
	if hdr[4] != wantClass {
		return fmt.Errorf("فئة ELF غير متوافقة (EI_CLASS=%d) — المطلوب %s", hdr[4], archLabel)
	}
	if hdr[5] != wantData {
		return fmt.Errorf("ترتيب البايتات (Endianness=%d) غير متوافق مع معمارية %s", hdr[5], archLabel)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if wantData == 2 {
		bo = binary.BigEndian
	}
	eType := bo.Uint16(hdr[16:18])
	eMachine := bo.Uint16(hdr[18:20])
	if eType != 2 && eType != 3 {
		return fmt.Errorf("نوع ملف ELF غير تنفيذي (e_type=%d)", eType)
	}
	if eMachine != wantMachine {
		return fmt.Errorf("معمارية المعالج غير متوافقة (e_machine=%d) — المطلوب %s (e_machine=%d)", eMachine, archLabel, wantMachine)
	}

	hasPortal, hasVault, err := scanBinaryMarkers(path)
	if err != nil {
		return fmt.Errorf("فشل فحص هوية الملف: %v", err)
	}
	if target == "portal" {
		if hasVault && !hasPortal {
			return errors.New("تنبيه أمان: هذا الملف هو docara_vault وليس docara_portal! ارفعه في خانة الـ Vault")
		}
		if !hasPortal {
			return errors.New("فشل التحقق من هوية docara_portal — الملف لا يحتوي على توقيع بورتال DOCARA-Lite")
		}
	} else if target == "vault" {
		if hasPortal && !hasVault {
			return errors.New("تنبيه أمان: هذا الملف هو docara_portal وليس docara_vault! ارفعه في خانة البورتال")
		}
		if !hasVault {
			return errors.New("فشل التحقق من هوية docara_vault — الملف لا يحتوي على توقيع خزنة DOCARA-Vault")
		}
	}
	return nil
}

func validateAndNormalizeWatchdog(path string) (int64, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, "", err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))

	if len(raw) < otaMinWatchdogBytes {
		return 0, "", errors.New("ملف watchdog.sh قصير جداً أو فارغ")
	}
	if len(raw) > otaMaxWatchdogBytes {
		return 0, "", errors.New("ملف watchdog.sh أكبر من الحد المسموح (256 KB)")
	}
	txt := string(raw)
	firstLine := txt
	if nl := strings.IndexByte(txt, '\n'); nl >= 0 {
		firstLine = txt[:nl]
	}
	firstLine = strings.TrimSpace(firstLine)
	if !strings.HasPrefix(firstLine, "#!/bin/sh") && !strings.HasPrefix(firstLine, "#!/bin/ash") {
		return 0, "", errors.New("ملف watchdog.sh يجب أن يبدأ بـ #!/bin/sh")
	}
	if !strings.Contains(txt, "docara_vault") || !strings.Contains(txt, "docara_portal") {
		return 0, "", errors.New("فشل التحقق: الملف لا يحتوي على أوامر تشغيل docara_vault و docara_portal")
	}
	if err := os.WriteFile(path, raw, 0666); err != nil {
		return 0, "", err
	}
	out, synErr := exec.Command("/bin/sh", "-n", path).CombinedOutput()
	if synErr != nil {
		return 0, "", fmt.Errorf("خطأ برمجي (Syntax Error) في watchdog.sh: %s", strings.TrimSpace(string(out)))
	}
	sum := sha256.Sum256(raw)
	return int64(len(raw)), hex.EncodeToString(sum[:]), nil
}

func copyFileStream(dstPath, srcPath string, perm os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	_ = os.MkdirAll(filepath.Dir(dstPath), 0777)
	tmp := dstPath + ".tmp"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	if _, err := io.CopyBuffer(dst, src, buf); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dstPath)
}

func (v *Vault) getUSBAppsDir(healIfNeeded bool) (string, USBStatus, error) {
	v.mu.RLock()
	st := detectUSB()
	subDir := v.subDir
	v.mu.RUnlock()
	if st.Mnt != "" && !st.ReadOnly {
		return filepath.Join(st.Mnt, subDir), st, nil
	}
	if !healIfNeeded {
		return "", st, errors.New("الفلاشة غير متصلة أو للقراءة فقط")
	}
	if gateErr := v.acquireHealGate(usbHealGateTimeout); gateErr != nil {
		return "", st, fmt.Errorf("الفلاشة مشغولة حالياً: %v", gateErr)
	}
	defer v.releaseHealGate()
	v.mu.Lock()
	healed, err := v.healUSBLocked(false)
	subDir = v.subDir
	v.mu.Unlock()
	if err != nil || healed.Mnt == "" || healed.ReadOnly {
		return "", healed, fmt.Errorf("الفلاشة غير جاهزة للكتابة: %v", err)
	}
	return filepath.Join(healed.Mnt, subDir), healed, nil
}

func (v *Vault) handleOTAStatus(w http.ResponseWriter, r *http.Request) {
	v.mu.RLock()
	st := detectUSB()
	subDir := v.subDir
	v.mu.RUnlock()

	appsDir := ""
	if st.Mnt != "" {
		appsDir = filepath.Join(st.Mnt, subDir)
	}
	readMeta := func(path string) otaFileMeta {
		if path == "" {
			return otaFileMeta{Exists: false}
		}
		m, _ := computeFileSHA256Cached(path)
		return m
	}

	cur := map[string]otaFileMeta{
		"portal":   {Exists: false, Name: "docara_portal"},
		"vault":    {Exists: false, Name: "docara_vault"},
		"watchdog": readMeta(watchdogBinPath),
	}
	staged := map[string]otaFileMeta{
		"portal":   {Exists: false, Name: "docara_portal"},
		"vault":    {Exists: false, Name: "docara_vault"},
		"watchdog": {Exists: false, Name: "watchdog.sh"},
	}
	backups := map[string]otaFileMeta{
		"portal":   {Exists: false, Name: "docara_portal.prev"},
		"vault":    {Exists: false, Name: "docara_vault.prev"},
		"watchdog": {Exists: false, Name: "watchdog.sh.prev"},
	}

	if appsDir != "" && v.beginUSBIO() {
		defer v.endUSBIO()
		cur["portal"] = readMeta(filepath.Join(appsDir, "docara_portal"))
		cur["vault"] = readMeta(filepath.Join(appsDir, "docara_vault"))

		stageDir := filepath.Join(appsDir, otaStageSubDir)
		staged["portal"] = readMeta(filepath.Join(stageDir, "docara_portal"))
		staged["vault"] = readMeta(filepath.Join(stageDir, "docara_vault"))
		staged["watchdog"] = readMeta(filepath.Join(stageDir, "watchdog.sh"))

		bakDir := filepath.Join(appsDir, otaBackupSubDir)
		backups["portal"] = readMeta(filepath.Join(bakDir, "docara_portal.prev"))
		backups["vault"] = readMeta(filepath.Join(bakDir, "docara_vault.prev"))
		backups["watchdog"] = readMeta(filepath.Join(bakDir, "watchdog.sh.prev"))
	}

	lastLog := ""
	if b, err := os.ReadFile(otaLogPath); err == nil {
		if len(b) > 8192 {
			b = b[len(b)-8192:]
		}
		lastLog = strings.TrimSpace(string(b))
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"vault_version": vaultVersion,
		"usb_ok":        st.OK && !st.ReadOnly,
		"usb_mnt":       st.Mnt,
		"current":       cur,
		"staged":        staged,
		"backups":       backups,
		"last_log":      lastLog,
	})
}

func (v *Vault) handleOTAUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	fname, ok := otaTargetFilename(target)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "هدف تحديث غير معروف (portal | vault | watchdog)"})
		return
	}

	maxLimit := int64(otaMaxBinaryBytes)
	if target == "watchdog" {
		maxLimit = otaMaxWatchdogBytes
	}

	_, _, err := v.getUSBAppsDir(true)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	if !v.beginUSBIO() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "الفلاشة مشغولة حالياً بعملية إصلاح"})
		return
	}
	defer v.endUSBIO()

	v.mu.RLock()
	stNow := detectUSB()
	subDir := v.subDir
	v.mu.RUnlock()
	if stNow.Mnt == "" || stNow.ReadOnly {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "الفلاشة غير متصلة أو للقراءة فقط"})
		return
	}
	appsDir := filepath.Join(stNow.Mnt, subDir)

	stageDir := filepath.Join(appsDir, otaStageSubDir)
	if err := os.MkdirAll(stageDir, 0777); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "تعذر إنشاء مجلد التجهيز المؤقت: " + err.Error()})
		return
	}

	tmpPath := filepath.Join(stageDir, fname+".uploading")
	finalPath := filepath.Join(stageDir, fname)

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "تعذر فتح ملف التجهيز على الفلاشة: " + err.Error()})
		return
	}

	hasher := sha256.New()
	mw := io.MultiWriter(f, hasher)
	buf := make([]byte, 32*1024)
	written, copyErr := io.CopyBuffer(mw, io.LimitReader(r.Body, maxLimit+1), buf)
	syncErr := f.Sync()
	closeErr := f.Close()

	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("فشل كتابة الملف على الفلاشة: %v / %v / %v", copyErr, syncErr, closeErr),
		})
		return
	}
	if written > maxLimit {
		_ = os.Remove(tmpPath)
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "حجم الملف أكبر من الحد الأقصى المسموح"})
		return
	}

	shaHex := hex.EncodeToString(hasher.Sum(nil))
	if target == "watchdog" {
		normSize, normSha, valErr := validateAndNormalizeWatchdog(tmpPath)
		if valErr != nil {
			_ = os.Remove(tmpPath)
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": valErr.Error()})
			return
		}
		written = normSize
		shaHex = normSha
	} else {
		if valErr := validateELFForArch(tmpPath, target, written); valErr != nil {
			_ = os.Remove(tmpPath)
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": valErr.Error()})
			return
		}
	}

	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "فشل تثبيت الملف في مجلد التجهيز: " + err.Error()})
		return
	}

	otaShaMu.Lock()
	delete(otaShaCache, finalPath)
	otaShaMu.Unlock()

	checkLabel := strings.ToUpper(runtime.GOARCH)
	if target == "watchdog" {
		checkLabel = "Syntax"
	}
	log.Printf("OTA staged & verified: target=%s file=%s size=%d sha256=%s", target, fname, written, shaHex[:12])
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"target":  target,
		"name":    fname,
		"size":    written,
		"sha256":  shaHex,
		"message": fmt.Sprintf("تم رفع وفحص %s بنجاح (%0.2f MB • %s ✓)", fname, float64(written)/(1024*1024), checkLabel),
	})
}

func (v *Vault) handleOTAClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}

	appsDir, _, err := v.getUSBAppsDir(false)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	stageDir := filepath.Join(appsDir, otaStageSubDir)

	targets := []string{"portal", "vault", "watchdog"}
	if req.Target != "" && req.Target != "all" {
		if _, ok := otaTargetFilename(req.Target); ok {
			targets = []string{strings.ToLower(strings.TrimSpace(req.Target))}
		}
	}
	for _, t := range targets {
		if fn, ok := otaTargetFilename(t); ok {
			p := filepath.Join(stageDir, fn)
			_ = os.Remove(p)
			_ = os.Remove(p + ".uploading")
			otaShaMu.Lock()
			delete(otaShaCache, p)
			otaShaMu.Unlock()
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": "تم مسح الملفات المجهّزة بنجاح"})
}

func (v *Vault) launchDetachedOTAScript(appsDir string, doPortal, doVault, doWatchdog, isRollback bool) (*exec.Cmd, error) {
	b2i := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	fsckPath := v.fsckBin
	if strings.TrimSpace(fsckPath) == "" {
		fsckPath = "/userconfig/fsck.fat"
	}
	httpPort := v.httpPort
	if httpPort <= 0 {
		httpPort = 9090
	}
	tftpPort := v.tftpPort
	fallbackTokenLine := ""
	if v.authToken != "" && !hasControlNewline(v.authToken) {
		fallbackTokenLine = fmt.Sprintf(`[ -z "$VAULT_TOKEN" ] && VAULT_TOKEN=%s`, shellQuote(v.authToken))
	}

	script := fmt.Sprintf(`#!/bin/sh
trap "" HUP TERM INT
LOG="%s"
USB_APPS=%s
STAGE="$USB_APPS/%s"
BACKUP="$USB_APPS/%s"
DO_PORTAL=%s
DO_VAULT=%s
DO_WATCHDOG=%s
IS_ROLLBACK=%s
FSCK_BIN=%s
CURL="/tmp/wdcurl"
[ -x "$CURL" ] || CURL="/bin/curl"
VF_IP="10.0.0.1"
VF_PORT="8080"
VAULT_TOKEN=""
[ -r /userconfig/docara.env ] && . /userconfig/docara.env
[ -r /userconfig/vf_creds.env ] && . /userconfig/vf_creds.env
%s
HTTP_PORT=%d
TFTP_PORT=%d

log() { echo "$(date '+%%Y-%%m-%%d %%H:%%M:%%S'): $1" >> "$LOG"; }

echo "=== DOCARA OTA $(date '+%%Y-%%m-%%d %%H:%%M:%%S') (portal=$DO_PORTAL vault=$DO_VAULT wd=$DO_WATCHDOG rollback=$IS_ROLLBACK) ===" > "$LOG"
log "Waiting 1s for Vault HTTP response to finish..."
sleep 1

mkdir -p "$BACKUP"

# 1. Stop watchdog.sh FIRST (while old Portal is still alive) to prevent any race condition
for p in $(ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|docara_ota_apply\.sh)$/){skip=1;break}if($i~/(^|\/)watchdog\.sh$/){hit=1;break}}if(!skip&&hit)print $1}'); do
  kill "$p" 2>/dev/null
done
sleep 1
for p in $(ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|docara_ota_apply\.sh)$/){skip=1;break}if($i~/(^|\/)watchdog\.sh$/){hit=1;break}}if(!skip&&hit)print $1}'); do
  kill -9 "$p" 2>/dev/null
done
log "Stopped watchdog.sh cleanly"

# 2. Swap docara_portal on USB
if [ "$DO_PORTAL" = "1" ] && [ -f "$STAGE/docara_portal" ]; then
  if [ "$IS_ROLLBACK" != "1" ] && [ -f "$USB_APPS/docara_portal" ]; then
    cp "$USB_APPS/docara_portal" "$BACKUP/docara_portal.prev" && log "Backed up docara_portal.prev"
  fi
  mv "$STAGE/docara_portal" "$USB_APPS/docara_portal" && log "Installed docara_portal on USB"
fi

# 3. Swap /userconfig/watchdog.sh
if [ "$DO_WATCHDOG" = "1" ] && [ -f "$STAGE/watchdog.sh" ]; then
  if [ "$IS_ROLLBACK" != "1" ] && [ -f /userconfig/watchdog.sh ]; then
    cp /userconfig/watchdog.sh "$BACKUP/watchdog.sh.prev" && log "Backed up watchdog.sh.prev"
  fi
  if cp "$STAGE/watchdog.sh" /userconfig/watchdog.sh.new && chmod +x /userconfig/watchdog.sh.new && mv /userconfig/watchdog.sh.new /userconfig/watchdog.sh; then
    rm -f "$STAGE/watchdog.sh"
    log "Installed /userconfig/watchdog.sh"
  else
    log "ERROR: failed installing /userconfig/watchdog.sh"
  fi
fi

# 4. Swap & restart docara_vault with Health Check + Auto-Rollback
if [ "$DO_VAULT" = "1" ] && [ -f "$STAGE/docara_vault" ]; then
  if [ "$IS_ROLLBACK" != "1" ] && [ -f "$USB_APPS/docara_vault" ]; then
    cp "$USB_APPS/docara_vault" "$BACKUP/docara_vault.prev" && log "Backed up docara_vault.prev"
  fi
  mv "$STAGE/docara_vault" "$USB_APPS/docara_vault" && log "Installed docara_vault on USB"
  for p in $(ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|sh|ash|docara_ota_apply\.sh)$/){skip=1;break}if($i~/(^|\/)docara_vault$/){hit=1;break}}if(!skip&&hit)print $1}'); do
    kill "$p" 2>/dev/null
  done
  sleep 2
  for p in $(ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|sh|ash|docara_ota_apply\.sh)$/){skip=1;break}if($i~/(^|\/)docara_vault$/){hit=1;break}}if(!skip&&hit)print $1}'); do
    kill -9 "$p" 2>/dev/null
  done
  cp "$USB_APPS/docara_vault" /var/docara_vault && chmod +x /var/docara_vault
  if [ -n "$VAULT_TOKEN" ]; then
    VAULT_TOKEN="$VAULT_TOKEN" /var/docara_vault -http "$HTTP_PORT" -tftp "$TFTP_PORT" -fsck "$FSCK_BIN" </dev/null >/tmp/vault.log 2>&1 &
  else
    /var/docara_vault -http "$HTTP_PORT" -tftp "$TFTP_PORT" -fsck "$FSCK_BIN" </dev/null >/tmp/vault.log 2>&1 &
  fi
  log "Started docara_vault — running health check..."
  V_OK=0
  i=0
  while [ $i -lt 10 ]; do
    sleep 1
    if "$CURL" -fsS --connect-timeout 2 -m 3 "http://127.0.0.1:${HTTP_PORT}/health" >/dev/null 2>&1; then
      V_OK=1
      break
    fi
    i=$((i+1))
  done
  if [ "$V_OK" = "1" ]; then
    log "docara_vault health check PASSED"
  else
    log "ERROR: new docara_vault failed health check!"
    if [ "$IS_ROLLBACK" != "1" ] && [ -f "$BACKUP/docara_vault.prev" ]; then
      log "AUTO-ROLLBACK: restoring docara_vault.prev..."
      for p in $(ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|sh|ash|docara_ota_apply\.sh)$/){skip=1;break}if($i~/(^|\/)docara_vault$/){hit=1;break}}if(!skip&&hit)print $1}'); do kill -9 "$p" 2>/dev/null; done
      cp "$BACKUP/docara_vault.prev" "$USB_APPS/docara_vault"
      cp "$USB_APPS/docara_vault" /var/docara_vault && chmod +x /var/docara_vault
      if [ -n "$VAULT_TOKEN" ]; then
        VAULT_TOKEN="$VAULT_TOKEN" /var/docara_vault -http "$HTTP_PORT" -tftp "$TFTP_PORT" -fsck "$FSCK_BIN" </dev/null >/tmp/vault.log 2>&1 &
      else
        /var/docara_vault -http "$HTTP_PORT" -tftp "$TFTP_PORT" -fsck "$FSCK_BIN" </dev/null >/tmp/vault.log 2>&1 &
      fi
      log "AUTO-ROLLBACK: docara_vault.prev restored and started"
    fi
  fi
fi

sync

# 5. If portal is restarting, wait until old portal exits so watchdog boots the new one immediately
if [ "$DO_PORTAL" = "1" ]; then
  w=0
  while [ $w -lt 10 ]; do
    if ! "$CURL" -s --connect-timeout 1 -m 2 "http://${VF_IP}:${VF_PORT}/api/version" >/dev/null 2>&1; then
      break
    fi
    sleep 1
    w=$((w+1))
  done
  log "Old docara_portal stopped (wait=${w}s)"
fi

# 6. Restart watchdog.sh (pulls & boots new docara_portal on Vodafone)
/bin/sh /userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &
log "Restarted /userconfig/watchdog.sh"

# 7. Verify docara_portal comes back online (Auto-Rollback if broken)
if [ "$DO_PORTAL" = "1" ] && [ "$IS_ROLLBACK" != "1" ]; then
  log "Waiting for new docara_portal on ${VF_IP}:${VF_PORT}..."
  P_OK=0
  j=0
  while [ $j -lt 55 ]; do
    sleep 2
    if "$CURL" -s --connect-timeout 2 -m 3 "http://${VF_IP}:${VF_PORT}/" >/dev/null 2>&1; then
      P_OK=1
      break
    fi
    j=$((j+1))
  done
  if [ "$P_OK" = "1" ]; then
    log "docara_portal online PASSED — OTA COMPLETE!"
  else
    log "ERROR: new docara_portal did not come online within 110s!"
    if [ -f "$BACKUP/docara_portal.prev" ]; then
      log "AUTO-ROLLBACK: restoring docara_portal.prev for watchdog..."
      cp "$BACKUP/docara_portal.prev" "$USB_APPS/docara_portal"
      sync
      log "AUTO-ROLLBACK: docara_portal.prev restored"
    fi
  fi
else
  log "OTA COMPLETE!"
fi
`, otaLogPath, shellQuote(appsDir), otaStageSubDir, otaBackupSubDir,
		b2i(doPortal), b2i(doVault), b2i(doWatchdog), b2i(isRollback),
		shellQuote(fsckPath), fallbackTokenLine, httpPort, tftpPort)

	if err := os.WriteFile(otaScriptPath, []byte(script), 0700); err != nil {
		return nil, fmt.Errorf("تعذر إنشاء سكريبت التحديث: %v", err)
	}
	cmd := exec.Command("/bin/sh", otaScriptPath)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("تعذر تشغيل سكريبت التحديث المعزول: %v", err)
	}
	log.Printf("Launched detached OTA updater PID=%d (portal=%v vault=%v watchdog=%v rollback=%v)",
		cmd.Process.Pid, doPortal, doVault, doWatchdog, isRollback)
	return cmd, nil
}

func unlockOTAAfterCmd(cmd *exec.Cmd) {
	var once sync.Once
	unlock := func() { once.Do(func() { otaApplyMu.Unlock() }) }
	if cmd == nil {
		unlock()
		return
	}
	go func() {
		_ = cmd.Wait()
		unlock()
	}()
	// Fallback safety unlock so a hung shell child cannot deadlock OTA permanently
	go func() {
		time.Sleep(150 * time.Second)
		unlock()
	}()
}

func (v *Vault) handleOTAApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !otaApplyMu.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]interface{}{"ok": false, "error": "توجد عملية تحديث جارية بالفعل — انتظر بضع ثوانٍ"})
		return
	}
	var launchedCmd *exec.Cmd
	defer func() { unlockOTAAfterCmd(launchedCmd) }()

	var req struct {
		Targets []string `json:"targets"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}

	appsDir, _, err := v.getUSBAppsDir(true)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	if !v.beginUSBIO() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "الفلاشة مشغولة حالياً بعملية إصلاح"})
		return
	}
	defer v.endUSBIO()
	stageDir := filepath.Join(appsDir, otaStageSubDir)

	want := map[string]bool{}
	if len(req.Targets) == 0 {
		for _, t := range []string{"portal", "vault", "watchdog"} {
			fn, _ := otaTargetFilename(t)
			if st, serr := os.Stat(filepath.Join(stageDir, fn)); serr == nil && !st.IsDir() && st.Size() > 0 {
				want[t] = true
			}
		}
	} else {
		for _, t := range req.Targets {
			tl := strings.ToLower(strings.TrimSpace(t))
			if fn, ok := otaTargetFilename(tl); ok {
				if st, serr := os.Stat(filepath.Join(stageDir, fn)); serr == nil && !st.IsDir() && st.Size() > 0 {
					want[tl] = true
				} else {
					writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "الملف المطلوب غير مرفوع في مجلد التجهيز: " + fn})
					return
				}
			}
		}
	}

	if !want["portal"] && !want["vault"] && !want["watchdog"] {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "لا توجد ملفات مرفوعة جاهزة للتحديث"})
		return
	}

	if want["portal"] {
		p := filepath.Join(stageDir, "docara_portal")
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "ملف docara_portal المجهّز غير موجود"})
			return
		}
		if err := validateELFForArch(p, "portal", st.Size()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}
	if want["vault"] {
		p := filepath.Join(stageDir, "docara_vault")
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "ملف docara_vault المجهّز غير موجود"})
			return
		}
		if err := validateELFForArch(p, "vault", st.Size()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}
	if want["watchdog"] {
		p := filepath.Join(stageDir, "watchdog.sh")
		if _, _, err := validateAndNormalizeWatchdog(p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}

	cmd, err := v.launchDetachedOTAScript(appsDir, want["portal"], want["vault"], want["watchdog"], false)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	launchedCmd = cmd

	var applying []string
	for _, t := range []string{"portal", "vault", "watchdog"} {
		if want[t] {
			applying = append(applying, t)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":               true,
		"applying":         applying,
		"restart_portal":   want["portal"],
		"restart_vault":    want["vault"],
		"restart_watchdog": true,
		"message":          "بدأ التحديث الآن — سيتم تبديل الملفات وإعادة تشغيل الخدمات تلقائياً",
	})
}

func (v *Vault) handleOTARollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !otaApplyMu.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]interface{}{"ok": false, "error": "توجد عملية تحديث جارية بالفعل — انتظر بضع ثوانٍ"})
		return
	}
	var launchedCmd *exec.Cmd
	defer func() { unlockOTAAfterCmd(launchedCmd) }()

	var req struct {
		Targets []string `json:"targets"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}

	appsDir, _, err := v.getUSBAppsDir(true)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	if !v.beginUSBIO() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "الفلاشة مشغولة حالياً بعملية إصلاح"})
		return
	}
	defer v.endUSBIO()
	stageDir := filepath.Join(appsDir, otaStageSubDir)
	bakDir := filepath.Join(appsDir, otaBackupSubDir)
	_ = os.MkdirAll(stageDir, 0777)

	targets := req.Targets
	if len(targets) == 0 {
		targets = []string{"portal", "vault", "watchdog"}
	}

	want := map[string]bool{}
	for _, t := range targets {
		tl := strings.ToLower(strings.TrimSpace(t))
		fn, ok := otaTargetFilename(tl)
		if !ok {
			continue
		}
		bakFile := filepath.Join(bakDir, fn+".prev")
		if st, serr := os.Stat(bakFile); serr == nil && !st.IsDir() && st.Size() > 0 {
			if cerr := copyFileStream(filepath.Join(stageDir, fn), bakFile, 0666); cerr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "فشل تجهيز النسخة الاحتياطية لـ " + fn + ": " + cerr.Error()})
				return
			}
			want[tl] = true
		}
	}

	if !want["portal"] && !want["vault"] && !want["watchdog"] {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "لا توجد نسخة احتياطية سابقة (.prev) على الفلاشة للاسترجاع"})
		return
	}

	cmd, err := v.launchDetachedOTAScript(appsDir, want["portal"], want["vault"], want["watchdog"], true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	launchedCmd = cmd

	var applying []string
	for _, t := range []string{"portal", "vault", "watchdog"} {
		if want[t] {
			applying = append(applying, t)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":               true,
		"applying":         applying,
		"restart_portal":   want["portal"],
		"restart_vault":    want["vault"],
		"restart_watchdog": true,
		"message":          "بدأ استرجاع النسخة السابقة (Rollback) — سيتم إعادة التشغيل تلقائياً",
	})
}
