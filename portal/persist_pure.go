// DOCARA-Lite — Adaptive Persistence Engine (Pure Planning, Markers & Auto-Wake Generators)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"fmt"
	"net"
	"path"
	"strings"
)

const (
	persistMarkerStart = "# >>> DOCARA-LITE PERSIST START"
	persistMarkerEnd   = "# <<< DOCARA-LITE PERSIST END"
	persistMinFlashKB  = 512 // refuse writing to JFFS2/flash with < 512 KB free
)

// PersistenceStatus describes the read-only probe result for reboot survival on the host router.
type PersistenceStatus struct {
	Tier                int      `json:"tier"`
	TierLabel           string   `json:"tier_label"`
	Mode                string   `json:"mode"`
	Installed           bool     `json:"installed"`
	ManagedByDocara     bool     `json:"managed_by_docara"`
	ManagedByVault      bool     `json:"managed_by_vault"`
	CanAutoInstall      bool     `json:"can_auto_install"`
	RequiresRootfsOptIn bool     `json:"requires_rootfs_optin"`
	AutoWakeRecommended bool     `json:"autowake_recommended"`
	EUID                int      `json:"euid"`
	RootFS              string   `json:"root_fs"`
	RootReadOnly        bool     `json:"root_ro"`
	RootFreeKB          uint64   `json:"root_free_kb"`
	TargetPath          string   `json:"target_path,omitempty"`
	LauncherPath        string   `json:"launcher_path,omitempty"`
	ConfigPath          string   `json:"config_path,omitempty"`
	BinaryPath          string   `json:"binary_path,omitempty"`
	Summary             string   `json:"summary"`
	Warnings            []string `json:"warnings,omitempty"`
}

// PersistenceResult represents the outcome of an install or uninstall operation.
type PersistenceResult struct {
	OK         bool              `json:"ok"`
	Action     string            `json:"action"`
	Changed    bool              `json:"changed"`
	BackupPath string            `json:"backup_path,omitempty"`
	Message    string            `json:"message"`
	Status     PersistenceStatus `json:"status"`
}

type persistMountInfo struct {
	Device   string
	MountDir string
	FSType   string
	ReadOnly bool
}

// PersistEnvSnapshot captures all host facts collected read-only by the Linux probe.
type PersistEnvSnapshot struct {
	OS              string
	EUID            int
	VaultURL        string
	ConfigPath      string
	BinaryPath      string
	USBLauncherPath string
	MountsRaw       string
	RootFreeKB      uint64
	WritableDirs    map[string]bool
	DirFreeKB       map[string]uint64
	ExistingFiles   map[string]string
	HasProcd        bool
	HasSystemctl    bool
	HasRcCommon     bool
	HasShBinary     bool
}

func parsePersistMounts(raw string) []persistMountInfo {
	var out []persistMountInfo
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		ro := false
		for _, opt := range strings.Split(f[3], ",") {
			if opt == "ro" {
				ro = true
				break
			}
		}
		out = append(out, persistMountInfo{
			Device:   f[0],
			MountDir: f[1],
			FSType:   f[2],
			ReadOnly: ro,
		})
	}
	return out
}

func findPersistMountForPath(mounts []persistMountInfo, target string) (persistMountInfo, bool) {
	clean := path.Clean(strings.TrimSpace(target))
	if clean == "" || !strings.HasPrefix(clean, "/") {
		return persistMountInfo{}, false
	}
	bestIdx, bestLen := -1, -1
	for i, m := range mounts {
		md := path.Clean(m.MountDir)
		if md == "/" {
			if bestLen < 1 {
				bestIdx, bestLen = i, 1
			}
			continue
		}
		if clean == md || strings.HasPrefix(clean, md+"/") {
			if len(md) > bestLen {
				bestIdx, bestLen = i, len(md)
			}
		}
	}
	if bestIdx < 0 {
		return persistMountInfo{}, false
	}
	return mounts[bestIdx], true
}

func isVolatileFSType(fs string) bool {
	switch strings.ToLower(strings.TrimSpace(fs)) {
	case "tmpfs", "ramfs", "proc", "sysfs", "devtmpfs", "debugfs", "usbfs":
		return true
	default:
		return false
	}
}

func isWritableFlashFSType(fs string) bool {
	switch strings.ToLower(strings.TrimSpace(fs)) {
	case "jffs2", "ubifs", "ext2", "ext3", "ext4", "overlay", "yaffs2", "f2fs", "xfs", "btrfs":
		return true
	default:
		return false
	}
}

func validateSafePersistPath(p string) error {
	s := strings.TrimSpace(p)
	if s == "" || !strings.HasPrefix(s, "/") || len(s) > 256 {
		return fmt.Errorf("invalid absolute path: %q", p)
	}
	if strings.Contains(s, "..") {
		return fmt.Errorf("path traversal rejected: %q", p)
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '/' || r == '.' || r == '_' || r == '-'
		if !ok {
			return fmt.Errorf("unsafe character %q in path %q", r, p)
		}
	}
	return nil
}

func hasPersistManagedBlock(content string) bool {
	sIdx := strings.Index(content, persistMarkerStart)
	eIdx := strings.Index(content, persistMarkerEnd)
	return sIdx >= 0 && eIdx > sIdx
}

func injectPersistBlock(existing, snippet string) string {
	cleaned := removePersistBlock(existing)
	block := persistMarkerStart + "\n" + strings.TrimSpace(snippet) + "\n" + persistMarkerEnd + "\n"
	if strings.TrimSpace(cleaned) == "" {
		return "#!/bin/sh\n" + block
	}
	norm := strings.ReplaceAll(cleaned, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "exit 0" {
		headLines := lines[:len(lines)-1]
		for len(headLines) > 0 && strings.TrimSpace(headLines[len(headLines)-1]) == "" {
			headLines = headLines[:len(headLines)-1]
		}
		if len(headLines) == 0 {
			return "#!/bin/sh\n\n" + block + "\nexit 0\n"
		}
		return strings.Join(headLines, "\n") + "\n\n" + block + "\nexit 0\n"
	}
	return strings.Join(lines, "\n") + "\n\n" + block
}

func removePersistBlock(existing string) string {
	norm := strings.ReplaceAll(existing, "\r\n", "\n")
	for {
		sIdx := strings.Index(norm, persistMarkerStart)
		if sIdx < 0 {
			break
		}
		eIdx := strings.Index(norm[sIdx:], persistMarkerEnd)
		if eIdx < 0 {
			break
		}
		endPos := sIdx + eIdx + len(persistMarkerEnd)
		if endPos < len(norm) && norm[endPos] == '\n' {
			endPos++
		}
		startPos := sIdx
		if startPos >= 2 && norm[startPos-1] == '\n' && norm[startPos-2] == '\n' {
			startPos--
		}
		norm = norm[:startPos] + norm[endPos:]
	}
	return norm
}

func detectExistingExternalHook(files map[string]string) (bootFile, hookTarget string, found bool) {
	bootFiles := []string{"/etc/init.d/rcS", "/etc/rc", "/etc/init.norm", "/etc/rc.local"}
	targets := []string{
		"/userconfig/watchdog.sh",
		"/userconfig/docara_boot.sh",
		"/jffs/scripts/docara_boot.sh",
		"/etc/storage/docara_boot.sh",
	}
	for _, bf := range bootFiles {
		body, ok := files[bf]
		if !ok || strings.TrimSpace(body) == "" {
			continue
		}
		for _, ln := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(ln)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			for _, candidate := range targets {
				if strings.Contains(t, candidate) {
					return bf, candidate, true
				}
			}
		}
	}
	return "", "", false
}

func detectVendorWritableBootHook(files map[string]string, mounts []persistMountInfo, writableDirs map[string]bool) (bootFile, scriptPath string, found bool) {
	candidates := []struct {
		bootFile   string
		scriptPath string
	}{
		{"/etc/init.d/rcS", "/userconfig/watchdog.sh"},
		{"/etc/init.d/rcS", "/userconfig/postboot.sh"},
		{"/etc/init.d/rcS", "/userconfig/rc.local"},
		{"/etc/rc", "/usercfg/rc.local"},
		{"/etc/init.norm", "/usercfg/rc.local"},
	}
	for _, c := range candidates {
		body, ok := files[c.bootFile]
		if !ok || !strings.Contains(body, c.scriptPath) {
			continue
		}
		dir := path.Dir(c.scriptPath)
		if !writableDirs[dir] {
			continue
		}
		if m, ok := findPersistMountForPath(mounts, dir); ok && !m.ReadOnly && !isVolatileFSType(m.FSType) {
			return c.bootFile, c.scriptPath, true
		}
	}
	return "", "", false
}

func evaluatePersistence(env PersistEnvSnapshot) PersistenceStatus {
	st := PersistenceStatus{
		EUID:       env.EUID,
		ConfigPath: strings.TrimSpace(env.ConfigPath),
		BinaryPath: strings.TrimSpace(env.BinaryPath),
	}
	if env.OS != "" && env.OS != "linux" {
		st.Tier = 4
		st.TierLabel = "Tier 4 — نظام غير Linux"
		st.Mode = "non-linux"
		st.Summary = "تثبيت الإقلاع التلقائي مخصص لراوترات Linux فقط."
		return st
	}

	mounts := parsePersistMounts(env.MountsRaw)
	if rm, ok := findPersistMountForPath(mounts, "/"); ok {
		st.RootFS = rm.FSType
		st.RootReadOnly = rm.ReadOnly
	}
	st.RootFreeKB = env.RootFreeKB

	// 1) Already managed by DOCARA-Lite (Tier 1 / Tier 2 / Tier 3)
	if body, ok := env.ExistingFiles["/etc/init.d/docara_lite"]; ok && strings.Contains(body, "DOCARA-Lite") {
		st.Tier, st.TierLabel, st.Mode = 1, "Tier 1 — OpenWrt procd", "openwrt-procd"
		st.Installed, st.ManagedByDocara, st.CanAutoInstall = true, true, env.EUID == 0
		st.TargetPath, st.LauncherPath = "/etc/init.d/docara_lite", "/etc/init.d/docara_lite"
		st.Summary = "الاستمرارية بعد الريستارت مفعّلة ✓ عبر خدمة OpenWrt procd (/etc/init.d/docara_lite)."
		return st
	}
	if body, ok := env.ExistingFiles["/etc/systemd/system/docara-lite.service"]; ok && strings.Contains(body, "DOCARA-Lite") {
		st.Tier, st.TierLabel, st.Mode = 1, "Tier 1 — systemd", "systemd"
		st.Installed, st.ManagedByDocara, st.CanAutoInstall = true, true, env.EUID == 0
		st.TargetPath, st.LauncherPath = "/etc/systemd/system/docara-lite.service", "/etc/systemd/system/docara-lite.service"
		st.Summary = "الاستمرارية بعد الريستارت مفعّلة ✓ عبر خدمة systemd (/etc/systemd/system/docara-lite.service)."
		return st
	}
	for _, mFile := range []struct {
		path, mode, lbl string
		tier            int
	}{
		{"/jffs/scripts/services-start", "asus-jffs", "Tier 1 — Asuswrt-Merlin JFFS", 1},
		{"/etc/storage/post_wan_script.sh", "padavan-storage", "Tier 1 — Padavan Storage", 1},
		{"/etc/rc.local", "rc-local", "Tier 1 — /etc/rc.local", 1},
		{"/userconfig/postboot.sh", "vendor-hook", "Tier 2 — خطاف المصنع الجاهز", 2},
		{"/userconfig/rc.local", "vendor-hook", "Tier 2 — خطاف المصنع الجاهز", 2},
		{"/usercfg/rc.local", "vendor-hook", "Tier 2 — خطاف المصنع الجاهز", 2},
		{"/etc/init.d/rcS", "jffs2-rootfs-optin", "Tier 3 — JFFS2 Rootfs Hook", 3},
	} {
		if body, ok := env.ExistingFiles[mFile.path]; ok && hasPersistManagedBlock(body) {
			st.Tier, st.TierLabel, st.Mode = mFile.tier, mFile.lbl, mFile.mode
			st.Installed, st.ManagedByDocara = true, true
			st.CanAutoInstall = (mFile.tier <= 2 && env.EUID == 0)
			st.RequiresRootfsOptIn = (mFile.tier == 3)
			st.TargetPath = mFile.path
			if mFile.mode == "vendor-hook" {
				st.LauncherPath = path.Dir(mFile.path) + "/docara_boot.sh"
			} else {
				st.LauncherPath = choosePersistentLauncherPath(env, mounts)
			}
			st.Summary = fmt.Sprintf("الاستمرارية بعد الريستارت مفعّلة ✓ عبر %s.", mFile.path)
			return st
		}
	}

	// 2) Existing external boot hook (e.g. WE F670L rcS -> /userconfig/watchdog.sh)
	if bf, target, found := detectExistingExternalHook(env.ExistingFiles); found {
		if body, exists := env.ExistingFiles[target]; exists && strings.TrimSpace(body) != "" {
			if hasPersistManagedBlock(body) {
				st.Tier, st.TierLabel, st.Mode = 2, "Tier 2 — خطاف المصنع الجاهز", "vendor-hook"
				st.Installed, st.ManagedByDocara, st.CanAutoInstall = true, true, env.EUID == 0
				st.TargetPath = target
				st.LauncherPath = path.Dir(target) + "/docara_boot.sh"
				st.Summary = fmt.Sprintf("الاستمرارية بعد الريستارت مفعّلة ✓ عبر %s.", target)
				return st
			}
			st.Tier, st.TierLabel, st.Mode = 2, "Tier 2 — خطاف إقلاع جاهز (Active Hook)", "existing-hook"
			st.Installed, st.ManagedByDocara = true, false
			st.TargetPath, st.LauncherPath = bf, target
			st.Summary = fmt.Sprintf("الاستمرارية مفعّلة بالفعل ✓ (%s ➔ %s).", bf, target)
			return st
		}
	}

	// 3) Tier 4: Non-root shell (e.g. Vodafone ZTE H1601P V9 uid=500)
	if env.EUID != 0 {
		st.Tier = 4
		if strings.TrimSpace(env.VaultURL) != "" {
			st.TierLabel = "Tier 4 — مُدار تلقائياً عبر Vault (الوضع المزدوج)"
			st.Mode = "vault-managed"
			st.Installed, st.ManagedByVault = true, true
			st.Summary = fmt.Sprintf("البورتال يعمل بصلاحية محدودة (uid=%d) وفلاش مقفول، لكن خزنة Vault (%s) تعيد تشغيله تلقائياً بعد أي ريستارت ✓.", env.EUID, strings.TrimSpace(env.VaultURL))
		} else {
			st.TierLabel = "Tier 4 — رام مؤقتة (صلاحيات محدودة uid!=0)"
			st.Mode = "volatile-ram"
			st.AutoWakeRecommended = true
			st.Summary = fmt.Sprintf("الراوتر يعمل بصلاحية محدودة (uid=%d) بدون صلاحية كتابة على الفلاش الداخلي. استخدم الوضع المزدوج (Vault) أو حمّل «المُوقِظ التلقائي Auto-Wake» لإعادة التشغيل فور أي ريستارت.", env.EUID)
			st.Warnings = append(st.Warnings, "لا يمكن الكتابة على فلاش الراوتر بدون صلاحيات root (uid=0) — وهذا يحمي الراوتر من أي مخاطرة بالسوفتوير.")
		}
		return st
	}

	// 4) Tier 1 candidates (euid == 0, native writable init, zero rootfs remount)
	if env.HasRcCommon && env.WritableDirs["/etc/init.d"] {
		if m, ok := findPersistMountForPath(mounts, "/etc/init.d"); ok && !m.ReadOnly && !isVolatileFSType(m.FSType) {
			st.Tier, st.TierLabel, st.Mode = 1, "Tier 1 — OpenWrt procd (تلقائي آمن 100%)", "openwrt-procd"
			st.CanAutoInstall = true
			st.TargetPath, st.LauncherPath = "/etc/init.d/docara_lite", "/etc/init.d/docara_lite"
			st.Summary = "جاهز للتثبيت التلقائي الآمن 100% عبر خدمة OpenWrt procd."
			return st
		}
	}
	if env.HasSystemctl && env.WritableDirs["/etc/systemd/system"] {
		if m, ok := findPersistMountForPath(mounts, "/etc/systemd/system"); ok && !m.ReadOnly && !isVolatileFSType(m.FSType) {
			st.Tier, st.TierLabel, st.Mode = 1, "Tier 1 — systemd (تلقائي آمن 100%)", "systemd"
			st.CanAutoInstall = true
			st.TargetPath, st.LauncherPath = "/etc/systemd/system/docara-lite.service", "/etc/systemd/system/docara-lite.service"
			st.Summary = "جاهز للتثبيت التلقائي الآمن 100% عبر خدمة systemd."
			return st
		}
	}
	if env.WritableDirs["/jffs/scripts"] {
		if m, ok := findPersistMountForPath(mounts, "/jffs/scripts"); ok && !m.ReadOnly && !isVolatileFSType(m.FSType) {
			st.Tier, st.TierLabel, st.Mode = 1, "Tier 1 — Asuswrt-Merlin JFFS (تلقائي آمن 100%)", "asus-jffs"
			st.CanAutoInstall = true
			st.TargetPath, st.LauncherPath = "/jffs/scripts/services-start", "/jffs/scripts/docara_boot.sh"
			st.Summary = "جاهز للتثبيت التلقائي الآمن عبر /jffs/scripts/services-start."
			return st
		}
	}
	if env.WritableDirs["/etc/storage"] {
		if m, ok := findPersistMountForPath(mounts, "/etc/storage"); ok && !m.ReadOnly && !isVolatileFSType(m.FSType) {
			st.Tier, st.TierLabel, st.Mode = 1, "Tier 1 — Padavan Storage (تلقائي آمن 100%)", "padavan-storage"
			st.CanAutoInstall = true
			st.TargetPath, st.LauncherPath = "/etc/storage/post_wan_script.sh", "/etc/storage/docara_boot.sh"
			st.Summary = "جاهز للتثبيت التلقائي الآمن عبر /etc/storage/post_wan_script.sh."
			return st
		}
	}
	if _, hasRcLocal := env.ExistingFiles["/etc/rc.local"]; hasRcLocal && env.WritableDirs["/etc"] {
		if m, ok := findPersistMountForPath(mounts, "/etc"); ok && !m.ReadOnly && !isVolatileFSType(m.FSType) {
			st.Tier, st.TierLabel, st.Mode = 1, "Tier 1 — /etc/rc.local (تلقائي آمن 100%)", "rc-local"
			st.CanAutoInstall = true
			st.TargetPath = "/etc/rc.local"
			st.LauncherPath = choosePersistentLauncherPath(env, mounts)
			st.Summary = "جاهز للتثبيت التلقائي الآمن عبر /etc/rc.local."
			return st
		}
	}

	// 5) Tier 2: Vendor boot script already invokes a writable persistent script
	if bf, sp, ok := detectVendorWritableBootHook(env.ExistingFiles, mounts, env.WritableDirs); ok {
		st.Tier, st.TierLabel, st.Mode = 2, "Tier 2 — خطاف المصنع الجاهز (تلقائي آمن 100%)", "vendor-hook"
		st.CanAutoInstall = true
		st.TargetPath = sp
		st.LauncherPath = path.Dir(sp) + "/docara_boot.sh"
		st.Summary = fmt.Sprintf("جاهز للتثبيت الآمن داخل %s (مرتبط مسبقاً بـ %s بدون تعديل rootfs).", sp, bf)
		return st
	}

	// 6) Tier 3: Root + writable persistent partition + jffs2 ro rootfs with /etc/init.d/rcS (explicit opt-in ONLY)
	if _, hasRcS := env.ExistingFiles["/etc/init.d/rcS"]; hasRcS && isWritableFlashFSType(st.RootFS) {
		if launcher := choosePersistentLauncherPath(env, mounts); launcher != "" {
			st.Tier, st.TierLabel, st.Mode = 3, "Tier 3 — تعديل JFFS2 Rootfs (يتطلب موافقة صريحة)", "jffs2-rootfs-optin"
			st.RequiresRootfsOptIn = true
			st.TargetPath, st.LauncherPath = "/etc/init.d/rcS", launcher
			if st.RootFreeKB < persistMinFlashKB {
				st.Warnings = append(st.Warnings, fmt.Sprintf("المساحة الحرة على / (%d KB) أقل من الحد الآمن (%d KB) — التثبيت محجوب لحماية الفلاش.", st.RootFreeKB, persistMinFlashKB))
				st.Summary = "المساحة الحرة على الفلاش الجذري غير كافية للتثبيت الآمن."
			} else {
				st.Summary = fmt.Sprintf("متاح بصلاحية root عبر حقن خطاف آمن في /etc/init.d/rcS ➔ %s (يتطلب تفعيل خيار السماح بتعديل rootfs صراحةً).", launcher)
			}
			return st
		}
	}

	// 7) Fallback Tier 4: SquashFS / read-only firmware without writable boot hook
	st.Tier = 4
	if strings.TrimSpace(env.VaultURL) != "" {
		st.TierLabel, st.Mode = "Tier 4 — مُدار تلقائياً عبر Vault", "vault-managed"
		st.Installed, st.ManagedByVault = true, true
		st.Summary = fmt.Sprintf("نظام الملفات الجذري للقراءة فقط (%s)، لكن خزنة Vault (%s) تتولى الإقلاع التلقائي ✓.", st.RootFS, strings.TrimSpace(env.VaultURL))
	} else {
		st.TierLabel, st.Mode = "Tier 4 — فلاش للقراءة فقط (يُوصى بـ Auto-Wake)", "volatile-ram"
		st.AutoWakeRecommended = true
		st.Summary = fmt.Sprintf("نظام الملفات الجذري للقراءة فقط (%s) ولا يوجد خطاف إقلاع قابل للكتابة. استخدم الوضع المزدوج أو «المُوقِظ التلقائي Auto-Wake».", st.RootFS)
	}
	return st
}

func choosePersistentLauncherPath(env PersistEnvSnapshot, mounts []persistMountInfo) string {
	for _, dir := range []string{"/userconfig", "/jffs/scripts", "/etc/storage", "/data", "/etc/docara"} {
		if !env.WritableDirs[dir] {
			continue
		}
		if m, ok := findPersistMountForPath(mounts, dir); ok && !m.ReadOnly && !isVolatileFSType(m.FSType) {
			if free, hasFree := env.DirFreeKB[dir]; hasFree && free < persistMinFlashKB {
				continue
			}
			return dir + "/docara_boot.sh"
		}
	}
	return ""
}

func buildPersistLauncher(cfgPath, vaultURL, binaryPath string) (string, error) {
	cfg := strings.TrimSpace(cfgPath)
	if cfg == "" {
		cfg = "/var/apps/config.json"
	}
	if err := validateSafePersistPath(cfg); err != nil {
		return "", err
	}
	bin := strings.TrimSpace(binaryPath)
	if bin != "" {
		if err := validateSafePersistPath(bin); err != nil {
			return "", err
		}
	}
	vURL := strings.TrimSpace(vaultURL)
	if vURL != "" && strings.ContainsAny(vURL, " \t\r\n;'\"`$|&<>") {
		return "", fmt.Errorf("unsafe vault URL: %q", vURL)
	}
	vaultArg := ""
	if vURL != "" {
		vaultArg = fmt.Sprintf(" -vault '%s'", vURL)
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# DOCARA-Lite Auto-Boot Launcher (Generated by Adaptive Persistence Engine)\n")
	b.WriteString("NULL=/tmp/docara_boot_null.tmp\n")
	b.WriteString("[ -w /dev/null ] && NULL=/dev/null\n")
	b.WriteString("[ -w /proc/sys/vm/overcommit_memory ] && echo 1 > /proc/sys/vm/overcommit_memory 2>\"$NULL\"\n\n")
	b.WriteString("SRC_DIR=\"\"\ni=0\nwhile [ \"$i\" -lt 30 ]; do\n")
	if bin != "" && !strings.HasPrefix(bin, "/var/") && !strings.HasPrefix(bin, "/tmp/") {
		b.WriteString(fmt.Sprintf("  if [ -x '%s' ] && [ -f '%s' ]; then SRC_DIR='%s'; break; fi\n", bin, cfg, path.Dir(bin)))
	}
	b.WriteString("  for d in /mnt/usb*/apps /mnt/sd*/apps /tmp/mnt/*/apps /media/*/apps; do\n")
	b.WriteString("    if [ -f \"$d/docara_portal\" ] && [ -f \"$d/config.json\" ]; then SRC_DIR=\"$d\"; break; fi\n")
	b.WriteString("  done\n  [ -n \"$SRC_DIR\" ] && break\n  sleep 2\n  i=$((i + 1))\ndone\n\n")
	b.WriteString("[ -z \"$SRC_DIR\" ] && exit 0\n")
	if vURL == "" {
		b.WriteString("if [ -f \"$SRC_DIR/start_single.sh\" ]; then\n  sh \"$SRC_DIR/start_single.sh\" > /tmp/docara_boot.log 2>&1\n  exit 0\nfi\n")
	}
	b.WriteString("mkdir -p /var/apps\ncp \"$SRC_DIR/docara_portal\" /var/apps/docara_portal\nchmod +x /var/apps/docara_portal\n")
	b.WriteString("CFG_USE=\"$SRC_DIR/config.json\"\n")
	b.WriteString(fmt.Sprintf("[ ! -f \"$CFG_USE\" ] && CFG_USE='%s'\n", cfg))
	b.WriteString(fmt.Sprintf("/var/apps/docara_portal -config \"$CFG_USE\"%s -daemon -log /var/apps/docara.log -pid /var/apps/docara.pid > /tmp/docara_boot.log 2>&1\n", vaultArg))
	b.WriteString("[ \"$NULL\" != \"/dev/null\" ] && rm -f \"$NULL\"\n")
	return b.String(), nil
}

func buildProcdInitScript(cfgPath, vaultURL, binaryPath string) (string, error) {
	cfg := strings.TrimSpace(cfgPath)
	if cfg == "" {
		cfg = "/var/apps/config.json"
	}
	if err := validateSafePersistPath(cfg); err != nil {
		return "", err
	}
	bin := strings.TrimSpace(binaryPath)
	if bin == "" {
		bin = "/var/apps/docara_portal"
	}
	if err := validateSafePersistPath(bin); err != nil {
		return "", err
	}
	vURL := strings.TrimSpace(vaultURL)
	if vURL != "" && strings.ContainsAny(vURL, " \t\r\n;'\"`$|&<>") {
		return "", fmt.Errorf("unsafe vault URL: %q", vURL)
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh /etc/rc.common\n# DOCARA-Lite OpenWrt procd Service (Auto-Generated)\nSTART=99\nSTOP=10\nUSE_PROCD=1\n\nstart_service() {\n  procd_open_instance\n")
	if vURL != "" {
		b.WriteString(fmt.Sprintf("  procd_set_param command '%s' -config '%s' -vault '%s' -log /var/apps/docara.log -pid /var/apps/docara.pid\n", bin, cfg, vURL))
	} else {
		b.WriteString(fmt.Sprintf("  procd_set_param command '%s' -config '%s' -log /var/apps/docara.log -pid /var/apps/docara.pid\n", bin, cfg))
	}
	b.WriteString("  procd_set_param respawn 3600 5 5\n  procd_close_instance\n}\n")
	return b.String(), nil
}

func buildSystemdUnit(cfgPath, vaultURL, binaryPath string) (string, error) {
	cfg := strings.TrimSpace(cfgPath)
	if cfg == "" {
		cfg = "/var/apps/config.json"
	}
	if err := validateSafePersistPath(cfg); err != nil {
		return "", err
	}
	bin := strings.TrimSpace(binaryPath)
	if bin == "" {
		bin = "/var/apps/docara_portal"
	}
	if err := validateSafePersistPath(bin); err != nil {
		return "", err
	}
	vURL := strings.TrimSpace(vaultURL)
	if vURL != "" && strings.ContainsAny(vURL, " \t\r\n;'\"`$|&<>") {
		return "", fmt.Errorf("unsafe vault URL: %q", vURL)
	}
	execCmd := fmt.Sprintf("%s -config %s -log /var/apps/docara.log -pid /var/apps/docara.pid", bin, cfg)
	if vURL != "" {
		execCmd += " -vault " + vURL
	}
	return fmt.Sprintf("[Unit]\nDescription=DOCARA-Lite Captive Portal & Quota Manager\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=5\nLimitNOFILE=4096\n\n[Install]\nWantedBy=multi-user.target\n", execCmd), nil
}

func buildNonBlockingHookLine(launcherPath string) (string, error) {
	if err := validateSafePersistPath(launcherPath); err != nil {
		return "", err
	}
	return fmt.Sprintf(`(trap "" HUP; sleep 20; [ -f '%s' ] && /bin/sh '%s' </dev/null >/tmp/docara_boot.log 2>&1) &`, launcherPath, launcherPath), nil
}

func sanitizeAutoWakeIP(routerIP string) string {
	ip := net.ParseIP(strings.TrimSpace(routerIP)).To4()
	if ip == nil {
		return "10.0.0.1"
	}
	return ip.String()
}

func generateAutoWakePS1(routerIP string, listenPort int, startCmd string) string {
	ip := sanitizeAutoWakeIP(routerIP)
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 8080
	}
	cmd := strings.TrimSpace(startCmd)
	if cmd == "" || strings.ContainsAny(cmd, "\r\n`$") {
		cmd = `for d in /mnt/usb*/apps /mnt/sd*/apps; do [ -f "$d/start_single.sh" ] && sh "$d/start_single.sh" && break; done`
	}
	tpl := `# DOCARA-Lite Auto-Wake Watcher (Windows PowerShell)
# Safely restarts DOCARA-Lite on volatile-RAM routers (Tier 4 / uid!=0) after a router reboot.
# SECURITY: Passwords are NEVER stored in plaintext; Windows DPAPI encrypts credentials per-user.
param(
  [string]$RouterIP = "%s",
  [int]$PortalPort = %d,
  [int]$TelnetPort = 23,
  [int]$CheckIntervalSec = 30,
  [switch]$SetupCreds,
  [switch]$RegisterTask,
  [switch]$UnregisterTask,
  [switch]$RunOnce
)

$ErrorActionPreference = "Stop"
$credDir = Join-Path $env:LOCALAPPDATA "DOCARA-Lite"
$credFile = Join-Path $credDir "autowake_telnet_cred.xml"
$taskName = "DOCARA-Lite-AutoWake"
$startCmd = '%s'

if ($UnregisterTask) {
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host "Removed Scheduled Task: $taskName" -ForegroundColor Yellow
  exit 0
}

if ($SetupCreds -or -not (Test-Path $credFile)) {
  New-Item -ItemType Directory -Force -Path $credDir | Out-Null
  Write-Host "Enter router Telnet credentials for $RouterIP (stored encrypted via Windows DPAPI):" -ForegroundColor Cyan
  $cred = Get-Credential -UserName "admin" -Message "DOCARA-Lite Auto-Wake Telnet Login ($RouterIP)"
  $cred | Export-Clixml -Path $credFile
  Write-Host "Encrypted credentials saved to: $credFile" -ForegroundColor Green
  if ($SetupCreds) { exit 0 }
}

if ($RegisterTask) {
  $scriptPath = $MyInvocation.MyCommand.Path
  $argStr = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $scriptPath + '"'
  $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argStr
  $trigger = New-ScheduledTaskTrigger -AtLogOn
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
  Write-Host "Registered Scheduled Task '$taskName' (runs automatically at Windows logon)." -ForegroundColor Green
  exit 0
}

function Test-PortOpen([string]$TargetHost, [int]$Port, [int]$TimeoutMs = 2500) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $ar = $c.BeginConnect($TargetHost, $Port, $null, $null)
    if ($ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false) -and $c.Connected) { $c.EndConnect($ar); return $true }
    return $false
  } catch { return $false } finally { $c.Close() }
}

function Invoke-TelnetWake([string]$TargetHost, [int]$Port, [pscredential]$Cred, [string]$Cmd) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $c.ReceiveTimeout = 5000; $c.SendTimeout = 5000
    $c.Connect($TargetHost, $Port)
    $w = New-Object System.IO.StreamWriter($c.GetStream())
    $w.NewLine = "__BT__r__BT__n"; $w.AutoFlush = $true
    Start-Sleep -Milliseconds 1200; $w.WriteLine($Cred.UserName)
    Start-Sleep -Milliseconds 1200; $w.WriteLine($Cred.GetNetworkCredential().Password)
    Start-Sleep -Milliseconds 1500; $w.WriteLine($Cmd)
    Start-Sleep -Milliseconds 2500; $w.WriteLine("exit")
  } finally { $c.Close() }
}

$cred = Import-Clixml -Path $credFile
$missCount = 0
Write-Host ("DOCARA-Lite Auto-Wake monitoring http://{0}:{1} every {2}s..." -f $RouterIP, $PortalPort, $CheckIntervalSec) -ForegroundColor Cyan
while ($true) {
  if (Test-PortOpen $RouterIP $PortalPort) {
    $missCount = 0
  } else {
    $missCount++
    if ($missCount -ge 2 -or $RunOnce) {
      if (Test-PortOpen $RouterIP $TelnetPort) {
        try {
          Invoke-TelnetWake $RouterIP $TelnetPort $cred $startCmd
          Start-Sleep -Seconds 5
          if (Test-PortOpen $RouterIP $PortalPort) { $missCount = 0 }
        } catch {}
      }
    }
  }
  if ($RunOnce) { break }
  Start-Sleep -Seconds $CheckIntervalSec
}
`
	body := fmt.Sprintf(tpl, ip, listenPort, strings.ReplaceAll(cmd, "'", "''"))
	return strings.ReplaceAll(body, "__BT__", "`")
}

func generateAutoWakeSH(routerIP string, listenPort int) string {
	ip := sanitizeAutoWakeIP(routerIP)
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 8080
	}
	return fmt.Sprintf(`#!/bin/sh
# DOCARA-Lite Auto-Wake Watcher (Linux / Android Termux / Raspberry Pi)
# Reads Telnet credentials from "$HOME/.docara_autowake.env" (chmod 600):
#   ROUTER_USER=admin
#   ROUTER_PASS=your_router_telnet_password

ROUTER_IP="${ROUTER_IP:-%s}"
PORTAL_PORT="${PORTAL_PORT:-%d}"
TELNET_PORT="${TELNET_PORT:-23}"
INTERVAL="${INTERVAL:-30}"
CRED_FILE="$HOME/.docara_autowake.env"

if [ ! -f "$CRED_FILE" ]; then
  echo "Create $CRED_FILE first (chmod 600) with ROUTER_USER and ROUTER_PASS."
  exit 1
fi
chmod 600 "$CRED_FILE" 2>/dev/null
. "$CRED_FILE"
if [ -z "$ROUTER_USER" ] || [ -z "$ROUTER_PASS" ]; then
  echo "ERROR: ROUTER_USER or ROUTER_PASS is empty in $CRED_FILE"
  exit 1
fi

CR=$(awk 'BEGIN{printf "\r"}')
MISS=0
while true; do
  if curl -fsS --connect-timeout 3 -m 4 "http://$ROUTER_IP:$PORTAL_PORT/login" >/dev/null 2>&1; then
    MISS=0
  else
    MISS=$((MISS + 1))
    if [ "$MISS" -ge 2 ]; then
      (
        sleep 2; printf "%%s%%s\n" "$ROUTER_USER" "$CR"
        sleep 2; printf "%%s%%s\n" "$ROUTER_PASS" "$CR"
        sleep 2; printf 'for d in /mnt/usb*/apps /mnt/sd*/apps; do [ -f "$d/start_single.sh" ] && sh "$d/start_single.sh" && break; done%%s\n' "$CR"
        sleep 3; printf "exit%%s\n" "$CR"
      ) | curl -s --connect-timeout 5 -m 20 "telnet://$ROUTER_IP:$TELNET_PORT" >/dev/null 2>&1
      MISS=0
    fi
  fi
  sleep "$INTERVAL"
done
`, ip, listenPort)
}
