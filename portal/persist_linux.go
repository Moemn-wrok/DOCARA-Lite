// DOCARA-Lite — Adaptive Persistence Engine (Linux Runtime Probe & Safe Atomic Executor)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func linuxDirWritableReadOnly(dir string) bool {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	return syscall.Access(dir, 0x2) == nil // W_OK without creating any file
}

func linuxPathFreeKB(p string) uint64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil || st.Bsize <= 0 {
		return 0
	}
	return uint64(st.Bavail) * uint64(st.Bsize) / 1024
}

func readSmallFileSafe(p string, maxBytes int64) (string, bool) {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() || st.Size() > maxBytes {
		return "", false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// collectLinuxPersistEnv gathers all persistence facts using strictly READ-ONLY syscalls.
func collectLinuxPersistEnv(cfgPath, vaultURL string) PersistEnvSnapshot {
	exePath, _ := os.Executable()
	if real, err := filepath.EvalSymlinks(exePath); err == nil && real != "" {
		exePath = real
	}
	mountsRaw, _ := os.ReadFile("/proc/mounts")

	env := PersistEnvSnapshot{
		OS:            "linux",
		EUID:          os.Geteuid(),
		VaultURL:      strings.TrimSpace(vaultURL),
		ConfigPath:    strings.TrimSpace(cfgPath),
		BinaryPath:    exePath,
		MountsRaw:     string(mountsRaw),
		RootFreeKB:    linuxPathFreeKB("/"),
		WritableDirs:  make(map[string]bool),
		DirFreeKB:     make(map[string]uint64),
		ExistingFiles: make(map[string]string),
		HasProcd:      pathExists("/sbin/procd"),
		HasSystemctl:  binExists("systemctl"),
		HasRcCommon:   pathExists("/etc/rc.common"),
		HasShBinary:   pathExists("/bin/sh"),
	}

	for _, dir := range []string{
		"/etc", "/etc/init.d", "/etc/systemd/system",
		"/jffs/scripts", "/etc/storage", "/userconfig", "/usercfg", "/data", "/etc/docara",
	} {
		if linuxDirWritableReadOnly(dir) {
			env.WritableDirs[dir] = true
			env.DirFreeKB[dir] = linuxPathFreeKB(dir)
		}
	}
	// If /etc is writable and /etc/docara does not exist yet, it can be created safely on install.
	if env.WritableDirs["/etc"] && !env.WritableDirs["/etc/docara"] {
		if _, err := os.Stat("/etc/docara"); os.IsNotExist(err) {
			env.WritableDirs["/etc/docara"] = true
			env.DirFreeKB["/etc/docara"] = env.DirFreeKB["/etc"]
		}
	}

	for _, f := range []string{
		"/etc/init.d/docara_lite",
		"/etc/systemd/system/docara-lite.service",
		"/jffs/scripts/services-start",
		"/etc/storage/post_wan_script.sh",
		"/etc/rc.local",
		"/etc/init.d/rcS",
		"/etc/rc",
		"/etc/init.norm",
		"/userconfig/watchdog.sh",
		"/userconfig/postboot.sh",
		"/userconfig/rc.local",
		"/usercfg/rc.local",
		"/userconfig/docara_boot.sh",
		"/jffs/scripts/docara_boot.sh",
		"/etc/storage/docara_boot.sh",
	} {
		if body, ok := readSmallFileSafe(f, 64*1024); ok {
			env.ExistingFiles[f] = body
		}
	}
	return env
}

func probeLocalPersistence(cfgPath, vaultURL string) PersistenceStatus {
	return evaluatePersistence(collectLinuxPersistEnv(cfgPath, vaultURL))
}

func validateShellSyntax(scriptPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/sh", "-n", scriptPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("shell syntax validation failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeFileAtomicVerified(dst, content string, mode os.FileMode, checkShell bool) (backupPath string, err error) {
	if err := validateSafePersistPath(dst); err != nil {
		return "", err
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	if orig, rerr := os.ReadFile(dst); rerr == nil {
		bak := dst + ".docara.bak"
		if _, serr := os.Stat(bak); os.IsNotExist(serr) {
			if werr := os.WriteFile(bak, orig, 0644); werr != nil {
				return "", fmt.Errorf("backup write failed (%s): %v", bak, werr)
			}
			backupPath = bak
		}
	}
	tmp := dst + ".docara.tmp"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return backupPath, fmt.Errorf("temp write failed (%s): %v", tmp, err)
	}
	if checkShell {
		if err := validateShellSyntax(tmp); err != nil {
			_ = os.Remove(tmp)
			return backupPath, err
		}
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return backupPath, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return backupPath, fmt.Errorf("atomic rename failed (%s): %v", dst, err)
	}
	syscall.Sync()
	return backupPath, nil
}

func runMountRemount(rw bool) error {
	mode := "remount,ro"
	if rw {
		mode = "remount,rw"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "mount", "-o", mode, "/").CombinedOutput()
	if err != nil {
		return fmt.Errorf("mount -o %s / failed: %v (%s)", mode, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installLocalPersistence(cfgPath, vaultURL string, allowRootfs bool) PersistenceResult {
	st := probeLocalPersistence(cfgPath, vaultURL)
	res := PersistenceResult{Action: "install", Status: st}

	if st.Installed && !st.ManagedByDocara {
		res.OK = true
		res.Message = "الاستمرارية مفعّلة مسبقاً بالفعل (" + st.Summary + ") — لم يتم تعديل أي ملف."
		return res
	}
	if st.Tier == 4 {
		res.OK = false
		res.Message = st.Summary
		return res
	}
	if st.Tier == 3 && !allowRootfs {
		res.OK = false
		res.Message = "تثبيت Tier 3 يتطلب تفعيل خيار السماح بتعديل rootfs صراحةً (-allow-rootfs) لحماية فلاش الراوتر."
		return res
	}
	if st.Tier == 3 && st.RootFreeKB < persistMinFlashKB {
		res.OK = false
		res.Message = fmt.Sprintf("تم رفض التثبيت لحماية الفلاش: المساحة الحرة على / (%d KB) أقل من الحد الآمن (%d KB).", st.RootFreeKB, persistMinFlashKB)
		return res
	}

	switch st.Mode {
	case "openwrt-procd":
		svc, err := buildProcdInitScript(cfgPath, vaultURL, st.BinaryPath)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		bak, err := writeFileAtomicVerified("/etc/init.d/docara_lite", svc, 0755, true)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		_, _ = exec.Command("/etc/init.d/docara_lite", "enable").CombinedOutput()
		res.OK, res.Changed, res.BackupPath = true, true, bak
		res.Status = probeLocalPersistence(cfgPath, vaultURL)
		res.Message = "تم تثبيت وتفعيل خدمة OpenWrt procd بنجاح (/etc/init.d/docara_lite)."
		return res

	case "systemd":
		unit, err := buildSystemdUnit(cfgPath, vaultURL, st.BinaryPath)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		bak, err := writeFileAtomicVerified("/etc/systemd/system/docara-lite.service", unit, 0644, false)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
		_, _ = exec.Command("systemctl", "enable", "docara-lite.service").CombinedOutput()
		res.OK, res.Changed, res.BackupPath = true, true, bak
		res.Status = probeLocalPersistence(cfgPath, vaultURL)
		res.Message = "تم تثبيت وتفعيل خدمة systemd بنجاح (/etc/systemd/system/docara-lite.service)."
		return res

	case "asus-jffs", "padavan-storage", "rc-local", "vendor-hook":
		launcherPath := st.LauncherPath
		if launcherPath == "" {
			res.Message = "لم يتم العثور على مسار تخزين دائم قابل للكتابة."
			return res
		}
		launcherBody, err := buildPersistLauncher(cfgPath, vaultURL, st.BinaryPath)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		if _, err := writeFileAtomicVerified(launcherPath, launcherBody, 0755, true); err != nil {
			res.Message = err.Error()
			return res
		}
		hookLine, err := buildNonBlockingHookLine(launcherPath)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		existingBytes, _ := os.ReadFile(st.TargetPath)
		updated := injectPersistBlock(string(existingBytes), hookLine)
		bak, err := writeFileAtomicVerified(st.TargetPath, updated, 0755, true)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		res.OK, res.Changed, res.BackupPath = true, true, bak
		res.Status = probeLocalPersistence(cfgPath, vaultURL)
		res.Message = fmt.Sprintf("تم التثبيت الآمن بنجاح (%s ➔ %s).", st.TargetPath, launcherPath)
		return res

	case "jffs2-rootfs-optin":
		launcherPath := st.LauncherPath
		if launcherPath == "" {
			res.Message = "لم يتم العثور على بارتيشن دائم لملف الإقلاع."
			return res
		}
		launcherBody, err := buildPersistLauncher(cfgPath, vaultURL, st.BinaryPath)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		if _, err := writeFileAtomicVerified(launcherPath, launcherBody, 0755, true); err != nil {
			res.Message = err.Error()
			return res
		}
		hookLine, err := buildNonBlockingHookLine(launcherPath)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		remountedRW := false
		if st.RootReadOnly {
			if err := runMountRemount(true); err != nil {
				res.Message = err.Error()
				return res
			}
			remountedRW = true
			defer func() {
				if remountedRW {
					syscall.Sync()
					_ = runMountRemount(false)
				}
			}()
		}
		existingBytes, err := os.ReadFile("/etc/init.d/rcS")
		if err != nil {
			res.Message = fmt.Sprintf("تعذّر قراءة /etc/init.d/rcS: %v", err)
			return res
		}
		updated := injectPersistBlock(string(existingBytes), hookLine)
		bak, err := writeFileAtomicVerified("/etc/init.d/rcS", updated, 0755, true)
		if err != nil {
			res.Message = err.Error()
			return res
		}
		if remountedRW {
			syscall.Sync()
			_ = runMountRemount(false)
			remountedRW = false
		}
		res.OK, res.Changed, res.BackupPath = true, true, bak
		res.Status = probeLocalPersistence(cfgPath, vaultURL)
		res.Message = fmt.Sprintf("تم تثبيت خطاف الإقلاع الآمن على /etc/init.d/rcS ➔ %s وإعادة قفل الفلاش (ro).", launcherPath)
		return res
	}

	res.Message = "وضع الاستمرارية غير مدعوم للتثبيت التلقائي: " + st.Mode
	return res
}

func uninstallLocalPersistence(cfgPath, vaultURL string, allowRootfs bool) PersistenceResult {
	st := probeLocalPersistence(cfgPath, vaultURL)
	res := PersistenceResult{Action: "uninstall", Status: st}

	if !st.ManagedByDocara {
		res.OK = false
		res.Message = "لا يوجد تثبيت مُدار بواسطة DOCARA-Lite لإزالته (الملفات الخارجية لا تُمس تلقائياً حفاظاً على استقرار الراوتر)."
		return res
	}
	if st.Tier == 3 && !allowRootfs {
		res.OK = false
		res.Message = "إزالة خطاف Tier 3 من /etc/init.d/rcS تتطلب تفعيل -allow-rootfs صراحةً."
		return res
	}

	switch st.Mode {
	case "openwrt-procd":
		_, _ = exec.Command("/etc/init.d/docara_lite", "disable").CombinedOutput()
		_ = os.Remove("/etc/init.d/docara_lite")
		syscall.Sync()
		res.OK, res.Changed = true, true
		res.Status = probeLocalPersistence(cfgPath, vaultURL)
		res.Message = "تمت إزالة خدمة OpenWrt procd بنجاح."
		return res

	case "systemd":
		_, _ = exec.Command("systemctl", "disable", "docara-lite.service").CombinedOutput()
		_ = os.Remove("/etc/systemd/system/docara-lite.service")
		_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
		syscall.Sync()
		res.OK, res.Changed = true, true
		res.Status = probeLocalPersistence(cfgPath, vaultURL)
		res.Message = "تمت إزالة خدمة systemd بنجاح."
		return res

	case "asus-jffs", "padavan-storage", "rc-local", "vendor-hook", "jffs2-rootfs-optin":
		remountedRW := false
		if st.Tier == 3 && st.RootReadOnly {
			if err := runMountRemount(true); err != nil {
				res.Message = err.Error()
				return res
			}
			remountedRW = true
			defer func() {
				if remountedRW {
					syscall.Sync()
					_ = runMountRemount(false)
				}
			}()
		}
		if b, err := os.ReadFile(st.TargetPath); err == nil {
			cleaned := removePersistBlock(string(b))
			if _, err := writeFileAtomicVerified(st.TargetPath, cleaned, 0755, true); err != nil {
				res.Message = err.Error()
				return res
			}
		}
		if st.LauncherPath != "" && strings.HasSuffix(st.LauncherPath, "/docara_boot.sh") {
			_ = os.Remove(st.LauncherPath)
		}
		syscall.Sync()
		if remountedRW {
			_ = runMountRemount(false)
			remountedRW = false
		}
		res.OK, res.Changed = true, true
		res.Status = probeLocalPersistence(cfgPath, vaultURL)
		res.Message = fmt.Sprintf("تمت إزالة خطاف DOCARA-Lite من %s بنجاح.", st.TargetPath)
		return res
	}

	res.Message = "تعذّرت إزالة التثبيت للوضع: " + st.Mode
	return res
}
