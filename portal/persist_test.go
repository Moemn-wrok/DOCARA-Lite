package main

import (
	"strings"
	"testing"
)

func TestPersist_VodafoneH1601PV9_UID500_DualAndSingle(t *testing.T) {
	mounts := "/dev/root / jffs2 ro,relatime 0 0\n" +
		"tmpfs /var tmpfs rw,relatime,size=51200k 0 0\n" +
		"/dev/mtdblock5 /defcfg jffs2 rw,relatime 0 0\n"

	// Dual-router mode (Vault configured) -> Tier 4 vault-managed
	dual := evaluatePersistence(PersistEnvSnapshot{
		OS:         "linux",
		EUID:       500,
		VaultURL:   "http://10.0.0.2:9090",
		MountsRaw:  mounts,
		RootFreeKB: 0,
	})
	if dual.Tier != 4 || dual.Mode != "vault-managed" || !dual.Installed || !dual.ManagedByVault || dual.CanAutoInstall {
		t.Fatalf("unexpected H1601P dual status: %+v", dual)
	}

	// Single-router mode (no Vault) -> Tier 4 volatile-ram + AutoWakeRecommended
	single := evaluatePersistence(PersistEnvSnapshot{
		OS:         "linux",
		EUID:       500,
		VaultURL:   "",
		MountsRaw:  mounts,
		RootFreeKB: 0,
	})
	if single.Tier != 4 || single.Mode != "volatile-ram" || single.Installed || !single.AutoWakeRecommended || single.CanAutoInstall {
		t.Fatalf("unexpected H1601P single status: %+v", single)
	}
}

func TestPersist_WEF670L_ExistingHookAndStockTier3(t *testing.T) {
	mounts := "/dev/root / jffs2 ro,relatime 0 0\n" +
		"/dev/mtdblock5 /userconfig jffs2 rw,relatime 0 0\n"

	// Live WE F670L with existing watchdog hook in /etc/init.d/rcS -> Tier 2 Installed
	liveWE := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    mounts,
		RootFreeKB:   9488,
		WritableDirs: map[string]bool{"/userconfig": true},
		DirFreeKB:    map[string]uint64{"/userconfig": 7128},
		ExistingFiles: map[string]string{
			"/etc/init.d/rcS":         "#!/bin/sh\n[ -f /userconfig/watchdog.sh ] && /bin/sh /userconfig/watchdog.sh &\n",
			"/userconfig/watchdog.sh": "#!/bin/sh\necho watchdog\n",
		},
	})
	if liveWE.Tier != 2 || liveWE.Mode != "existing-hook" || !liveWE.Installed || liveWE.LauncherPath != "/userconfig/watchdog.sh" {
		t.Fatalf("unexpected live WE F670L status: %+v", liveWE)
	}

	// Stock WE F670L (no hook yet, rootfs jffs2 ro with 9488 KB free) -> Tier 3 opt-in ONLY
	stockWE := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    mounts,
		RootFreeKB:   9488,
		WritableDirs: map[string]bool{"/userconfig": true},
		DirFreeKB:    map[string]uint64{"/userconfig": 7128},
		ExistingFiles: map[string]string{
			"/etc/init.d/rcS": "#!/bin/sh\npc&\n",
		},
	})
	if stockWE.Tier != 3 || stockWE.Mode != "jffs2-rootfs-optin" || stockWE.CanAutoInstall || !stockWE.RequiresRootfsOptIn || len(stockWE.Warnings) != 0 {
		t.Fatalf("unexpected stock WE F670L Tier 3 status: %+v", stockWE)
	}

	// Low free flash (<512 KB) must emit warning guard
	lowFlash := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    mounts,
		RootFreeKB:   120,
		WritableDirs: map[string]bool{"/userconfig": true},
		DirFreeKB:    map[string]uint64{"/userconfig": 2048},
		ExistingFiles: map[string]string{
			"/etc/init.d/rcS": "#!/bin/sh\npc&\n",
		},
	})
	if lowFlash.Tier != 3 || len(lowFlash.Warnings) == 0 {
		t.Fatalf("low flash must warn and guard against write: %+v", lowFlash)
	}
}

func TestPersist_Tier1_OpenWrtSystemdAsusRcLocal(t *testing.T) {
	openwrt := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    "overlayfs:/overlay / overlay rw,noatime 0 0\n",
		HasRcCommon:  true,
		WritableDirs: map[string]bool{"/etc/init.d": true},
	})
	if openwrt.Tier != 1 || openwrt.Mode != "openwrt-procd" || !openwrt.CanAutoInstall {
		t.Fatalf("unexpected OpenWrt status: %+v", openwrt)
	}

	sysd := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    "/dev/mmcblk0p2 / ext4 rw,relatime 0 0\n",
		HasSystemctl: true,
		WritableDirs: map[string]bool{"/etc/systemd/system": true},
	})
	if sysd.Tier != 1 || sysd.Mode != "systemd" || !sysd.CanAutoInstall {
		t.Fatalf("unexpected systemd status: %+v", sysd)
	}

	asus := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    "/dev/root / squashfs ro 0 0\n/dev/mtdblock4 /jffs jffs2 rw 0 0\n",
		WritableDirs: map[string]bool{"/jffs/scripts": true},
	})
	if asus.Tier != 1 || asus.Mode != "asus-jffs" || !asus.CanAutoInstall {
		t.Fatalf("unexpected Asuswrt-Merlin status: %+v", asus)
	}

	rcLocal := evaluatePersistence(PersistEnvSnapshot{
		OS:            "linux",
		EUID:          0,
		MountsRaw:     "/dev/sda1 / ext4 rw 0 0\n",
		WritableDirs:  map[string]bool{"/etc": true, "/etc/docara": true},
		ExistingFiles: map[string]string{"/etc/rc.local": "#!/bin/sh\nexit 0\n"},
	})
	if rcLocal.Tier != 1 || rcLocal.Mode != "rc-local" || !rcLocal.CanAutoInstall {
		t.Fatalf("unexpected rc.local status: %+v", rcLocal)
	}
}

func TestPersist_MarkerInjectionIdempotencyAndExitZero(t *testing.T) {
	hook, err := buildNonBlockingHookLine("/userconfig/docara_boot.sh")
	if err != nil {
		t.Fatalf("buildNonBlockingHookLine failed: %v", err)
	}

	// Case A: /etc/rc.local ending with exit 0
	orig := "#!/bin/sh\n# rc.local\n\nexit 0\n"
	once := injectPersistBlock(orig, hook)
	if !hasPersistManagedBlock(once) {
		t.Fatalf("expected managed block in injected output")
	}
	if strings.Index(once, persistMarkerEnd) > strings.LastIndex(once, "exit 0") {
		t.Fatalf("block must be placed BEFORE 'exit 0':\n%s", once)
	}
	if twice := injectPersistBlock(once, hook); twice != once {
		t.Fatalf("injectPersistBlock is not idempotent (rc.local):\nONCE:\n%q\nTWICE:\n%q", once, twice)
	}
	if removed := removePersistBlock(once); removed != orig {
		t.Fatalf("removePersistBlock did not restore exact original (rc.local):\nWANT:\n%q\nGOT:\n%q", orig, removed)
	}

	// Case B: /etc/init.d/rcS without exit 0
	rcS := "#!/bin/sh\npc&\n"
	rcSOnce := injectPersistBlock(rcS, hook)
	if rcSTwice := injectPersistBlock(rcSOnce, hook); rcSTwice != rcSOnce {
		t.Fatalf("injectPersistBlock is not idempotent (rcS):\nONCE:\n%q\nTWICE:\n%q", rcSOnce, rcSTwice)
	}
	if rcSRemoved := removePersistBlock(rcSOnce); rcSRemoved != rcS {
		t.Fatalf("removePersistBlock did not restore exact original (rcS):\nWANT:\n%q\nGOT:\n%q", rcS, rcSRemoved)
	}
}

func TestPersist_PathSanitizerAndAutoWakeSecurity(t *testing.T) {
	for _, bad := range []string{
		"",
		"relative/path",
		"/etc/../shadow",
		"/var/apps/a;rm -rf /",
		"/var/apps/a$(id)",
		"/var/apps/a`id`",
		"/var/apps/a\nid",
	} {
		if err := validateSafePersistPath(bad); err == nil {
			t.Fatalf("unsafe path %q must be rejected", bad)
		}
	}
	if err := validateSafePersistPath("/userconfig/docara_boot.sh"); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}

	ps1 := generateAutoWakePS1("10.0.0.1", 8080, "")
	if !strings.Contains(ps1, "Export-Clixml") || !strings.Contains(ps1, "10.0.0.1") {
		t.Fatalf("PS1 Auto-Wake missing DPAPI or IP")
	}
	if strings.Contains(ps1, "SamplePass#99") {
		t.Fatalf("Auto-Wake script must NEVER embed any password")
	}

	sh := generateAutoWakeSH("bad-ip", 8080)
	if !strings.Contains(sh, "10.0.0.1") || !strings.Contains(sh, "chmod 600") {
		t.Fatalf("POSIX Auto-Wake fallback IP or chmod 600 guard missing")
	}
}

func TestPersist_GeneratorsVendorHookAndSquashFS(t *testing.T) {
	// 1. Launcher, procd, systemd generators + injection guards
	l, err := buildPersistLauncher("/mnt/usb1_1/apps/config.json", "http://10.0.0.2:9090", "/mnt/usb1_1/apps/docara_portal")
	if err != nil || !strings.Contains(l, "overcommit_memory") || !strings.Contains(l, "-vault 'http://10.0.0.2:9090'") || strings.Contains(l, "start_single.sh") {
		t.Fatalf("buildPersistLauncher unexpected: err=%v body=%q", err, l)
	}
	if _, err := buildPersistLauncher("/etc/config.json", "http://10.0.0.2;id", ""); err == nil {
		t.Fatalf("unsafe vaultURL must be rejected in buildPersistLauncher")
	}
	pSvc, err := buildProcdInitScript("/etc/docara/config.json", "", "/usr/bin/docara_portal")
	if err != nil || !strings.Contains(pSvc, "USE_PROCD=1") || !strings.Contains(pSvc, "procd_set_param respawn") {
		t.Fatalf("buildProcdInitScript unexpected: err=%v", err)
	}
	sUnit, err := buildSystemdUnit("/etc/docara/config.json", "http://10.0.0.2:9090", "/usr/local/bin/docara_portal")
	if err != nil || !strings.Contains(sUnit, "ExecStart=/usr/local/bin/docara_portal") || !strings.Contains(sUnit, "-vault http://10.0.0.2:9090") {
		t.Fatalf("buildSystemdUnit unexpected: err=%v", err)
	}

	// 2. Tier 2 vendor-hook: pre-install & post-install managed block
	mounts := "/dev/root / squashfs ro 0 0\n/dev/mtdblock5 /userconfig jffs2 rw 0 0\n"
	preVH := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    mounts,
		WritableDirs: map[string]bool{"/userconfig": true},
		DirFreeKB:    map[string]uint64{"/userconfig": 4096},
		ExistingFiles: map[string]string{
			"/etc/init.d/rcS":         "#!/bin/sh\n[ -x /userconfig/postboot.sh ] && /userconfig/postboot.sh\n",
			"/userconfig/postboot.sh": "#!/bin/sh\n",
		},
	})
	if preVH.Tier != 2 || preVH.Mode != "vendor-hook" || !preVH.CanAutoInstall || preVH.Installed {
		t.Fatalf("unexpected Tier 2 pre-install vendor-hook: %+v", preVH)
	}

	hookLine, _ := buildNonBlockingHookLine("/userconfig/docara_boot.sh")
	postVH := evaluatePersistence(PersistEnvSnapshot{
		OS:           "linux",
		EUID:         0,
		MountsRaw:    mounts,
		WritableDirs: map[string]bool{"/userconfig": true},
		ExistingFiles: map[string]string{
			"/etc/init.d/rcS":         "#!/bin/sh\n[ -x /userconfig/postboot.sh ] && /userconfig/postboot.sh\n",
			"/userconfig/postboot.sh": injectPersistBlock("#!/bin/sh\n", hookLine),
		},
	})
	if postVH.Tier != 2 || postVH.Mode != "vendor-hook" || !postVH.Installed || !postVH.ManagedByDocara {
		t.Fatalf("unexpected Tier 2 post-install vendor-hook: %+v", postVH)
	}

	// 3. Tier 4 SquashFS ro with uid=0 and no writable boot hook
	sqSingle := evaluatePersistence(PersistEnvSnapshot{
		OS:        "linux",
		EUID:      0,
		MountsRaw: "/dev/root / squashfs ro 0 0\n",
	})
	if sqSingle.Tier != 4 || sqSingle.Mode != "volatile-ram" || !sqSingle.AutoWakeRecommended || sqSingle.CanAutoInstall {
		t.Fatalf("unexpected SquashFS Tier 4 single status: %+v", sqSingle)
	}
	sqVault := evaluatePersistence(PersistEnvSnapshot{
		OS:        "linux",
		EUID:      0,
		VaultURL:  "http://10.0.0.2:9090",
		MountsRaw: "/dev/root / squashfs ro 0 0\n",
	})
	if sqVault.Tier != 4 || sqVault.Mode != "vault-managed" || !sqVault.Installed || !sqVault.ManagedByVault {
		t.Fatalf("unexpected SquashFS Tier 4 vault status: %+v", sqVault)
	}
}
