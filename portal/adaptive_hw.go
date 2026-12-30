// DOCARA-Lite — Runtime Hardware/Kernel Capability Probe & Multi-Vendor Offload Executor
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func binExists(name string) bool {
	if _, err := exec.LookPath(name); err == nil {
		return true
	}
	for _, dir := range []string{"/sbin", "/usr/sbin", "/bin", "/usr/bin"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// resolveHostLANIface verifies the configured LAN interface exists in /sys/class/net;
// if missing on a non-br0 router, auto-detects the interface owning routerIP.
func resolveHostLANIface(configured, routerIP string) string {
	cfg := strings.TrimSpace(configured)
	if cfg != "" && pathExists("/sys/class/net/"+cfg) {
		return cfg
	}
	targetIP := net.ParseIP(strings.TrimSpace(routerIP)).To4()
	if targetIP != nil {
		if ifaces, err := net.Interfaces(); err == nil {
			for _, ifi := range ifaces {
				if (ifi.Flags & net.FlagLoopback) != 0 {
					continue
				}
				addrs, err := ifi.Addrs()
				if err != nil {
					continue
				}
				for _, a := range addrs {
					if ipn, ok := a.(*net.IPNet); ok {
						if v4 := ipn.IP.To4(); v4 != nil && v4.Equal(targetIP) {
							return ifi.Name
						}
					}
				}
			}
		}
	}
	if cfg != "" {
		return cfg
	}
	return "br0"
}

func runOffloadSteps(steps []offloadStep, isBoot bool) int {
	okCount := 0
	for _, st := range steps {
		if st.BootOnly && !isBoot {
			continue
		}
		switch st.Kind {
		case "write":
			if err := os.WriteFile(st.Path, []byte(st.Content), 0644); err == nil {
				okCount++
			}
		case "cmd":
			if _, err := runCmdTimeout(4*time.Second, st.Bin, st.Args...); err == nil {
				okCount++
			}
		}
	}
	return okCount
}

// readGenericTempSensor probes standard Linux thermal zones and Broadcom/generic procfs sensors
// when ZTE /proc/tempsensor is not present.
func readGenericTempSensor() (int, string, bool) {
	if matches, err := filepath.Glob("/sys/class/thermal/thermal_zone*/temp"); err == nil {
		for _, m := range matches {
			if b, err := os.ReadFile(m); err == nil {
				if tc, ok := parseGenericTempValue(string(b)); ok {
					return tc, m, true
				}
			}
		}
	}
	for _, p := range []string{
		"/proc/dmu/temperature",
		"/sys/class/hwmon/hwmon0/temp1_input",
		"/sys/class/hwmon/hwmon1/temp1_input",
	} {
		if b, err := os.ReadFile(p); err == nil {
			if tc, ok := parseGenericTempValue(string(b)); ok {
				return tc, p, true
			}
		}
	}
	return 0, "", false
}

func probeActiveIptablesCaps(caps *PlatformCaps) {
	const tmpFilter = "DOCARA_PRB_FLT"
	const tmpNat = "DOCARA_PRB_NAT"

	// Cleanup any leftovers first
	_, _ = runIPT("-F", tmpFilter)
	_, _ = runIPT("-X", tmpFilter)
	_, _ = runIPT("-t", "nat", "-F", tmpNat)
	_, _ = runIPT("-t", "nat", "-X", tmpNat)

	defer func() {
		_, _ = runIPT("-F", tmpFilter)
		_, _ = runIPT("-X", tmpFilter)
		_, _ = runIPT("-t", "nat", "-F", tmpNat)
		_, _ = runIPT("-t", "nat", "-X", tmpNat)
	}()

	// 1. Filter probes: -m mac, -j REJECT, -m hashlimit (bytes -> packets)
	if _, err := runIPT("-N", tmpFilter); err == nil {
		_, errMac := runIPT("-A", tmpFilter, "-m", "mac", "--mac-source", "00:11:22:33:44:55", "-j", "RETURN")
		caps.IPTMacMatchOK = (errMac == nil)
		if !caps.IPTMacMatchOK {
			caps.Warnings = append(caps.Warnings, "iptables -m mac unavailable: using IP-only authorization fallback")
		}

		_, errRej := runIPT("-A", tmpFilter, "-p", "udp", "--dport", "443", "-j", "REJECT")
		caps.IPTRejectOK = (errRej == nil)

		if _, errHLB := runIPT("-A", tmpFilter, "-m", "hashlimit",
			"--hashlimit-above", "125kb/sec", "--hashlimit-burst", "64kb",
			"--hashlimit-mode", "srcip", "--hashlimit-name", "docara_prb", "-j", "DROP"); errHLB == nil {
			caps.IPTHashlimitMode = "bytes"
		} else if _, errHLP := runIPT("-A", tmpFilter, "-m", "hashlimit",
			"--hashlimit-above", "100/sec", "--hashlimit-burst", "50",
			"--hashlimit-mode", "srcip", "--hashlimit-name", "docara_prb", "-j", "DROP"); errHLP == nil {
			caps.IPTHashlimitMode = "packets"
		} else {
			caps.IPTHashlimitMode = ""
		}
	}

	// 2. NAT REDIRECT probe
	if _, err := runIPT("-t", "nat", "-N", tmpNat); err == nil {
		_, errRedir := runIPT("-t", "nat", "-A", tmpNat, "-p", "tcp", "--dport", "65530", "-j", "REDIRECT", "--to-ports", "65531")
		caps.IPTRedirectOK = (errRedir == nil)
		if !caps.IPTRedirectOK {
			caps.Warnings = append(caps.Warnings, "iptables nat REDIRECT unavailable: switching QoS to kernel hashlimit fallback")
		}
	}
}

func (p *Portal) probeAndInitPlatform() {
	caps := defaultPlatformCaps()
	caps.Arch = runtime.GOARCH
	caps.LANIface = p.cfg.LanIface

	probePaths := []string{
		"/proc/zte/sys/ffe/ffeinfo",
		"/proc/zte/sys/ffe/cmd",
		"/proc/fcache",
		"/proc/tc3162/hwnat_off",
		"/proc/hwnat/hwnat_enable",
		"/sys/kernel/debug/hwnat/hwnat_enable",
		"/proc/sys/net/netfilter/nf_conntrack_fastnat",
		"/proc/fast_nat",
		"/proc/net/fast_nat",
	}
	foundPaths := make(map[string]bool, len(probePaths))
	for _, pp := range probePaths {
		if pathExists(pp) {
			foundPaths[pp] = true
		}
	}

	probeBins := []string{
		"tc", "sendcmd", "ip6tables", "fcctl", "fc", "archerctl",
		"ethswctl", "wl", "iwconfig", "wlandiagcli", "brctl",
	}
	foundBins := make(map[string]bool, len(probeBins))
	for _, b := range probeBins {
		if binExists(b) {
			foundBins[b] = true
		}
	}

	cpuRaw := ""
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		cpuRaw = string(b)
	}
	caps.Vendor = detectSoCVendorPure(cpuRaw, foundPaths, foundBins)
	caps.TCBinFound = foundBins["tc"]
	caps.SendcmdFound = foundBins["sendcmd"]

	switch {
	case foundBins["sendcmd"]:
		caps.SwitchTool = "switch_mgr"
	case foundBins["ethswctl"]:
		caps.SwitchTool = "ethswctl"
	default:
		caps.SwitchTool = "sysfs"
	}
	switch {
	case foundBins["wlandiagcli"]:
		caps.WiFiTool = "wlandiagcli"
	case foundBins["iwconfig"]:
		caps.WiFiTool = "iwconfig"
	case foundBins["wl"]:
		caps.WiFiTool = "wl"
	default:
		caps.WiFiTool = "sysfs"
	}

	plan, handlers := buildOffloadPlan(foundPaths, foundBins)
	caps.OffloadHandlers = handlers

	if !p.dryRun {
		if len(plan) > 0 {
			okCnt := runOffloadSteps(plan, true)
			caps.OffloadDisabled = (okCnt > 0)
		}
		probeActiveIptablesCaps(&caps)

		if raw6, err := os.ReadFile("/proc/net/if_inet6"); err == nil {
			caps.IPv6GlobalActive = hasGlobalIPv6FromProc(string(raw6))
		}
		if caps.IPv6GlobalActive && foundBins["ip6tables"] {
			if _, err := runCmdTimeout(4*time.Second, "ip6tables", "-L", "FORWARD", "-n"); err == nil {
				caps.IPv6GuardActive = true
			} else {
				caps.Warnings = append(caps.Warnings, "Global IPv6 detected but ip6tables FORWARD failed")
			}
		}

		caps.WANIface = p.detectWANIface()
		switch {
		case caps.IPTRedirectOK && caps.IPTHashlimitMode != "":
			caps.QoSMode = "go-shaper+udp-hashlimit"
		case caps.IPTRedirectOK:
			caps.QoSMode = "go-shaper"
		case caps.IPTHashlimitMode != "":
			caps.QoSMode = "hashlimit-fallback"
		default:
			caps.QoSMode = "limited"
			caps.Warnings = append(caps.Warnings, "Neither nat REDIRECT nor iptables hashlimit supported by kernel")
		}
	} else {
		caps.QoSMode = "dry-run"
	}

	p.mu.Lock()
	p.caps = caps
	p.offloadPlan = plan
	if caps.WANIface != "" {
		p.wanIface = caps.WANIface
	}
	p.mu.Unlock()

	offStr := "none"
	if len(caps.OffloadHandlers) > 0 {
		offStr = strings.Join(caps.OffloadHandlers, "+")
	}
	log.Printf("Adaptive Platform Probe: vendor=%s arch=%s lan=%s wan=%s offload=%s(ok=%v) ipt[mac=%v reject=%v redir=%v hl=%s] ipv6_guard=%v qos=%s",
		caps.Vendor, caps.Arch, caps.LANIface, caps.WANIface, offStr, caps.OffloadDisabled,
		caps.IPTMacMatchOK, caps.IPTRejectOK, caps.IPTRedirectOK, caps.IPTHashlimitMode,
		caps.IPv6GuardActive, caps.QoSMode)
	if len(caps.Warnings) > 0 {
		log.Printf("Adaptive Platform Warnings: %s", strings.Join(caps.Warnings, " | "))
	}
}

func runIP6T(args ...string) (string, error) {
	return runCmdTimeout(8*time.Second, "ip6tables", args...)
}

func delIP6TAll(args ...string) {
	for i := 0; i < 8; i++ {
		if _, err := runIP6T(args...); err != nil {
			break
		}
	}
}

func (p *Portal) cleanupIPv6GuardFW(lan string) {
	if !p.caps.IPv6GuardActive || lan == "" {
		return
	}
	delIP6TAll("-D", "FORWARD", "-i", lan, "!", "-o", lan, "-j", "DOCARA_FWD6")
	_, _ = runIP6T("-F", "DOCARA_FWD6")
	_, _ = runIP6T("-X", "DOCARA_FWD6")
}

// setupIPv6GuardFW blocks unauthorized/unshaped forwarded IPv6 on dual-stack routers
// (while preserving bypass_macs) so clients cannot evade IPv4 quota & speed shaping via IPv6.
func (p *Portal) setupIPv6GuardFW(snap fwSetupSnap) {
	if !p.caps.IPv6GuardActive || snap.lan == "" {
		return
	}
	p.cleanupIPv6GuardFW(snap.lan)
	if _, err := runIP6T("-N", "DOCARA_FWD6"); err != nil {
		return
	}
	if p.caps.IPTMacMatchOK {
		seen := make(map[string]bool)
		for _, mac := range snap.bypassMACs {
			mac = strings.ToUpper(strings.TrimSpace(mac))
			if mac != "" && !seen[mac] {
				seen[mac] = true
				_, _ = runIP6T("-A", "DOCARA_FWD6", "-m", "mac", "--mac-source", mac, "-j", "ACCEPT")
			}
		}
	}
	_, _ = runIP6T("-A", "DOCARA_FWD6", "-j", "DROP")
	if _, err := runIP6T("-I", "FORWARD", "1", "-i", snap.lan, "!", "-o", snap.lan, "-j", "DOCARA_FWD6"); err != nil {
		log.Printf("WARNING: ip6tables guard hook failed: %v", err)
	}
}

func (p *Portal) checkIPv6GuardHook() bool {
	if !p.caps.IPv6GuardActive {
		return true
	}
	out, err := runIP6T("-L", "FORWARD", "-n")
	if err != nil {
		return true
	}
	return sliceHas(topChainTargets(out, 2), "DOCARA_FWD6")
}

// Helper for safe logging of adaptive fallback events without flooding logs.
func (p *Portal) logOrigDstErrorOnce(err error) {
	if err != nil && p.origDstErrLogged.CompareAndSwap(false, true) {
		log.Printf("WARNING: SO_ORIGINAL_DST failed (%v) — verify kernel nf_conntrack_ipv4 / xt_REDIRECT support", err)
		p.mu.Lock()
		p.logEventLocked("vf", "firewall", "warn", "فشل قراءة الوجهة الأصلية (SO_ORIGINAL_DST)", fmt.Sprintf("%v", err))
		p.mu.Unlock()
	}
}
