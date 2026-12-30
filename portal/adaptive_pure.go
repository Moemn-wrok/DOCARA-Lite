// DOCARA-Lite — Adaptive Multi-Router Capability & Hardware Offload Engine (Pure Logic)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"fmt"
	"math"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// PlatformCaps summarizes runtime-probed hardware, kernel, and firewall capabilities.
type PlatformCaps struct {
	Vendor           string   `json:"vendor"`
	Arch             string   `json:"arch"`
	LANIface         string   `json:"lan_iface"`
	WANIface         string   `json:"wan_iface"`
	OffloadHandlers  []string `json:"offload_handlers"`
	OffloadDisabled  bool     `json:"offload_disabled"`
	IPTMacMatchOK    bool     `json:"ipt_mac_ok"`
	IPTRejectOK      bool     `json:"ipt_reject_ok"`
	IPTRedirectOK    bool     `json:"ipt_redirect_ok"`
	IPTHashlimitMode string   `json:"ipt_hashlimit_mode"` // "bytes", "packets", or ""
	IPv6GlobalActive bool     `json:"ipv6_global_active"`
	IPv6GuardActive  bool     `json:"ipv6_guard_active"`
	TCBinFound       bool     `json:"tc_bin_found"`
	SendcmdFound     bool     `json:"sendcmd_found"`
	SwitchTool       string   `json:"switch_tool"`
	WiFiTool         string   `json:"wifi_tool"`
	QoSMode          string   `json:"qos_mode"`
	Warnings         []string `json:"warnings,omitempty"`
}

type offloadStep struct {
	Handler  string // e.g. "zte_ffe", "broadcom_fc", "mtk_hwnat", "fast_nat"
	Kind     string // "write" or "cmd"
	Path     string
	Content  string
	Bin      string
	Args     []string
	BootOnly bool // true for destructive flush commands (run once at boot, never in 20s watchdog)
}

func defaultPlatformCaps() PlatformCaps {
	return PlatformCaps{
		Vendor:        "Generic-Linux",
		Arch:          runtime.GOARCH,
		IPTMacMatchOK: true,
		IPTRejectOK:   true,
		IPTRedirectOK: true,
		QoSMode:       "go-shaper",
	}
}

// parseProcNetRouteDefault parses Linux /proc/net/route and returns the active default-route interface
// (supporting ppp0, ppp0.1, ptm0.1, nas0_0, eth0.2, idm1, etc. with zero subprocess forks).
func parseProcNetRouteDefault(raw string) string {
	type cand struct {
		iface   string
		hasGW   bool
		metric  int
		orderNo int
	}
	var cands []cand
	lines := strings.Split(raw, "\n")
	for i, ln := range lines {
		if i == 0 {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 8 {
			continue
		}
		iface := f[0]
		dest := f[1]
		mask := f[7]
		if dest != "00000000" || mask != "00000000" || iface == "" || iface == "lo" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || (flags&0x1) == 0 { // RTF_UP required
			continue
		}
		metric, _ := strconv.Atoi(f[6])
		cands = append(cands, cand{
			iface:   iface,
			hasGW:   (flags & 0x2) != 0,
			metric:  metric,
			orderNo: i,
		})
	}
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].metric != cands[j].metric {
			return cands[i].metric < cands[j].metric
		}
		if cands[i].hasGW != cands[j].hasGW {
			return cands[i].hasGW
		}
		return cands[i].orderNo < cands[j].orderNo
	})
	return cands[0].iface
}

// parseProcNetDevWANFallback selects the most likely WAN interface from /proc/net/dev
// when the default route is temporarily absent (e.g. PPPoE reconnecting).
func parseProcNetDevWANFallback(raw, lanIface string) string {
	var bestPPP, bestPTM, bestNAS, bestOther string
	for _, ln := range strings.Split(raw, "\n") {
		idx := strings.IndexByte(ln, ':')
		if idx <= 0 {
			continue
		}
		ifn := strings.TrimSpace(ln[:idx])
		if ifn == "" || ifn == "lo" || ifn == lanIface {
			continue
		}
		low := strings.ToLower(ifn)
		if strings.HasPrefix(low, "br") || strings.HasPrefix(low, "wlan") ||
			strings.HasPrefix(low, "wl") || strings.HasPrefix(low, "ra") ||
			strings.HasPrefix(low, "apcli") || strings.HasPrefix(low, "sit") ||
			strings.HasPrefix(low, "tun") || strings.HasPrefix(low, "docker") {
			continue
		}
		switch {
		case strings.HasPrefix(low, "ppp"):
			if bestPPP == "" {
				bestPPP = ifn
			}
		case strings.HasPrefix(low, "ptm"):
			if bestPTM == "" {
				bestPTM = ifn
			}
		case strings.HasPrefix(low, "nas"):
			if bestNAS == "" {
				bestNAS = ifn
			}
		case low == "idm1" || strings.HasPrefix(low, "wan"):
			if bestOther == "" {
				bestOther = ifn
			}
		}
	}
	if bestPPP != "" {
		return bestPPP
	}
	if bestPTM != "" {
		return bestPTM
	}
	if bestNAS != "" {
		return bestNAS
	}
	return bestOther
}

func detectSoCVendorPure(cpuinfo string, paths map[string]bool, bins map[string]bool) string {
	low := strings.ToLower(cpuinfo)
	if paths["/proc/zte/sys/ffe/ffeinfo"] || paths["/proc/zte/sys/ffe/cmd"] ||
		strings.Contains(low, "zx279") || strings.Contains(low, "sanechips") || strings.Contains(low, "zxic") {
		return "ZXIC"
	}
	if bins["fcctl"] || bins["fc"] || bins["archerctl"] || bins["ethswctl"] || bins["wl"] ||
		paths["/proc/fcache"] || strings.Contains(low, "broadcom") || strings.Contains(low, "bcm63") ||
		strings.Contains(low, "bcm68") || strings.Contains(low, "bcm96") {
		return "Broadcom"
	}
	if paths["/proc/tc3162/hwnat_off"] || paths["/proc/hwnat/hwnat_enable"] ||
		strings.Contains(low, "mediatek") || strings.Contains(low, "mt76") || strings.Contains(low, "mt79") ||
		strings.Contains(low, "econet") || strings.Contains(low, "en75") || strings.Contains(low, "tc3162") {
		return "MediaTek/EcoNet"
	}
	if paths["/proc/fast_nat"] || strings.Contains(low, "realtek") || strings.Contains(low, "rtl8") || strings.Contains(low, "rtl9") {
		return "Realtek"
	}
	return "Generic-Linux"
}

// buildOffloadPlan builds a deterministic, non-guessing list of hardware-offload disable steps
// strictly for procfs paths and binaries verified to exist on this router.
func buildOffloadPlan(paths map[string]bool, bins map[string]bool) ([]offloadStep, []string) {
	var steps []offloadStep
	var handlers []string
	seen := make(map[string]bool)
	addHandler := func(h string) {
		if !seen[h] {
			seen[h] = true
			handlers = append(handlers, h)
		}
	}

	// 1. ZTE Sanechips / ZXIC FFE + NPU (H1601P V9, F670L, etc.)
	if paths["/proc/zte/sys/ffe/ffeinfo"] {
		addHandler("zte_ffe")
		steps = append(steps, offloadStep{Handler: "zte_ffe", Kind: "write", Path: "/proc/zte/sys/ffe/ffeinfo", Content: "0\n"})
	}
	if paths["/proc/zte/sys/ffe/cmd"] {
		addHandler("zte_ffe")
		for _, c := range []string{
			"ffe 0", "npu 0", "ipv4_tcp 0", "ipv4_udp 0", "ipv4_mc 0",
			"ipv4_raw 0", "ipv6_tcp 0", "ipv6_udp 0", "ipv6_mc 0", "ipv6_raw 0", "local 0",
		} {
			steps = append(steps, offloadStep{Handler: "zte_ffe", Kind: "write", Path: "/proc/zte/sys/ffe/cmd", Content: c + "\n"})
		}
		steps = append(steps, offloadStep{Handler: "zte_ffe", Kind: "write", Path: "/proc/zte/sys/ffe/cmd", Content: "del all\n", BootOnly: true})
	}

	// 2. Broadcom Flow Cache & Runner/Archer (ZTE H188A Broadcom, H288A, etc.)
	if bins["fcctl"] {
		addHandler("broadcom_fc")
		steps = append(steps, offloadStep{Handler: "broadcom_fc", Kind: "cmd", Bin: "fcctl", Args: []string{"disable"}})
		steps = append(steps, offloadStep{Handler: "broadcom_fc", Kind: "cmd", Bin: "fcctl", Args: []string{"flush"}, BootOnly: true})
	} else if bins["fc"] {
		addHandler("broadcom_fc")
		steps = append(steps, offloadStep{Handler: "broadcom_fc", Kind: "cmd", Bin: "fc", Args: []string{"disable"}})
		steps = append(steps, offloadStep{Handler: "broadcom_fc", Kind: "cmd", Bin: "fc", Args: []string{"flush"}, BootOnly: true})
	}
	if bins["archerctl"] {
		addHandler("broadcom_archer")
		steps = append(steps, offloadStep{Handler: "broadcom_archer", Kind: "cmd", Bin: "archerctl", Args: []string{"disable"}})
	}

	// 3. MediaTek / EcoNet HWNAT (H188A EcoNet, H168N V3.5, H3600, etc.)
	if paths["/proc/tc3162/hwnat_off"] {
		addHandler("econet_hwnat")
		steps = append(steps, offloadStep{Handler: "econet_hwnat", Kind: "write", Path: "/proc/tc3162/hwnat_off", Content: "1\n"})
	}
	if paths["/proc/hwnat/hwnat_enable"] {
		addHandler("mtk_hwnat")
		steps = append(steps, offloadStep{Handler: "mtk_hwnat", Kind: "write", Path: "/proc/hwnat/hwnat_enable", Content: "0\n"})
	}
	if paths["/sys/kernel/debug/hwnat/hwnat_enable"] {
		addHandler("mtk_hwnat")
		steps = append(steps, offloadStep{Handler: "mtk_hwnat", Kind: "write", Path: "/sys/kernel/debug/hwnat/hwnat_enable", Content: "0\n"})
	}

	// 4. Generic Linux / Realtek FastNAT
	for _, p := range []string{
		"/proc/sys/net/netfilter/nf_conntrack_fastnat",
		"/proc/fast_nat",
		"/proc/net/fast_nat",
	} {
		if paths[p] {
			addHandler("fast_nat")
			steps = append(steps, offloadStep{Handler: "fast_nat", Kind: "write", Path: p, Content: "0\n"})
		}
	}

	return steps, handlers
}

// parseGenericTempValue parses millidegree (/sys/class/thermal/thermal_zone*/temp),
// raw integer/float Celsius, or labeled sensor lines (/proc/dmu/temperature, /proc/tempsensor).
func parseGenericTempValue(raw string) (int, bool) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return 0, false
	}
	// Single-line numeric value (sysfs thermal_zone or hwmon)
	if !strings.Contains(t, "\n") {
		clean := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(t, "C"), "°"))
		if v, err := strconv.ParseFloat(clean, 64); err == nil {
			if v >= 1000 && v < 160000 {
				v = v / 1000.0
			}
			iv := int(math.Round(v))
			if iv > 0 && iv < 150 {
				return iv, true
			}
		}
	}
	// Labeled lines (e.g. "Temper Value: 54", "CPU temp : 61.5 C", "Temperature: 58")
	for _, ln := range strings.Split(raw, "\n") {
		low := strings.ToLower(strings.TrimSpace(ln))
		if !strings.Contains(low, "temp") {
			continue
		}
		if idx := strings.IndexByte(ln, ':'); idx >= 0 {
			rest := strings.TrimSpace(ln[idx+1:])
			for _, tok := range strings.Fields(rest) {
				tok = strings.TrimRight(tok, "°Cc,;")
				if v, err := strconv.ParseFloat(tok, 64); err == nil {
					if v >= 1000 && v < 160000 {
						v = v / 1000.0
					}
					iv := int(math.Round(v))
					if iv > 0 && iv < 150 {
						return iv, true
					}
				}
			}
		}
	}
	return 0, false
}

// computeHashlimitRate formats iptables -m hashlimit --hashlimit-above & --hashlimit-burst
// for either byte-mode ("bytes": kb/sec) or packet-mode ("packets": /sec).
func computeHashlimitRate(mbps float64, mode string) (rateStr, burstStr string) {
	if mbps <= 0 {
		return "", ""
	}
	switch mode {
	case "bytes":
		// 1 Mbps = 125 KB/s
		kbps := int(math.Round(mbps * 125.0))
		if kbps < 16 {
			kbps = 16
		}
		burst := kbps / 2
		if burst < 32 {
			burst = 32
		}
		if burst > 512 {
			burst = 512
		}
		return fmt.Sprintf("%dkb/sec", kbps), fmt.Sprintf("%dkb", burst)
	case "packets":
		// Approximate 1250 bytes/packet (10 kbit/pkt) -> 1 Mbps ~= 100 pkt/sec
		pps := int(math.Round(mbps * 100.0))
		if pps < 8 {
			pps = 8
		}
		burst := pps / 2
		if burst < 16 {
			burst = 16
		}
		if burst > 256 {
			burst = 256
		}
		return fmt.Sprintf("%d/sec", pps), strconv.Itoa(burst)
	default:
		return "", ""
	}
}

// makeHashlimitName builds a collision-free <=11-char kernel hashlimit table name (max 15 chars in Linux).
func makeHashlimitName(dir, ipStr string) string {
	ip4 := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip4 == nil {
		return dir + "_unk"
	}
	return fmt.Sprintf("%s_%02x%02x%02x%02x", dir, ip4[0], ip4[1], ip4[2], ip4[3])
}

// hasGlobalIPv6FromProc checks /proc/net/if_inet6 for any active global-scope (00) non-loopback IPv6 address.
func hasGlobalIPv6FromProc(raw string) bool {
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 {
			continue
		}
		scope := f[3]
		ifname := f[5]
		if ifname == "lo" || scope != "00" {
			continue
		}
		// Ignore link-local fe80:: even if mis-scoped
		if strings.HasPrefix(strings.ToLower(f[0]), "fe80") {
			continue
		}
		return true
	}
	return false
}

func formatAdaptiveQoSLabel(caps PlatformCaps, vpnPort int) string {
	var base string
	switch caps.QoSMode {
	case "dry-run":
		return "dry-run"
	case "go-shaper+udp-hashlimit":
		base = fmt.Sprintf("Go-Shaper+UDP (:%d VPN | :%d Speed)", vpnPort, vpnPort+1)
	case "go-shaper":
		base = fmt.Sprintf("Go-Shaper (:%d VPN | :%d Speed)", vpnPort, vpnPort+1)
	case "hashlimit-fallback":
		base = fmt.Sprintf("Kernel-Hashlimit (%s)", caps.IPTHashlimitMode)
	default:
		base = fmt.Sprintf("Limited (:%d VPN | :%d Speed)", vpnPort, vpnPort+1)
	}
	// Keep standard ZXIC/H1601P label crisp; annotate non-ZXIC or offload-handled platforms clearly
	if caps.Vendor != "" && caps.Vendor != "ZXIC" && caps.Vendor != "Generic-Linux" {
		if len(caps.OffloadHandlers) > 0 {
			return fmt.Sprintf("%s [%s • %s]", base, caps.Vendor, strings.Join(caps.OffloadHandlers, "+"))
		}
		return fmt.Sprintf("%s [%s]", base, caps.Vendor)
	}
	return base
}

// formatSysfsLinkSpeed formats standard Linux /sys/class/net/<if>/speed (Mbps) and /duplex
// as a fallback when ZTE switch_mgr is unavailable (e.g. Broadcom/MediaTek/Generic routers).
func formatSysfsLinkSpeed(speedRaw, duplexRaw string) string {
	sp, err := strconv.Atoi(strings.TrimSpace(speedRaw))
	if err != nil || sp <= 0 || sp > 100000 {
		return ""
	}
	var label string
	if sp >= 2500 && sp%1000 == 0 {
		label = fmt.Sprintf("%d Gbps", sp/1000)
	} else if sp == 2500 {
		label = "2.5 Gbps"
	} else {
		label = fmt.Sprintf("%d Mbps", sp)
	}
	dp := strings.ToLower(strings.TrimSpace(duplexRaw))
	switch dp {
	case "full":
		label += " Full"
	case "half":
		label += " Half"
	}
	return label
}
