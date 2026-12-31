// DOCARA-Lite — Adaptive Topology Radar, Deep Telnet Profiler & Role Advisor (Pure Logic)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"fmt"
	"net"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	topologyProbeBegin = "__DOCARA_TOPO_PROBE_BEGIN__"
	topologyProbeEnd   = "__DOCARA_TOPO_PROBE_END__"
	topoStepOKPrefix   = "__DOCARA_SOK_"
	minPortalRAMMB     = 48  // below 48 MB total RAM: Portal cannot run reliably (AP only)
	compactPortalRAMMB = 112 // 48..112 MB (e.g. WE F670L 96 MB): requires compact-96m profile
	minVaultRAMMB      = 32  // below 32 MB total RAM: Vault not recommended
)

// TopoProbeStep represents one short, strictly read-only POSIX inspection step.
type TopoProbeStep struct {
	Section string
	Cmd     string
}

// TopologyPeer represents a LAN device discovered passively via ARP / DHCP and probed on TCP/23.
type TopologyPeer struct {
	IP         string `json:"ip"`
	MAC        string `json:"mac,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	Iface      string `json:"iface,omitempty"`
	Role       string `json:"role"` // "local_portal", "paired_vault", "candidate_router", "lan_host"
	TelnetOpen bool   `json:"telnet_open"`
	HTTPOpen   bool   `json:"http_open"`
	SameSubnet bool   `json:"same_subnet"`
	Note       string `json:"note,omitempty"`
}

// MemoryProfile recommends safe Go runtime & Portal limits for a target router's RAM.
type MemoryProfile struct {
	Name            string `json:"name"` // "standard", "compact-96m", "insufficient"
	GoMemLimitMB    int    `json:"go_mem_limit_mb"`
	MaxTotalTunnels int    `json:"max_total_tunnels"`
	EventLogMaxRAM  int    `json:"event_log_max_ram"`
	StopVaultNeeded bool   `json:"stop_vault_needed"`
	Summary         string `json:"summary"`
}

// NodeRoleAdvice gives deterministic, fact-based role eligibility and wiring steps for a profiled router.
type NodeRoleAdvice struct {
	RecommendedRole string   `json:"recommended_role"` // "primary_portal", "vault_watchdog", "managed_ap", "unsupported"
	CanBePortal     bool     `json:"can_be_portal"`
	CanBeVault      bool     `json:"can_be_vault"`
	CanBeManagedAP  bool     `json:"can_be_managed_ap"`
	PortalVerdict   string   `json:"portal_verdict"`
	VaultVerdict    string   `json:"vault_verdict"`
	APVerdict       string   `json:"ap_verdict"`
	Blockers        []string `json:"blockers,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	WiringSteps     []string `json:"wiring_steps,omitempty"`
}

// NodeProfile is the complete read-only hardware, OS, persistence, and role audit of a router.
type NodeProfile struct {
	IP               string            `json:"ip"`
	IsLocal          bool              `json:"is_local"`
	Reachable        bool              `json:"reachable"`
	Vendor           string            `json:"vendor"`
	Model            string            `json:"model,omitempty"`
	OSRelease        string            `json:"os_release,omitempty"`
	CPUModel         string            `json:"cpu_model"`
	CPUCores         int               `json:"cpu_cores"`
	UnameMachine     string            `json:"uname_machine"`
	KernelRelease    string            `json:"kernel_release"`
	BinaryTarget     string            `json:"binary_target"` // armv5, armv7, arm64, mips, mipsle, unsupported
	MatchesHostBin   bool              `json:"matches_host_bin"`
	RAMTotalMB       int               `json:"ram_total_mb"`
	RAMAvailMB       int               `json:"ram_avail_mb"`
	EUID             int               `json:"euid"`
	HasIPTNat        bool              `json:"has_ipt_nat"`
	HasIPTFwd        bool              `json:"has_ipt_fwd"`
	HasIP6Tables     bool              `json:"has_ip6tables"`
	HasNFT           bool              `json:"has_nft"`
	HasSendcmd       bool              `json:"has_sendcmd"`
	HasUCI           bool              `json:"has_uci"`
	HasNVRAM         bool              `json:"has_nvram"`
	HasTC            bool              `json:"has_tc"`
	HasWget          bool              `json:"has_wget"`
	HasCurl          bool              `json:"has_curl"`
	HasSHA256Sum     bool              `json:"has_sha256sum"`
	HasWANDefault    bool              `json:"has_wan_default"`
	WANIface         string            `json:"wan_iface,omitempty"`
	USBMounts        []string          `json:"usb_mounts,omitempty"`
	USBWritable      bool              `json:"usb_writable"`
	USBNoExec        bool              `json:"usb_noexec"`
	USBFreeKB        uint64            `json:"usb_free_kb"`
	VarFreeKB        uint64            `json:"var_free_kb"`
	TmpFreeKB        uint64            `json:"tmp_free_kb"`
	VarStalePortalKB uint64            `json:"var_stale_portal_kb"`
	VarVaultKB       uint64            `json:"var_vault_kb"`
	PortalRunning    bool              `json:"portal_running"`
	VaultRunning     bool              `json:"vault_running"`
	WatchdogRunning  bool              `json:"watchdog_running"`
	DHCPActive       bool              `json:"dhcp_active"`
	DHCPBackend      string            `json:"dhcp_backend,omitempty"`
	Persistence      PersistenceStatus `json:"persistence"`
	Memory           MemoryProfile     `json:"memory_profile"`
	Advice           NodeRoleAdvice    `json:"advice"`
}

// validateTopologyTargetIP enforces strict RFC1918 private unicast IPv4 (blocks public SSRF, loopback, multicast, broadcast).
func validateTopologyTargetIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("عنوان IP غير صالح: %q", raw)
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", fmt.Errorf("يُقبل عنوان IPv4 فقط: %q", raw)
	}
	if v4.IsLoopback() || v4.IsMulticast() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsUnspecified() {
		return "", fmt.Errorf("عنوان IP غير مسموح للفحص: %s", v4.String())
	}
	if v4[3] == 0 || v4[3] == 255 {
		return "", fmt.Errorf("لا يمكن فحص عنوان الشبكة أو البث: %s", v4.String())
	}
	is10 := v4[0] == 10
	is172 := v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31
	is192 := v4[0] == 192 && v4[1] == 168
	if !is10 && !is172 && !is192 {
		return "", fmt.Errorf("يُسمح فقط بفحص عناوين الشبكة المحلية الخاصة (RFC1918): %s", v4.String())
	}
	return v4.String(), nil
}

func sameSlash24(ipA, ipB string) bool {
	a := net.ParseIP(strings.TrimSpace(ipA)).To4()
	b := net.ParseIP(strings.TrimSpace(ipB)).To4()
	if a == nil || b == nil {
		return false
	}
	return a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
}

// sanitizeTelnetCred validates a Telnet username/password (rejects CR/LF/NUL control injection).
func sanitizeTelnetCred(s string, maxLen int, allowEmpty bool) (string, error) {
	if len(s) > maxLen {
		return "", fmt.Errorf("قيمة بيانات الدخول أطول من الحد المسموح (%d)", maxLen)
	}
	if !allowEmpty && strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("اسم المستخدم مطلوب")
	}
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0 || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("بيانات الدخول تحتوي على أحرف تحكم غير مسموحة")
		}
	}
	return s, nil
}

// parseProcARP parses Linux /proc/net/arp and returns valid, complete private LAN neighbors.
func parseProcARP(raw, localRouterIP string) []TopologyPeer {
	var out []TopologyPeer
	seen := make(map[string]bool)
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, ln := range lines {
		if i == 0 {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 6 {
			continue
		}
		ip, err := validateTopologyTargetIP(f[0])
		if err != nil || seen[ip] {
			continue
		}
		flags := strings.ToLower(f[2])
		mac := strings.ToUpper(f[3])
		if flags == "0x0" || mac == "00:00:00:00:00:00" {
			continue
		}
		seen[ip] = true
		out = append(out, TopologyPeer{
			IP:         ip,
			MAC:        mac,
			Iface:      f[5],
			Role:       "lan_host",
			SameSubnet: sameSlash24(ip, localRouterIP),
		})
	}
	sort.Slice(out, func(i, j int) bool { return compareIPv4(out[i].IP, out[j].IP) < 0 })
	return out
}

func compareIPv4(a, b string) int {
	pa := net.ParseIP(a).To4()
	pb := net.ParseIP(b).To4()
	if pa == nil || pb == nil {
		return strings.Compare(a, b)
	}
	for i := 0; i < 4; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

// buildReadOnlyTelnetProbeSteps returns short, strictly read-only POSIX inspection steps.
// Zero writes to disk or /dev/null (safe for uid!=0 routers like H1601P).
// Every wire line stays <= 210 bytes so ancient BusyBox/PTY buffers never truncate a command.
func buildReadOnlyTelnetProbeSteps() []TopoProbeStep {
	return []TopoProbeStep{
		{"ID", `id 2>&1; awk '/^Uid:/{print "PROC_UID:"$2}' /proc/self/status 2>&1`},
		{"UNAME", `uname -m 2>&1; uname -r 2>&1; awk 'NR==1{print}' /proc/version 2>&1`},
		{"MODEL", `[ -r /tmp/sysinfo/model ] && cat /tmp/sysinfo/model; [ -r /proc/device-tree/model ] && cat /proc/device-tree/model; echo ""`},
		{"OSREL", `for f in /etc/openwrt_release /etc/os-release; do [ -r "$f" ] && awk '/PRETTY_NAME=|DISTRIB_DESC/' "$f"; done`},
		{"ELF", `od -tx1 -N20 /bin/sh 2>&1 || hexdump -n 20 -e '1/1 "%02x "' /bin/sh 2>&1`},
		{"CPU", `awk 'NR<=80' /proc/cpuinfo 2>&1`},
		{"MEM", `awk 'NR<=25' /proc/meminfo 2>&1`},
		{"MOUNTS", `cat /proc/mounts 2>&1`},
		{"DF", `df -k 2>&1`},
		{"STALE", `for f in /var/apps/docara_portal /var/apps/.stg_bin /var/docara_vault; do [ -f "$f" ] && ls -l "$f" 2>&1 | awk -v p="$f" '{print "SZ:"p":"$5}'; done`},
		{"ROUTE", `cat /proc/net/route 2>&1`},
		{"WDIRS", `for d in /etc /etc/init.d /etc/systemd/system /jffs/scripts /etc/storage; do [ -d "$d" ] && [ -w "$d" ] && echo "W:$d"; done`},
		{"WDIRS", `for d in /userconfig /usercfg /data /etc/docara; do [ -d "$d" ] && [ -w "$d" ] && echo "W:$d"; done`},
		{"BINS", `for b in iptables ip6tables nft tc; do for p in /sbin /usr/sbin /bin /usr/bin; do [ -x "$p/$b" ] && echo "BIN:$b" && break; done; done`},
		{"BINS", `for b in sendcmd uci nvram systemctl; do for p in /sbin /usr/sbin /bin /usr/bin; do [ -x "$p/$b" ] && echo "BIN:$b" && break; done; done`},
		{"BINS", `for b in wget curl sha256sum; do for p in /sbin /usr/sbin /bin /usr/bin; do [ -x "$p/$b" ] && echo "BIN:$b" && break; done; done`},
		{"BINS", `[ -f /etc/rc.common ] && echo "FILE:/etc/rc.common"; [ -x /sbin/procd ] && echo "FILE:/sbin/procd"`},
		{"BINS", `for f in /userconfig/watchdog.sh /userconfig/postboot.sh /usercfg/postboot.sh; do [ -s "$f" ] && echo "NONEMPTY:$f"; done`},
		{"IPT", `echo -n "NAT:"; iptables -t nat -L PREROUTING -n 2>&1 | awk 'NR==1{print}'`},
		{"IPT", `echo -n "FWD:"; iptables -L FORWARD -n 2>&1 | awk 'NR==1{print}'; echo -n "IP6:"; ip6tables -L FORWARD -n 2>&1 | awk 'NR==1{print}'`},
		{"USB", `for d in /mnt/usb* /mnt/sd* /tmp/mnt/* /media/*; do [ -d "$d" ] || continue; w=0; [ -w "$d" ] && w=1; echo "USB:$d:w=$w"; done`},
		{"PS", `ps 2>&1 | awk '!/awk/ && /docara_portal|docara_vault|dnsmasq|udhcpd|watchdog\.sh/{print}'`},
		{"DHCPCFG", `sendcmd 1 DB p DHCP4sServer 2>&1 | awk '/Enable/{print "ZTE_D4:"$0}'; [ -r /etc/config/dhcp ] && awk '/ignore/{print "UCI_D:"$0}' /etc/config/dhcp`},
		{"RCS", `[ -r /etc/init.d/rcS ] && awk 'NR<=500' /etc/init.d/rcS`},
		{"RCLOCAL", `[ -r /etc/rc.local ] && awk 'NR<=120' /etc/rc.local`},
		{"PROCD_SVC", `[ -r /etc/init.d/docara_lite ] && awk 'NR<=50' /etc/init.d/docara_lite`},
		{"SYSD_SVC", `[ -r /etc/systemd/system/docara-lite.service ] && awk 'NR<=50' /etc/systemd/system/docara-lite.service`},
		{"JFFS_START", `[ -r /jffs/scripts/services-start ] && awk 'NR<=80' /jffs/scripts/services-start`},
		{"PADAVAN_START", `[ -r /etc/storage/post_wan_script.sh ] && awk 'NR<=80' /etc/storage/post_wan_script.sh`},
	}
}

func formatStepWireLine(idx int, step TopoProbeStep) string {
	return fmt.Sprintf(`echo "===SEC"":%s==="; %s; echo "__DOCARA_SOK""_%d__"`, step.Section, step.Cmd, idx)
}

func stepOKMarker(idx int) string {
	return fmt.Sprintf("%s%d__", topoStepOKPrefix, idx)
}

func buildReadOnlyTelnetProbeScript() string {
	steps := buildReadOnlyTelnetProbeSteps()
	var lines []string
	lines = append(lines, `echo "__DOCARA_TOPO""_PROBE_BEGIN__"`)
	for i, st := range steps {
		lines = append(lines, formatStepWireLine(i, st))
	}
	lines = append(lines, `echo "__DOCARA_TOPO""_PROBE_END__"`)
	return strings.Join(lines, "\n")
}

func splitProbeSections(raw string) map[string]string {
	out := make(map[string]string)
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")

	if idx := strings.LastIndex(norm, topologyProbeBegin); idx >= 0 {
		norm = norm[idx+len(topologyProbeBegin):]
	}
	if idx := strings.Index(norm, topologyProbeEnd); idx >= 0 {
		norm = norm[:idx]
	}

	curSec := ""
	var buf strings.Builder
	flush := func() {
		if curSec != "" {
			chunk := strings.TrimSpace(buf.String())
			if chunk != "" {
				if prev := out[curSec]; prev != "" {
					out[curSec] = prev + "\n" + chunk
				} else {
					out[curSec] = chunk
				}
			}
		}
		buf.Reset()
	}
	for _, ln := range strings.Split(norm, "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, topoStepOKPrefix) && strings.HasSuffix(trim, "__") {
			flush()
			curSec = ""
			continue
		}
		if strings.HasPrefix(trim, "===SEC:") && strings.HasSuffix(trim, "===") && len(trim) > 10 {
			flush()
			curSec = trim[7 : len(trim)-3]
			continue
		}
		// Never allow echoed command lines containing our split-quote markers into any section
		if strings.Contains(ln, `"===SEC""`) || strings.Contains(ln, `"__DOCARA_SOK""`) || strings.Contains(ln, `"__DOCARA_TOPO""`) {
			continue
		}
		if curSec != "" {
			buf.WriteString(ln)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}

func parseUIDFromIDOutput(raw string) int {
	for _, prefix := range []string{"uid=", "PROC_UID:"} {
		if idx := strings.Index(raw, prefix); idx >= 0 {
			rest := strings.TrimSpace(raw[idx+len(prefix):])
			num := ""
			for _, r := range rest {
				if r >= '0' && r <= '9' {
					num += string(r)
				} else {
					break
				}
			}
			if v, err := strconv.Atoi(num); err == nil {
				return v
			}
		}
	}
	if v, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
		return v
	}
	return -1
}

func parseTopoMemInfoMB(raw string) (totalMB, availMB int) {
	var totalKB, availKB, freeKB, bufKB, cacheKB int64
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availKB = v
		case "MemFree:":
			freeKB = v
		case "Buffers:":
			bufKB = v
		case "Cached:":
			cacheKB = v
		}
	}
	if availKB == 0 {
		availKB = freeKB + bufKB + cacheKB
	}
	return int(totalKB / 1024), int(availKB / 1024)
}

func parseCPUInfoSummary(raw string) (model, vendor string, cores int) {
	low := strings.ToLower(raw)
	switch {
	case strings.Contains(low, "zx279") || strings.Contains(low, "zxic") || strings.Contains(low, "sanechips"):
		vendor = "ZTE / ZXIC"
	case strings.Contains(low, "hisilicon") || strings.Contains(low, "hi56") || strings.Contains(low, "sd51"):
		vendor = "Huawei / HiSilicon"
	case strings.Contains(low, "bcm") || strings.Contains(low, "broadcom"):
		vendor = "Broadcom"
	case strings.Contains(low, "mt76") || strings.Contains(low, "mt79") || strings.Contains(low, "mediatek") || strings.Contains(low, "ralink"):
		vendor = "MediaTek"
	case strings.Contains(low, "ipq") || strings.Contains(low, "qualcomm") || strings.Contains(low, "atheros"):
		vendor = "Qualcomm / Atheros"
	case strings.Contains(low, "realtek") || strings.Contains(low, "rtl8"):
		vendor = "Realtek"
	case strings.Contains(low, "intel") || strings.Contains(low, "amd") || strings.Contains(low, "lantiq"):
		vendor = "x86 / Lantiq"
	default:
		vendor = "Generic Linux"
	}
	for _, ln := range strings.Split(raw, "\n") {
		parts := strings.SplitN(ln, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		if k == "processor" {
			cores++
		}
		if model == "" && (k == "model name" || k == "hardware" || k == "system type" || k == "cpu model") && v != "" {
			model = v
		}
	}
	if cores == 0 && strings.TrimSpace(raw) != "" {
		cores = 1
	}
	if model == "" {
		model = vendor
	}
	return model, vendor, cores
}

func parseDFKMap(raw string) map[string]uint64 {
	out := make(map[string]uint64)
	lines := strings.Split(raw, "\n")
	for i := 1; i < len(lines); i++ {
		f := strings.Fields(lines[i])
		if len(f) == 1 && i+1 < len(lines) {
			next := strings.Fields(lines[i+1])
			if len(next) >= 5 {
				f = append(f, next...)
				i++
			}
		}
		if len(f) < 6 {
			continue
		}
		avail, err := strconv.ParseUint(f[3], 10, 64)
		if err != nil {
			continue
		}
		mnt := path.Clean(f[len(f)-1])
		out[mnt] = avail
	}
	return out
}

func parseELFHeaderBytes(elfHex string) []byte {
	var bytesOut []byte
	for _, ln := range strings.Split(elfHex, "\n") {
		f := strings.Fields(strings.ToLower(ln))
		if len(f) == 0 {
			continue
		}
		start := 0
		if len(f[0]) >= 6 && len(f) > 1 {
			start = 1
		}
		for i := start; i < len(f); i++ {
			if len(f[i]) != 2 {
				continue
			}
			v, err := strconv.ParseUint(f[i], 16, 8)
			if err == nil {
				bytesOut = append(bytesOut, byte(v))
			}
		}
	}
	for i := 0; i+4 <= len(bytesOut); i++ {
		if bytesOut[i] == 0x7f && bytesOut[i+1] == 0x45 && bytesOut[i+2] == 0x4c && bytesOut[i+3] == 0x46 {
			return bytesOut[i:]
		}
	}
	return nil
}

func isShellNoiseLine(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return true
	}
	for _, bad := range []string{
		"not found", "can't create", "permission denied", "no such file",
		"===sec", "echo ", "__docara_", "usage:", "applet not found",
	} {
		if strings.Contains(low, bad) {
			return true
		}
	}
	return false
}

func isPlausibleUnameMachine(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" || len(low) > 24 || strings.ContainsAny(low, " \t;/:#\"'") {
		return false
	}
	for _, pref := range []string{"arm", "aarch64", "mips", "x86", "i386", "i686", "riscv", "ppc"} {
		if strings.HasPrefix(low, pref) {
			return true
		}
	}
	return false
}

func detectBinaryTarget(unameMachine, elfHex, cpuInfo string) string {
	m := strings.ToLower(strings.TrimSpace(unameMachine))
	if !isPlausibleUnameMachine(m) {
		m = ""
	}
	elf := parseELFHeaderBytes(elfHex)

	switch {
	case strings.HasPrefix(m, "aarch64") || m == "arm64":
		return "arm64"
	case strings.HasPrefix(m, "armv7") || strings.HasPrefix(m, "armv8"):
		return "armv5"
	case strings.HasPrefix(m, "armv5") || strings.HasPrefix(m, "armv6") || m == "arm":
		return "armv5"
	case m == "mipsel" || m == "mipsle" || m == "mips64el":
		return "mipsle"
	case m == "mips" || m == "mips64":
		if len(elf) >= 6 {
			if elf[5] == 0x01 {
				return "mipsle"
			}
			if elf[5] == 0x02 {
				return "mips"
			}
		}
		if strings.Contains(strings.ToLower(cpuInfo), "little endian") {
			return "mipsle"
		}
		return "mips"
	}

	// Universal Fallback 1: Full 20-byte ELF header of /bin/sh (e_machine + EI_DATA)
	if len(elf) >= 20 {
		eiData := elf[5] // 1=LE, 2=BE
		var eMachine uint16
		if eiData == 0x02 {
			eMachine = uint16(elf[18])<<8 | uint16(elf[19])
		} else {
			eMachine = uint16(elf[19])<<8 | uint16(elf[18])
		}
		switch eMachine {
		case 0x28: // EM_ARM (32-bit ARM)
			return "armv5"
		case 0xb7: // EM_AARCH64 (64-bit ARM)
			return "arm64"
		case 0x08: // EM_MIPS
			if eiData == 0x01 {
				return "mipsle"
			}
			return "mips"
		}
	}

	// Universal Fallback 2: /proc/cpuinfo signatures
	low := strings.ToLower(cpuInfo)
	switch {
	case strings.Contains(low, "aarch64") || strings.Contains(low, "armv8"):
		return "arm64"
	case strings.Contains(low, "armv7") || strings.Contains(low, "armv6") || strings.Contains(low, "armv5") || strings.Contains(low, "arm926") || strings.Contains(low, "cortex-a"):
		return "armv5"
	case strings.Contains(low, "mips"):
		if len(elf) >= 6 && elf[5] == 0x01 {
			return "mipsle"
		}
		if strings.Contains(low, "mt76") || strings.Contains(low, "ralink") || strings.Contains(low, "little endian") {
			return "mipsle"
		}
		return "mips"
	default:
		return "unsupported"
	}
}

func hostCompatibleBinaryTarget(target string) bool {
	switch runtime.GOARCH {
	case "arm":
		return target == "armv5" || target == "armv7"
	case "arm64":
		return target == "arm64"
	case "mips":
		return target == "mips"
	case "mipsle":
		return target == "mipsle"
	default:
		return false
	}
}

func computeMemoryProfile(totalMB, availMB int, vaultRunning bool) MemoryProfile {
	if totalMB > 0 && totalMB < minPortalRAMMB {
		return MemoryProfile{
			Name:    "insufficient",
			Summary: fmt.Sprintf("الذاكرة الإجمالية (%d MB) أقل من الحد الأدنى الآمن لتشغيل البورتال (%d MB) — مناسب كـ Access Point فقط.", totalMB, minPortalRAMMB),
		}
	}
	if totalMB > 0 && totalMB <= compactPortalRAMMB {
		return MemoryProfile{
			Name:            "compact-96m",
			GoMemLimitMB:    24,
			MaxTotalTunnels: 256,
			EventLogMaxRAM:  150,
			StopVaultNeeded: vaultRunning,
			Summary:         fmt.Sprintf("بروفايل ذاكرة مضغوط (compact-96m): الرام %d MB والمتاح %d MB — يشغّل البورتال منفرداً بثبات بشرط إيقاف docara_vault وضبط GOMEMLIMIT=24MB وحد 256 Tunnel.", totalMB, availMB),
		}
	}
	return MemoryProfile{
		Name:            "standard",
		GoMemLimitMB:    48,
		MaxTotalTunnels: 1024,
		EventLogMaxRAM:  400,
		StopVaultNeeded: false,
		Summary:         fmt.Sprintf("بروفايل قياسي كامل (standard): الرام %d MB والمتاح %d MB — يشغّل البورتال بكامل الأداء (1024 Tunnel / GOMEMLIMIT=48MB).", totalMB, availMB),
	}
}

func parseMountOptionsMap(raw string) map[string]string {
	out := make(map[string]string)
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		out[path.Clean(f[1])] = f[3]
	}
	return out
}

func mountOptsHasFlag(opts, flag string) bool {
	for _, o := range strings.Split(opts, ",") {
		if strings.TrimSpace(o) == flag {
			return true
		}
	}
	return false
}

func parseRouteDefaultIface(raw string) string {
	lines := strings.Split(raw, "\n")
	for i := 1; i < len(lines); i++ {
		f := strings.Fields(lines[i])
		if len(f) < 8 {
			continue
		}
		if f[1] == "00000000" && f[7] == "00000000" && f[0] != "lo" {
			return f[0]
		}
	}
	return ""
}

func parseCleanModel(raw string) string {
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(strings.ReplaceAll(ln, "\x00", ""))
		if t != "" && !isShellNoiseLine(t) && len(t) <= 96 {
			return t
		}
	}
	return ""
}

func parseCleanOSRelease(raw string) string {
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		if idx := strings.IndexByte(t, '='); idx > 0 {
			val := strings.Trim(strings.TrimSpace(t[idx+1:]), `"'`)
			if val != "" && !isShellNoiseLine(val) && len(val) <= 96 {
				return val
			}
		}
	}
	return ""
}

// evaluateNodeRoles produces exact verdicts, blockers, warnings, and step-by-step wiring guidance.
func evaluateNodeRoles(np *NodeProfile) NodeRoleAdvice {
	adv := NodeRoleAdvice{
		CanBeManagedAP: true,
		APVerdict:      "مناسب للعمل كـ Access Point نقي على الشبكة عبر إغلاق DHCP وتوصيل كابل LAN-to-LAN.",
	}

	archOK := np.BinaryTarget != "unsupported"
	if !archOK {
		archLbl := np.UnameMachine
		if archLbl == "" {
			archLbl = "غير معروفة"
		}
		adv.Blockers = append(adv.Blockers, fmt.Sprintf("معمارية المعالج (%s) غير مدعومة في ثنائيات DOCARA-Lite الحالية.", archLbl))
	} else if !np.MatchesHostBin && !np.IsLocal {
		adv.Warnings = append(adv.Warnings, fmt.Sprintf("معمارية هذا الراوتر (%s) تختلف عن البورتال الحالي — استخدم ثنائي docara_portal_%s أو docara_vault_%s من مجلد الإصدار.", np.BinaryTarget, np.BinaryTarget, np.BinaryTarget))
	}

	portalOK := archOK && np.Memory.Name != "insufficient" && np.HasIPTNat && np.HasIPTFwd
	if !np.HasIPTNat || !np.HasIPTFwd {
		adv.Blockers = append(adv.Blockers, "صلاحية أو موديول iptables (جدول NAT PREROUTING أو FORWARD) غير متاحين — لا يمكن تشغيل بوابة الهوتسبوت على هذا الراوتر.")
	}
	if np.Memory.Name == "insufficient" {
		adv.Blockers = append(adv.Blockers, np.Memory.Summary)
	}
	if np.Memory.Name == "compact-96m" {
		adv.Warnings = append(adv.Warnings, np.Memory.Summary)
	}
	if !np.USBWritable && np.Persistence.Tier == 4 && !np.Persistence.ManagedByVault {
		adv.Warnings = append(adv.Warnings, "لا توجد فلاشة USB قابلة للكتابة حالياً — يجب تركيب فلاشة قبل تشغيل البورتال منفرداً لحفظ الأرصدة والإعدادات.")
	}
	if np.Persistence.Tier == 4 && !np.Persistence.ManagedByVault {
		adv.Warnings = append(adv.Warnings, fmt.Sprintf("الراوتر في المستوى Tier 4 بصلاحية uid=%d وفلاش مقفول: لا يعود تلقائياً بعد انقطاع الكهرباء منفرداً إلا بوجود Vault أو سكربت Auto-Wake.", np.EUID))
	}

	adv.CanBePortal = portalOK
	if portalOK {
		rebootNote := "ويعود تلقائياً بعد انقطاع الكهرباء"
		if np.Persistence.Tier == 4 && np.Persistence.ManagedByVault {
			rebootNote = "ويعود تلقائياً عبر خزنة Vault المربوطة حالياً"
		} else if np.Persistence.Tier == 4 {
			rebootNote = "لكنه يحتاج Vault أو Auto-Wake للعودة بعد انقطاع الكهرباء"
		}
		if np.Memory.Name == "compact-96m" {
			adv.PortalVerdict = fmt.Sprintf("يصلح كبورتال كامل ببروفايل مضغوط بذاكرة %d MB، %s.", np.RAMTotalMB, rebootNote)
		} else {
			adv.PortalVerdict = fmt.Sprintf("ممتاز لتشغيل البورتال بالكامل بذاكرة %d MB و%d أنوية، %s.", np.RAMTotalMB, np.CPUCores, rebootNote)
		}
	} else {
		adv.PortalVerdict = "غير مؤهل لتشغيل البورتال — راجع الموانع التقنية بالأسفل."
	}

	vaultOK := archOK && (np.RAMTotalMB == 0 || np.RAMTotalMB >= minVaultRAMMB)
	adv.CanBeVault = vaultOK && (np.Persistence.Tier <= 3 || np.USBWritable)
	if adv.CanBeVault {
		if np.Persistence.Tier <= 3 && np.USBWritable {
			adv.VaultVerdict = fmt.Sprintf("مثالي للعمل كخزنة Vault وWatchdog وتخزين USB — مستوى Tier %d بصلاحية uid=%d مع فلاشة قابلة للكتابة.", np.Persistence.Tier, np.EUID)
		} else if np.Persistence.Tier <= 3 {
			adv.VaultVerdict = fmt.Sprintf("يصلح كخزنة Vault وإيقاظ تلقائي بمستوى Tier %d وصلاحية uid=%d — ركّب فلاشة USB لتفعيل التخزين الآمن.", np.Persistence.Tier, np.EUID)
		} else {
			adv.VaultVerdict = "يصلح لتخزين USB فقط، لكنه Tier 4 فلا يوقظ نفسه تلقائياً بعد انقطاع الكهرباء."
		}
	} else {
		adv.VaultVerdict = "غير مناسب للعمل كخزنة Vault دائمة لعدم توفر إقلاع دائم ولا فلاشة USB قابلة للكتابة."
	}

	switch {
	case !adv.CanBePortal && !adv.CanBeVault:
		adv.RecommendedRole = "managed_ap"
	case adv.CanBeVault && np.Persistence.Tier <= 3 && np.Memory.Name == "compact-96m" && !np.IsLocal:
		adv.RecommendedRole = "vault_watchdog"
	case adv.CanBePortal:
		adv.RecommendedRole = "primary_portal"
	case adv.CanBeVault:
		adv.RecommendedRole = "vault_watchdog"
	default:
		adv.RecommendedRole = "managed_ap"
	}

	binSuffix := np.BinaryTarget
	if binSuffix == "unsupported" {
		binSuffix = "armv5"
	}
	if np.IsLocal {
		adv.WiringSteps = append(adv.WiringSteps,
			fmt.Sprintf("هذا هو الراوتر الحالي الذي يعمل عليه البورتال على العنوان %s بمعمارية %s ومستوى استمرارية: %s.", np.IP, np.BinaryTarget, np.Persistence.TierLabel),
		)
	} else {
		if adv.CanBeVault && np.Persistence.Tier <= 3 {
			adv.WiringSteps = append(adv.WiringSteps,
				fmt.Sprintf("للربط كخزنة Vault في الوضع المزدوج: ثبّت له العنوان %s داخل نفس الرينج، وركّب فلاشة USB، وارفع ثنائي docara_vault_%s.", np.IP, binSuffix),
			)
		}
		if adv.CanBePortal {
			if np.HasWANDefault {
				adv.WiringSteps = append(adv.WiringSteps,
					fmt.Sprintf("لتشغيله كبورتال منفرد مباشر: خط الإنترنت يعمل عليه بالفعل عبر واجهة %s — انسخ ملفات apps وثنائي docara_portal_%s على فلاشته ثم شغّل البورتال وحوّل الراوتر القديم إلى Access Point نقي.", np.WANIface, binSuffix),
				)
			} else {
				adv.WiringSteps = append(adv.WiringSteps,
					fmt.Sprintf("لتشغيله كبورتال منفرد: وصّل خط الإنترنت مباشرةً عليه أو وصّل كابل من راوتر الإنترنت لفتحة WAN فيه بوضع Downstream Router، مع وجود فلاشة USB عليها docara_portal_%s.", binSuffix),
				)
			}
		}
		adv.WiringSteps = append(adv.WiringSteps,
			fmt.Sprintf("للربط كـ Access Point نقي: أغلق DHCP على %s وثبّت عنوانه خارج نطاق التوزيع ثم وصّله بسلك LAN-to-LAN مع راوتر البورتال.", np.IP),
		)
	}

	return adv
}

// parseTelnetProbeOutput turns the read-only Telnet probe stdout into a fully evaluated NodeProfile.
func parseTelnetProbeOutput(ip, raw string, isLocal bool) NodeProfile {
	return parseTelnetProbeOutputWithVault(ip, raw, "", isLocal)
}

func parseTelnetProbeOutputWithVault(ip, raw, vaultURL string, isLocal bool) NodeProfile {
	sec := splitProbeSections(raw)
	np := NodeProfile{
		IP:        ip,
		IsLocal:   isLocal,
		Reachable: len(sec) > 0,
		EUID:      parseUIDFromIDOutput(sec["ID"]),
	}

	for _, ln := range strings.Split(strings.TrimSpace(sec["UNAME"]), "\n") {
		t := strings.TrimSpace(ln)
		if isShellNoiseLine(t) {
			continue
		}
		if strings.HasPrefix(t, "Linux version ") {
			f := strings.Fields(t)
			if np.KernelRelease == "" && len(f) >= 3 {
				np.KernelRelease = f[2]
			}
			continue
		}
		if np.UnameMachine == "" && isPlausibleUnameMachine(t) {
			np.UnameMachine = t
		} else if np.KernelRelease == "" && len(t) <= 48 && !strings.Contains(t, " ") && strings.Contains(t, ".") {
			np.KernelRelease = t
		}
	}

	np.Model = parseCleanModel(sec["MODEL"])
	np.OSRelease = parseCleanOSRelease(sec["OSREL"])
	np.CPUModel, np.Vendor, np.CPUCores = parseCPUInfoSummary(sec["CPU"])
	np.RAMTotalMB, np.RAMAvailMB = parseTopoMemInfoMB(sec["MEM"])
	np.BinaryTarget = detectBinaryTarget(np.UnameMachine, sec["ELF"], sec["CPU"])
	if np.UnameMachine == "" && np.BinaryTarget != "unsupported" {
		np.UnameMachine = "ELF:" + np.BinaryTarget
	}
	np.MatchesHostBin = hostCompatibleBinaryTarget(np.BinaryTarget)

	bins := make(map[string]bool)
	hasRcCommon := false
	hasProcd := false
	nonEmptyHooks := make(map[string]bool)
	for _, ln := range strings.Split(sec["BINS"], "\n") {
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(t, "BIN:"):
			bins[strings.TrimPrefix(t, "BIN:")] = true
		case t == "FILE:/etc/rc.common":
			hasRcCommon = true
		case t == "FILE:/sbin/procd":
			hasProcd = true
		case strings.HasPrefix(t, "NONEMPTY:"):
			nonEmptyHooks[strings.TrimPrefix(t, "NONEMPTY:")] = true
		}
	}
	np.HasSendcmd = bins["sendcmd"]
	np.HasUCI = bins["uci"]
	np.HasNVRAM = bins["nvram"]
	np.HasNFT = bins["nft"]
	np.HasTC = bins["tc"]
	np.HasWget = bins["wget"]
	np.HasCurl = bins["curl"]
	np.HasSHA256Sum = bins["sha256sum"]

	for _, ln := range strings.Split(sec["IPT"], "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "NAT:") && strings.Contains(t, "Chain PREROUTING") {
			np.HasIPTNat = true
		}
		if strings.HasPrefix(t, "FWD:") && strings.Contains(t, "Chain FORWARD") {
			np.HasIPTFwd = true
		}
		if strings.HasPrefix(t, "IP6:") && strings.Contains(t, "Chain FORWARD") {
			np.HasIP6Tables = true
		}
	}

	psLow := strings.ToLower(sec["PS"])
	np.PortalRunning = strings.Contains(psLow, "docara_portal")
	np.VaultRunning = strings.Contains(psLow, "docara_vault")
	np.WatchdogRunning = strings.Contains(psLow, "watchdog.sh")
	np.DHCPActive, np.DHCPBackend = detectActualDHCPState(sec["DHCPCFG"], psLow, np.HasSendcmd, np.HasUCI)

	np.WANIface = parseRouteDefaultIface(sec["ROUTE"])
	np.HasWANDefault = np.WANIface != ""

	dfMap := parseDFKMap(sec["DF"])
	np.VarFreeKB = dfMap["/var"]
	np.TmpFreeKB = dfMap["/tmp"]
	np.VarStalePortalKB, np.VarVaultKB = parseStaleVarSizes(sec["STALE"], sec["PS"])
	mountOpts := parseMountOptionsMap(sec["MOUNTS"])
	mounts := parsePersistMounts(sec["MOUNTS"])
	for _, ln := range strings.Split(sec["USB"], "\n") {
		t := strings.TrimSpace(ln)
		if !strings.HasPrefix(t, "USB:") {
			continue
		}
		rest := strings.TrimPrefix(t, "USB:")
		parts := strings.Split(rest, ":")
		if len(parts) < 2 {
			continue
		}
		mnt := path.Clean(parts[0])
		if m, ok := findPersistMountForPath(mounts, mnt); ok && isVolatileFSType(m.FSType) {
			continue
		}
		np.USBMounts = append(np.USBMounts, mnt)
		if strings.Contains(rest, ":w=1") {
			np.USBWritable = true
			if opts, ok := mountOpts[mnt]; ok && mountOptsHasFlag(opts, "noexec") {
				np.USBNoExec = true
			}
			if kb, ok := dfMap[mnt]; ok && kb > np.USBFreeKB {
				np.USBFreeKB = kb
			}
		}
	}
	sort.Strings(np.USBMounts)

	wDirs := make(map[string]bool)
	dirFree := make(map[string]uint64)
	for _, ln := range strings.Split(sec["WDIRS"], "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "W:") {
			d := strings.TrimPrefix(t, "W:")
			wDirs[d] = true
			if m, ok := findPersistMountForPath(mounts, d); ok {
				if kb, ok2 := dfMap[path.Clean(m.MountDir)]; ok2 {
					dirFree[d] = kb
				}
			}
		}
	}
	if wDirs["/etc"] && !wDirs["/etc/docara"] {
		wDirs["/etc/docara"] = true
		dirFree["/etc/docara"] = dirFree["/etc"]
	}

	existingFiles := make(map[string]string)
	addFile := func(fp, key string) {
		if body := strings.TrimSpace(sec[key]); body != "" {
			existingFiles[fp] = body + "\n"
		}
	}
	addFile("/etc/init.d/rcS", "RCS")
	addFile("/etc/rc.local", "RCLOCAL")
	addFile("/etc/init.d/docara_lite", "PROCD_SVC")
	addFile("/etc/systemd/system/docara-lite.service", "SYSD_SVC")
	addFile("/jffs/scripts/services-start", "JFFS_START")
	addFile("/etc/storage/post_wan_script.sh", "PADAVAN_START")
	for hookPath := range nonEmptyHooks {
		if existingFiles[hookPath] == "" {
			existingFiles[hookPath] = "#!/bin/sh\n# detected non-empty\n"
		}
	}

	env := PersistEnvSnapshot{
		OS:            "linux",
		EUID:          np.EUID,
		VaultURL:      strings.TrimSpace(vaultURL),
		MountsRaw:     sec["MOUNTS"],
		RootFreeKB:    dfMap["/"],
		WritableDirs:  wDirs,
		DirFreeKB:     dirFree,
		ExistingFiles: existingFiles,
		HasProcd:      hasProcd,
		HasSystemctl:  bins["systemctl"],
		HasRcCommon:   hasRcCommon,
		HasShBinary:   true,
	}
	np.Persistence = evaluatePersistence(env)
	np.Memory = computeMemoryProfile(np.RAMTotalMB, np.RAMAvailMB, np.VaultRunning)
	np.Advice = evaluateNodeRoles(&np)
	return np
}

// filterTelnetIAC strips RFC 854 Telnet IAC command sequences from incoming bytes
// and returns clean text bytes plus polite refusal responses (WONT/DONT).
func filterTelnetIAC(in []byte) (clean []byte, reply []byte) {
	const (
		iac  = 255
		dont = 254
		do   = 253
		wont = 252
		will = 251
		sb   = 250
		se   = 240
	)
	for i := 0; i < len(in); i++ {
		b := in[i]
		if b != iac {
			if b != 0 {
				clean = append(clean, b)
			}
			continue
		}
		if i+1 >= len(in) {
			break
		}
		cmd := in[i+1]
		switch cmd {
		case iac:
			clean = append(clean, iac)
			i++
		case do, dont, will, wont:
			if i+2 < len(in) {
				opt := in[i+2]
				if cmd == do {
					reply = append(reply, iac, wont, opt)
				} else if cmd == will {
					reply = append(reply, iac, dont, opt)
				}
				i += 2
			} else {
				i++
			}
		case sb:
			i += 2
			for i < len(in) {
				if in[i] == iac && i+1 < len(in) && in[i+1] == se {
					i++
					break
				}
				i++
			}
		default:
			i++
		}
	}
	return clean, reply
}

func isTelnetLoginPrompt(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	if idx := strings.LastIndexByte(low, '\n'); idx >= 0 {
		low = strings.TrimSpace(low[idx+1:])
	}
	return strings.HasSuffix(low, "login:") ||
		strings.HasSuffix(low, "username:") ||
		strings.HasSuffix(low, "user:") ||
		strings.HasSuffix(low, "account:")
}

func isTelnetPasswordPrompt(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	if idx := strings.LastIndexByte(low, '\n'); idx >= 0 {
		low = strings.TrimSpace(low[idx+1:])
	}
	return strings.HasSuffix(low, "password:") || strings.HasSuffix(low, "passwd:")
}

func isTelnetVendorCLIPrompt(s string) bool {
	low := strings.ToLower(strings.TrimRight(s, " \t\r\n"))
	if low == "" {
		return false
	}
	if idx := strings.LastIndexByte(low, '\n'); idx >= 0 {
		low = strings.TrimSpace(low[idx+1:])
	}
	return strings.HasSuffix(low, "wap>") || strings.HasSuffix(low, "atp>")
}

func isTelnetShellPrompt(s string) bool {
	trimmed := strings.TrimRight(s, " \t\r\n")
	if trimmed == "" {
		return false
	}
	if idx := strings.LastIndexByte(trimmed, '\n'); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[idx+1:])
	}
	return strings.HasSuffix(trimmed, "#") || strings.HasSuffix(trimmed, "$") || strings.HasSuffix(trimmed, ">")
}

func isTelnetAuthFailure(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "login incorrect") ||
		strings.Contains(low, "authentication failed") ||
		strings.Contains(low, "invalid password") ||
		strings.Contains(low, "bad password") ||
		strings.Contains(low, "incorrect password") ||
		strings.Contains(low, "wrong password")
}

// parseStaleVarSizes computes exact reclaimable KB in /var from STALE ls -l output.
// Counts /var/apps/docara_portal ONLY when docara_portal is NOT running, plus .stg_bin and /var/docara_vault.
func parseStaleVarSizes(staleRaw, psRaw string) (stalePortalKB, vaultKB uint64) {
	portalRunning := strings.Contains(strings.ToLower(psRaw), "docara_portal")
	for _, ln := range strings.Split(staleRaw, "\n") {
		t := strings.TrimSpace(ln)
		if !strings.HasPrefix(t, "SZ:") {
			continue
		}
		parts := strings.Split(t, ":")
		if len(parts) < 3 {
			continue
		}
		p := strings.TrimSpace(parts[1])
		szBytes, err := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		if err != nil || szBytes == 0 {
			continue
		}
		kb := szBytes / 1024
		switch p {
		case "/var/apps/.stg_bin":
			stalePortalKB += kb
		case "/var/apps/docara_portal":
			if !portalRunning {
				stalePortalKB += kb
			}
		case "/var/docara_vault":
			vaultKB += kb
		}
	}
	return stalePortalKB, vaultKB
}
