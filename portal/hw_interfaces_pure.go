package main

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
)

type HardwareMetrics struct {
	SoC                  string  `json:"soc"`
	CPUModel             string  `json:"cpu_model"`
	CPUArch              string  `json:"cpu_arch"`
	CPUCores             int     `json:"cpu_cores"`
	CPUBogoMIPS          float64 `json:"cpu_bogomips"`
	CPUFreqMHz           int     `json:"cpu_freq_mhz"`
	CPUEstMHz            int     `json:"cpu_est_mhz"`
	CPUPercent           int     `json:"cpu_percent"`
	RAMTotalMB           uint64  `json:"ram_total_mb"`
	RAMAvailMB           uint64  `json:"ram_avail_mb"`
	RAMUsedMB            uint64  `json:"ram_used_mb"`
	RAMUsedPct           int     `json:"ram_used_pct"`
	TempC                int     `json:"temp_c"`
	TempValid            bool    `json:"temp_valid"`
	TempWarnC            int     `json:"temp_warn_c,omitempty"`
	TempCritC            int     `json:"temp_crit_c,omitempty"`
	TempSource           string  `json:"temp_source,omitempty"`
	PowerSensorSupported bool    `json:"power_sensor_supported"`
	CPUPerCore           []int   `json:"cpu_per_core,omitempty"`
	BootReason           string  `json:"boot_reason,omitempty"`
	WiFiTemp2G           int     `json:"wifi_temp_2g,omitempty"`
	WiFiTemp5G           int     `json:"wifi_temp_5g,omitempty"`
}

type SwitchPortStatus struct {
	PortIdx     int    `json:"port_idx"`
	Valid       bool   `json:"valid"`
	LinkUp      bool   `json:"link_up"`
	SpeedCode   int    `json:"speed_code"`
	SpeedLabel  string `json:"speed_label"`
	DuplexCode  int    `json:"duplex_code"`
	DuplexLabel string `json:"duplex_label"`
}

type NetDevStat struct {
	Name      string
	RxBytes   uint64
	RxPackets uint64
	RxErrs    uint64
	RxDrops   uint64
	TxBytes   uint64
	TxPackets uint64
	TxErrs    uint64
	TxDrops   uint64
}

type IfaceOverride struct {
	Target     string `json:"target"`
	IFName     string `json:"ifname"`
	Alias      string `json:"alias,omitempty"`
	MAC        string `json:"mac,omitempty"`
	MTU        int    `json:"mtu,omitempty"`
	Enable     *bool  `json:"enable,omitempty"`
	SpeedCode  *int   `json:"speed_code,omitempty"`
	DuplexCode *int   `json:"duplex_code,omitempty"`
	Isolate    *bool  `json:"isolate,omitempty"`
	FlowCtrl   *bool  `json:"flow_ctrl,omitempty"`
	EEE        *bool  `json:"eee,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

var reMACStrict = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)

func parseCPUInfo(raw string) (soc, model, arch string, cores int, bogo float64, estMHz int) {
	var bogoSum float64
	var bogoCnt int
	var cpuPart string
	for _, ln := range strings.Split(raw, "\n") {
		idx := strings.IndexByte(ln, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:idx])
		v := strings.TrimSpace(ln[idx+1:])
		switch k {
		case "processor":
			cores++
		case "model name":
			if model == "" {
				model = v
			}
		case "BogoMIPS":
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
				bogoSum += f
				bogoCnt++
			}
		case "CPU part":
			if cpuPart == "" {
				cpuPart = strings.ToLower(v)
			}
		case "Hardware":
			soc = strings.TrimSpace(strings.TrimSuffix(v, "(Device Tree)"))
		}
	}
	if cores <= 0 {
		cores = 1
	}
	if bogoCnt > 0 {
		bogo = math.Round((bogoSum/float64(bogoCnt))*100) / 100
	}
	switch cpuPart {
	case "0xc09":
		arch = "ARM Cortex-A9 (ARMv7)"
		if bogo > 100 {
			// Cortex-A9 BogoMIPS is ~2.0 * MHz
			estMHz = int(math.Round(bogo / 2.0))
		}
	case "0xc07":
		arch = "ARM Cortex-A7 (ARMv7)"
		if bogo > 100 {
			estMHz = int(math.Round(bogo / 2.0))
		}
	case "0xd03":
		arch = "ARM Cortex-A53 (ARMv8)"
	default:
		if model != "" {
			arch = model
		}
	}
	if soc == "" {
		soc = model
	}
	return soc, model, arch, cores, bogo, estMHz
}

func parseMemInfoMB(raw string) (totalMB, availMB, usedMB uint64, usedPct int) {
	var totalKB, availKB, freeKB, cachedKB, buffersKB uint64
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availKB = v
		case "MemFree:":
			freeKB = v
		case "Cached:":
			cachedKB = v
		case "Buffers:":
			buffersKB = v
		}
	}
	if availKB == 0 {
		availKB = freeKB + cachedKB + buffersKB
	}
	totalMB = totalKB / 1024
	availMB = availKB / 1024
	if availMB > totalMB {
		availMB = totalMB
	}
	if totalMB > 0 {
		usedMB = totalMB - availMB
		usedPct = int((usedMB * 100) / totalMB)
	}
	return totalMB, availMB, usedMB, usedPct
}

func parseTempSensor(raw string) (int, bool) {
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "temper value:") || strings.HasPrefix(low, "temp:") || strings.HasPrefix(low, "temperature:") {
			idx := strings.IndexByte(t, ':')
			if idx >= 0 {
				valStr := strings.TrimSpace(t[idx+1:])
				f := strings.Fields(valStr)
				if len(f) > 0 {
					if v, err := strconv.Atoi(strings.TrimSuffix(f[0], "C")); err == nil && v > -20 && v < 160 {
						return v, true
					}
				}
			}
		}
	}
	return 0, false
}

func parsePowerCtlLimits(raw string) (warnC, critC int) {
	for _, ln := range strings.Split(raw, "\n") {
		for _, tok := range strings.Split(ln, ",") {
			p := strings.SplitN(strings.TrimSpace(tok), ":", 2)
			if len(p) != 2 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(p[0]))
			v, err := strconv.Atoi(strings.TrimSpace(p[1]))
			if err != nil {
				continue
			}
			if k == "lvl1" {
				warnC = v
			} else if k == "lvl2" {
				critC = v
			}
		}
	}
	return warnC, critC
}

func switchSpeedLabel(code int) string {
	switch code {
	case 0:
		return "Auto"
	case 1:
		return "10 Mbps"
	case 2:
		return "100 Mbps"
	case 3:
		return "1000 Mbps"
	case 4:
		return "2.5 Gbps"
	case 5:
		return "5 Gbps"
	case 6:
		return "10 Gbps"
	default:
		return "-"
	}
}

func switchDuplexLabel(code int) string {
	switch code {
	case 0:
		return "Auto"
	case 1:
		return "Half"
	case 2:
		return "Full"
	default:
		return "-"
	}
}

func parseSwitchMgrPortStatus(portIdx int, raw string) SwitchPortStatus {
	st := SwitchPortStatus{PortIdx: portIdx, SpeedLabel: "-", DuplexLabel: "-"}
	hasState := false
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		low := strings.ToLower(t)
		extractInt := func(s string) (int, bool) {
			idx := strings.IndexByte(s, ':')
			if idx < 0 {
				return 0, false
			}
			rest := strings.TrimSpace(s[idx+1:])
			f := strings.Fields(rest)
			if len(f) == 0 {
				return 0, false
			}
			v, err := strconv.Atoi(strings.TrimRight(f[0], "!"))
			if err != nil {
				return 0, false
			}
			return v, true
		}
		if strings.Contains(low, "port state is:") {
			if v, ok := extractInt(t); ok {
				hasState = true
				st.Valid = true
				st.LinkUp = v == 1
			}
		} else if strings.Contains(low, "port speed is:") {
			if v, ok := extractInt(t); ok {
				st.SpeedCode = v
			}
		} else if strings.Contains(low, "port duplex is:") {
			if v, ok := extractInt(t); ok {
				st.DuplexCode = v
			}
		}
	}
	if hasState && st.LinkUp {
		st.SpeedLabel = switchSpeedLabel(st.SpeedCode)
		st.DuplexLabel = switchDuplexLabel(st.DuplexCode)
	}
	return st
}

func parseProcNetDev(raw string) map[string]NetDevStat {
	out := make(map[string]NetDevStat)
	for _, ln := range strings.Split(raw, "\n") {
		idx := strings.IndexByte(ln, ':')
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(ln[:idx])
		if name == "" || strings.Contains(name, "|") {
			continue
		}
		f := strings.Fields(ln[idx+1:])
		if len(f) < 16 {
			continue
		}
		p := func(s string) uint64 {
			v, _ := strconv.ParseUint(s, 10, 64)
			return v
		}
		out[name] = NetDevStat{
			Name:      name,
			RxBytes:   p(f[0]),
			RxPackets: p(f[1]),
			RxErrs:    p(f[2]),
			RxDrops:   p(f[3]),
			TxBytes:   p(f[8]),
			TxPackets: p(f[9]),
			TxErrs:    p(f[10]),
			TxDrops:   p(f[11]),
		}
	}
	return out
}

func parseEthPortIndex(ifname string, fallbackRow int) int {
	low := strings.ToLower(strings.TrimSpace(ifname))
	if strings.HasPrefix(low, "eth") {
		if n, err := strconv.Atoi(strings.TrimPrefix(low, "eth")); err == nil && n >= 0 && n <= 7 {
			return n
		}
	}
	return fallbackRow
}

func validateCustomMAC(mac string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(mac, "-", ":")))
	if !reMACStrict.MatchString(m) {
		return "", fmt.Errorf("صيغة عنوان MAC غير صالحة (المثال الصحيح: 10:20:30:40:50:E3)")
	}
	if m == "00:00:00:00:00:00" || m == "FF:FF:FF:FF:FF:FF" {
		return "", fmt.Errorf("لا يمكن استخدام عنوان MAC صفري أو Broadcast")
	}
	firstByte, err := strconv.ParseUint(m[:2], 16, 8)
	if err != nil || (firstByte&1) != 0 {
		return "", fmt.Errorf("البايت الأول في MAC يجب أن يكون زوجياً (Unicast) مثل 02 أو 74 — وليس فردياً (Multicast)")
	}
	return m, nil
}

func validateIfaceAlias(alias string) (string, error) {
	a := strings.TrimSpace(alias)
	if len(a) > 32 {
		return "", fmt.Errorf("الاسم طويل جداً (الحد الأقصى 32 حرفاً)")
	}
	if strings.ContainsAny(a, "\r\n\x00'\"`$;|&<>\\") {
		return "", fmt.Errorf("الاسم يحتوي على رموز غير مسموحة")
	}
	return a, nil
}

func classifyInterfaceType(name string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(low, "eth"):
		return "ethernet"
	case strings.HasPrefix(low, "wlan") || strings.HasPrefix(low, "ra"):
		if low == "ratm" {
			return ""
		}
		return "wifi"
	case low == "br0" || strings.HasPrefix(low, "br"):
		return "bridge"
	case strings.HasPrefix(low, "ppp") || low == "pon0" || low == "pon" || low == "ptm0":
		return "wan"
	default:
		return ""
	}
}

func computeRateBps(prevBytes, curBytes uint64, elapsedSec float64) uint64 {
	if elapsedSec <= 0.15 || curBytes < prevBytes {
		return 0
	}
	diff := curBytes - prevBytes
	return uint64((float64(diff) * 8.0) / elapsedSec)
}

func parseHexFlagsAdminUp(raw string) bool {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return false
	}
	return (v & 0x1) != 0
}

var reASCIIAlias = regexp.MustCompile(`^[A-Za-z0-9_-]{1,24}$`)

func isSafeASCIIAlias(s string) bool {
	return reASCIIAlias.MatchString(strings.TrimSpace(s))
}

func incrementMACPreservingOUI(baseMAC string, step uint32) (string, error) {
	norm, err := validateCustomMAC(baseMAC)
	if err != nil {
		return "", err
	}
	parts := strings.Split(norm, ":")
	var b [6]byte
	for i := 0; i < 6; i++ {
		v, err := strconv.ParseUint(parts[i], 16, 8)
		if err != nil {
			return "", err
		}
		b[i] = byte(v)
	}
	nic := (uint32(b[3]) << 16) | (uint32(b[4]) << 8) | uint32(b[5])
	nic = (nic + step) & 0xFFFFFF
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], byte(nic>>16), byte(nic>>8), byte(nic)), nil
}

func parseSetmacMAC1(raw string) string {
	for _, ln := range strings.Split(raw, "\n") {
		if strings.Contains(ln, "MAC1") && strings.Contains(ln, "is set to") {
			idx := strings.Index(ln, "is set to")
			f := strings.Fields(strings.TrimSpace(ln[idx+len("is set to"):]))
			if len(f) >= 6 {
				cand := strings.ToUpper(strings.Join(f[:6], ":"))
				if m, err := validateCustomMAC(cand); err == nil {
					return m
				}
			}
		}
	}
	return ""
}

// computeSequentialPortMACs pins the first ethernet port (eth0) to baseMAC and assigns
// consecutive OUI-preserving MACs to remaining ports, skipping reserved non-eth MACs
// (such as wlan5g0/wlan5/nbif0) while respecting any explicit user MAC overrides.
func computeSequentialPortMACs(baseMAC string, ethIfaces []string, reservedMACs map[string]bool, userOverrides map[string]string) map[string]string {
	out := make(map[string]string)
	base, err := validateCustomMAC(baseMAC)
	if err != nil || len(ethIfaces) == 0 {
		return out
	}
	used := make(map[string]bool)
	for m, ok := range reservedMACs {
		if ok {
			if nm, err := validateCustomMAC(m); err == nil {
				used[nm] = true
			}
		}
	}
	for _, ifn := range ethIfaces {
		if ov, ok := userOverrides[ifn]; ok && strings.TrimSpace(ov) != "" {
			if nm, err := validateCustomMAC(ov); err == nil {
				out[ifn] = nm
				used[nm] = true
			}
		}
	}
	var step uint32 = 1
	for i, ifn := range ethIfaces {
		if _, already := out[ifn]; already {
			continue
		}
		if i == 0 {
			out[ifn] = base
			used[base] = true
			continue
		}
		for tries := 0; tries < 64; tries++ {
			cand, err := incrementMACPreservingOUI(base, step)
			step++
			if err != nil {
				break
			}
			if cand != base && !used[cand] {
				out[ifn] = cand
				used[cand] = true
				break
			}
		}
	}
	return out
}

// parseProcCPUUsage parses ZTE /proc/cpuusage lines such as "[0]Usage: 3.52%".
func parseProcCPUUsage(raw string) []int {
	var out []int
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if !strings.HasPrefix(s, "[") {
			continue
		}
		idx := strings.Index(s, "Usage:")
		if idx < 0 {
			continue
		}
		valStr := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s[idx+len("Usage:"):]), "%"))
		f, err := strconv.ParseFloat(valStr, 64)
		if err != nil || f < 0 {
			continue
		}
		pct := int(f + 0.5)
		if pct > 100 {
			pct = 100
		}
		out = append(out, pct)
	}
	return out
}

// parseBootRecord parses ZTE /proc/zte/bbx/BootRecord ("Mode:2(1:power down 2:reset)").
func parseBootRecord(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if !strings.HasPrefix(s, "Mode:") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(s, "Mode:"))
		if strings.HasPrefix(rest, "1") {
			return "power_down"
		}
		if strings.HasPrefix(rest, "2") {
			return "reset"
		}
		if rest != "" {
			return rest
		}
	}
	return ""
}

// parseIwprivStatTemp extracts "CurrentTemperature = 48" from iwpriv <if> stat output.
func parseIwprivStatTemp(raw string) (int, bool) {
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if !strings.HasPrefix(s, "CurrentTemperature") {
			continue
		}
		eq := strings.Index(s, "=")
		if eq < 0 {
			continue
		}
		v, err := strconv.Atoi(strings.TrimSpace(s[eq+1:]))
		if err == nil && v >= -20 && v <= 150 {
			return v, true
		}
	}
	return 0, false
}

// parseProcCPUFreqMHz parses ZTE /proc/cpufreq ("cpu_freq    :    1000").
func parseProcCPUFreqMHz(raw string) int {
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if idx := strings.Index(s, ":"); idx >= 0 {
			v, err := strconv.Atoi(strings.TrimSpace(s[idx+1:]))
			if err == nil && v > 0 && v < 10000 {
				return v
			}
		}
	}
	return 0
}

// normalizeKickMAC validates and lowercases a 6-byte Ethernet MAC for sendcmd wlan_mgr kickoutsta.
func normalizeKickMAC(mac string) (string, bool) {
	clean := strings.TrimSpace(mac)
	hw, err := net.ParseMAC(clean)
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}

// validatePPPIfID validates a ZTE PPP interface ID (e.g. "DEV.PPP.IF1").
func validatePPPIfID(ifID string) (string, bool) {
	s := strings.TrimSpace(ifID)
	if s == "" {
		return "DEV.PPP.IF1", true
	}
	if !strings.HasPrefix(s, "DEV.PPP.IF") {
		return "", false
	}
	num := strings.TrimPrefix(s, "DEV.PPP.IF")
	if num == "" || len(num) > 2 {
		return "", false
	}
	for _, r := range num {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return s, true
}

// resolveServiceToggle maps a whitelisted service name to its exact ZTE cspd DB table, key & value.
func resolveServiceToggle(service string, enable bool) (table, key, val string, ok bool) {
	v := "0"
	if enable {
		v = "1"
	}
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "ftp":
		return "FTPServerCfg", "FtpEnable", v, true
	case "ftp_anon":
		return "FTPServerCfg", "FtpAnon", v, true
	case "upnp":
		return "UPnPCfg", "EnableUPnPIGD", v, true
	case "dms":
		return "DMSCfg", "Enable", v, true
	case "samba":
		return "SambaCfg", "EnableSmb", v, true
	case "nat_fullcone":
		if enable {
			return "NatMode", "Mode", "2", true
		}
		return "NatMode", "Mode", "0", true
	case "anti_arp_mitm":
		return "AntiArpMitm", "Enable", v, true
	case "anti_dos":
		return "FWLevel", "AntiDoSEnable", v, true
	default:
		return "", "", "", false
	}
}

// parseServicesSection parses tagged "@@SVC:<Table>@@" sendcmd DB dumps into a map of live service states.
// Only services whose table actually exists on the target router are included in the returned map.
func parseServicesSection(raw string) map[string]bool {
	res := make(map[string]bool)
	curTbl := ""
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "@@SVC:") && strings.HasSuffix(s, "@@") {
			curTbl = strings.TrimSuffix(strings.TrimPrefix(s, "@@SVC:"), "@@")
			continue
		}
		if curTbl == "" || !strings.Contains(s, "name=") || !strings.Contains(s, "val=") {
			continue
		}
		extractAttr := func(attr string) string {
			p := attr + `="`
			i := strings.Index(s, p)
			if i < 0 {
				return ""
			}
			rest := s[i+len(p):]
			j := strings.Index(rest, `"`)
			if j < 0 {
				return ""
			}
			return rest[:j]
		}
		k := extractAttr("name")
		v := extractAttr("val")
		switch curTbl {
		case "FTPServerCfg":
			if k == "FtpEnable" {
				res["ftp"] = (v == "1")
			} else if k == "FtpAnon" {
				res["ftp_anon"] = (v == "1")
			}
		case "UPnPCfg":
			if k == "EnableUPnPIGD" {
				res["upnp"] = (v == "1")
			}
		case "DMSCfg":
			if k == "Enable" {
				res["dms"] = (v == "1")
			}
		case "SambaCfg":
			if k == "EnableSmb" {
				res["samba"] = (v == "1")
			}
		case "NatMode":
			if k == "Mode" {
				res["nat_fullcone"] = (v == "2")
			}
		case "AntiArpMitm":
			if k == "Enable" {
				res["anti_arp_mitm"] = (v == "1")
			}
		case "FWLevel":
			if k == "AntiDoSEnable" {
				res["anti_dos"] = (v == "1")
			}
		}
	}
	return res
}
