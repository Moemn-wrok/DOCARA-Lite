package main

import (
	"fmt"
	"math"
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
}

type SwitchPortStatus struct {
	PortIdx     int
	Valid       bool
	LinkUp      bool
	SpeedCode   int
	SpeedLabel  string
	DuplexCode  int
	DuplexLabel string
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

type InterfaceInfo struct {
	Name        string                 `json:"name"`
	DisplayName string                 `json:"display_name"`
	Type        string                 `json:"type"`
	Row         int                    `json:"row"`
	AdminUp     bool                   `json:"admin_up"`
	Running     bool                   `json:"running"`
	MAC         string                 `json:"mac"`
	MTU         int                    `json:"mtu"`
	LinkSpeed   string                 `json:"link_speed"`
	RxBps       uint64                 `json:"rx_bps"`
	TxBps       uint64                 `json:"tx_bps"`
	RxBytes     uint64                 `json:"rx_bytes"`
	TxBytes     uint64                 `json:"tx_bytes"`
	RxPackets   uint64                 `json:"rx_packets"`
	TxPackets   uint64                 `json:"tx_packets"`
	RxErrs      uint64                 `json:"rx_errs"`
	TxErrs      uint64                 `json:"tx_errs"`
	RxDrops     uint64                 `json:"rx_drops"`
	TxDrops     uint64                 `json:"tx_drops"`
	Protected   bool                   `json:"protected"`
	CanToggle   bool                   `json:"can_toggle"`
	CanMAC      bool                   `json:"can_mac"`
	CanLinkCfg  bool                   `json:"can_link_cfg"`
	CustomSaved bool                   `json:"custom_saved"`
	SavedMAC    string                 `json:"saved_mac,omitempty"`
	PortCfg     map[string]interface{} `json:"port_cfg,omitempty"`
}

var (
	reVaultMAC        = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)
	reVaultASCIIAlias = regexp.MustCompile(`^[A-Za-z0-9_-]{1,24}$`)
)

func isVaultASCIIAlias(s string) bool {
	return reVaultASCIIAlias.MatchString(strings.TrimSpace(s))
}

func parseVaultCPUInfo(raw string) (soc, model, arch string, cores int, bogo float64, estMHz int) {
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
			estMHz = int(math.Round(bogo / 2.0))
		}
	case "0xc07":
		arch = "ARM Cortex-A7 (ARMv7)"
		if bogo > 100 {
			estMHz = int(math.Round(bogo / 2.0))
		}
	default:
		arch = model
	}
	if soc == "" {
		soc = model
	}
	return soc, model, arch, cores, bogo, estMHz
}

func parseVaultMemInfoMB(raw string) (totalMB, availMB, usedMB uint64, usedPct int) {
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

func parseVaultTempSensor(raw string) (int, bool) {
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "temper value:") || strings.HasPrefix(low, "temp:") {
			if idx := strings.IndexByte(t, ':'); idx >= 0 {
				f := strings.Fields(strings.TrimSpace(t[idx+1:]))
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

func vaultSwitchSpeedLabel(code int) string {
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
	default:
		return "-"
	}
}

func vaultSwitchDuplexLabel(code int) string {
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

func parseVaultSwitchBlock(raw string) map[int]SwitchPortStatus {
	res := make(map[int]SwitchPortStatus)
	parts := strings.Split(raw, "PORT=")
	for _, part := range parts[1:] {
		lines := strings.Split(part, "\n")
		if len(lines) == 0 {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimSpace(lines[0]))
		if err != nil {
			continue
		}
		st := SwitchPortStatus{PortIdx: idx, SpeedLabel: "-", DuplexLabel: "-"}
		for _, ln := range lines[1:] {
			t := strings.TrimSpace(ln)
			low := strings.ToLower(t)
			col := strings.IndexByte(t, ':')
			if col < 0 {
				continue
			}
			toks := strings.Fields(strings.TrimSpace(t[col+1:]))
			if len(toks) == 0 {
				continue
			}
			v, err := strconv.Atoi(strings.TrimRight(toks[0], "!"))
			if err != nil {
				continue
			}
			if strings.Contains(low, "port state is:") {
				st.Valid = true
				st.LinkUp = v == 1
			} else if strings.Contains(low, "port speed is:") {
				st.SpeedCode = v
			} else if strings.Contains(low, "port duplex is:") {
				st.DuplexCode = v
			}
		}
		if st.Valid && st.LinkUp {
			st.SpeedLabel = vaultSwitchSpeedLabel(st.SpeedCode)
			st.DuplexLabel = vaultSwitchDuplexLabel(st.DuplexCode)
		}
		res[idx] = st
	}
	return res
}

func parseVaultNetDev(raw string) map[string]NetDevStat {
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

func validateVaultMAC(mac string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(mac, "-", ":")))
	if !reVaultMAC.MatchString(m) {
		return "", fmt.Errorf("صيغة عنوان MAC غير صالحة")
	}
	if m == "00:00:00:00:00:00" || m == "FF:FF:FF:FF:FF:FF" {
		return "", fmt.Errorf("لا يمكن استخدام عنوان MAC صفري أو Broadcast")
	}
	b0, err := strconv.ParseUint(m[:2], 16, 8)
	if err != nil || (b0&1) != 0 {
		return "", fmt.Errorf("البايت الأول في MAC يجب أن يكون زوجياً (Unicast)")
	}
	return m, nil
}

func vaultEthPortIdx(ifname string, fallback int) int {
	low := strings.ToLower(strings.TrimSpace(ifname))
	if strings.HasPrefix(low, "eth") {
		if n, err := strconv.Atoi(strings.TrimPrefix(low, "eth")); err == nil && n >= 0 && n <= 7 {
			return n
		}
	}
	return fallback
}

func vaultClassifyIface(name string) string {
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
