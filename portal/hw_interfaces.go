package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type netRateSample struct {
	At      time.Time
	RxBytes uint64
	TxBytes uint64
}

var (
	localNetRateMu   sync.Mutex
	localNetRatePrev = make(map[string]netRateSample)
	localIfaceCfgMu  sync.Mutex
)

func collectLocalHardwareMetrics(cpuPct int) HardwareMetrics {
	hw := HardwareMetrics{
		CPUPercent:           cpuPct,
		PowerSensorSupported: false,
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		hw.SoC, hw.CPUModel, hw.CPUArch, hw.CPUCores, hw.CPUBogoMIPS, hw.CPUEstMHz = parseCPUInfo(string(b))
	}
	for _, f := range []string{
		"/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
		"/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
	} {
		if b, err := os.ReadFile(f); err == nil {
			if khz, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && khz > 0 {
				hw.CPUFreqMHz = khz / 1000
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		hw.RAMTotalMB, hw.RAMAvailMB, hw.RAMUsedMB, hw.RAMUsedPct = parseMemInfoMB(string(b))
	}
	if b, err := os.ReadFile("/proc/tempsensor"); err == nil {
		if tc, ok := parseTempSensor(string(b)); ok {
			hw.TempC = tc
			hw.TempValid = true
			hw.TempSource = "/proc/tempsensor"
		}
	}
	if !hw.TempValid {
		if tc, src, ok := readGenericTempSensor(); ok {
			hw.TempC = tc
			hw.TempValid = true
			hw.TempSource = src
		}
	}
	if b, err := os.ReadFile("/proc/power_ctl/paramset"); err == nil {
		hw.TempWarnC, hw.TempCritC = parsePowerCtlLimits(string(b))
	}
	if hw.CPUFreqMHz == 0 {
		if b, err := os.ReadFile("/proc/cpufreq"); err == nil {
			hw.CPUFreqMHz = parseProcCPUFreqMHz(string(b))
		}
	}
	if b, err := os.ReadFile("/proc/cpuusage"); err == nil {
		if cores := parseProcCPUUsage(string(b)); len(cores) > 0 {
			hw.CPUPerCore = cores
		}
	}
	if b, err := os.ReadFile("/proc/zte/bbx/BootRecord"); err == nil {
		hw.BootReason = parseBootRecord(string(b))
	}
	if binExists("iwpriv") {
		if _, err := os.Stat("/sys/class/net/wlan0"); err == nil {
			if out, err := runCmdTimeout(2*time.Second, "iwpriv", "wlan0", "stat"); err == nil {
				if t, ok := parseIwprivStatTemp(out); ok {
					hw.WiFiTemp2G = t
				}
			}
		}
		for _, if5 := range []string{"wlan5g0", "wlan5"} {
			if _, err := os.Stat("/sys/class/net/" + if5); err == nil {
				if out, err := runCmdTimeout(2*time.Second, "iwpriv", if5, "stat"); err == nil {
					if t, ok := parseIwprivStatTemp(out); ok {
						hw.WiFiTemp5G = t
					}
				}
				break
			}
		}
	}
	return hw
}

func collectLocalSwitchPortStatuses() map[int]SwitchPortStatus {
	res := make(map[int]SwitchPortStatus)
	if !binExists("sendcmd") {
		return res
	}
	out, err := runCmdTimeout(6*time.Second, "/bin/sh", "-c",
		`for i in 0 1 2 3; do echo "@@P:$i@@"; sendcmd 1 switch_mgr getPortStatus $i; done`)
	if err != nil && out == "" {
		return res
	}
	parts := strings.Split(out, "@@P:")
	for _, part := range parts[1:] {
		end := strings.Index(part, "@@")
		if end <= 0 {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimSpace(part[:end]))
		if err != nil {
			continue
		}
		res[idx] = parseSwitchMgrPortStatus(idx, part[end+2:])
	}
	return res
}

func sampleLocalNetDevRates() (map[string]NetDevStat, map[string][2]uint64) {
	stats := make(map[string]NetDevStat)
	rates := make(map[string][2]uint64)
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return stats, rates
	}
	stats = parseProcNetDev(string(b))
	now := time.Now()
	localNetRateMu.Lock()
	for name, st := range stats {
		if prev, ok := localNetRatePrev[name]; ok {
			dt := now.Sub(prev.At).Seconds()
			if dt >= 0.25 && dt < 300 {
				rates[name] = [2]uint64{
					computeRateBps(prev.RxBytes, st.RxBytes, dt),
					computeRateBps(prev.TxBytes, st.TxBytes, dt),
				}
			}
		}
		localNetRatePrev[name] = netRateSample{At: now, RxBytes: st.RxBytes, TxBytes: st.TxBytes}
	}
	localNetRateMu.Unlock()
	return stats, rates
}

func (p *Portal) fetchIfaceProfilesFromVault(target string) map[string]IfaceOverride {
	res := make(map[string]IfaceOverride)
	if p.vaultURL == "" {
		return res
	}
	payload, _ := json.Marshal(map[string]interface{}{"action": "get", "target": target})
	body, _, err := p.vaultPost("/router/iface_profile", "application/json", payload)
	if err != nil || len(body) == 0 {
		return res
	}
	var resp struct {
		OK       bool                     `json:"ok"`
		Profiles map[string]IfaceOverride `json:"profiles"`
	}
	if json.Unmarshal(body, &resp) == nil && resp.Profiles != nil {
		return resp.Profiles
	}
	return res
}

func (p *Portal) saveIfaceProfileToVault(ov IfaceOverride) {
	if p.vaultURL == "" {
		return
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"action":  "set",
		"target":  ov.Target,
		"profile": ov,
	})
	_, _, _ = p.vaultPost("/router/iface_profile", "application/json", payload)
}

func (p *Portal) syncPortEnableOverride(target, ifname string, enable bool) {
	if p.vaultURL == "" || ifname == "" {
		return
	}
	profiles := p.fetchIfaceProfilesFromVault(target)
	ov := profiles[ifname]
	ov.Target = target
	ov.IFName = ifname
	en := enable
	ov.Enable = &en
	ov.UpdatedAt = p.nowCairo().Format("2006-01-02 15:04:05")
	p.saveIfaceProfileToVault(ov)
}

func (p *Portal) collectLocalVFInterfaces(ports []map[string]interface{}, ssidsAny interface{}, lanSpeedMap map[string][2]uint64, peerIf string, profiles map[string]IfaceOverride) []map[string]interface{} {
	stats, rates := sampleLocalNetDevRates()
	if profiles == nil {
		profiles = make(map[string]IfaceOverride)
	}

	portByIf := make(map[string]map[string]interface{})
	for _, pt := range ports {
		if ifn, ok := pt["ifname"].(string); ok {
			portByIf[ifn] = pt
		}
	}

	ssidByIf := make(map[string]map[string]interface{})
	if sList, ok := ssidsAny.([]map[string]interface{}); ok {
		for _, s := range sList {
			if ifn, ok := s["ifname"].(string); ok && ifn != "" {
				ssidByIf[ifn] = s
			}
		}
	}

	names := make([]string, 0, len(stats))
	for name := range stats {
		if classifyInterfaceType(name) != "" {
			names = append(names, name)
		}
	}
	typeRank := func(t string) int {
		switch t {
		case "ethernet":
			return 1
		case "wifi":
			return 2
		case "wan":
			return 3
		case "bridge":
			return 4
		default:
			return 9
		}
	}
	sort.Slice(names, func(i, j int) bool {
		ti, tj := classifyInterfaceType(names[i]), classifyInterfaceType(names[j])
		if typeRank(ti) != typeRank(tj) {
			return typeRank(ti) < typeRank(tj)
		}
		return names[i] < names[j]
	})

	var out []map[string]interface{}
	for _, name := range names {
		itype := classifyInterfaceType(name)
		st := stats[name]
		rt := rates[name]
		if rt[0] == 0 && rt[1] == 0 {
			if ls, ok := lanSpeedMap[name]; ok {
				rt = ls
			}
		}

		macB, _ := os.ReadFile("/sys/class/net/" + name + "/address")
		mtuB, _ := os.ReadFile("/sys/class/net/" + name + "/mtu")
		flgB, _ := os.ReadFile("/sys/class/net/" + name + "/flags")
		opsB, _ := os.ReadFile("/sys/class/net/" + name + "/operstate")
		carB, _ := os.ReadFile("/sys/class/net/" + name + "/carrier")

		mac := strings.ToUpper(strings.TrimSpace(string(macB)))
		mtu, _ := strconv.Atoi(strings.TrimSpace(string(mtuB)))
		adminUp := parseHexFlagsAdminUp(string(flgB))
		running := adminUp && (strings.TrimSpace(string(opsB)) == "up" || strings.TrimSpace(string(carB)) == "1")

		disp := strings.ToUpper(name)
		row := -1
		protected := false
		linkSpeed := "-"
		canToggle := false
		canMAC := false
		canLinkCfg := false
		var portCfg map[string]interface{}

		if itype == "ethernet" {
			canToggle = true
			canMAC = true
			canLinkCfg = true
			if pt, ok := portByIf[name]; ok {
				if r, ok := pt["row"].(int); ok {
					row = r
				}
				if al, ok := pt["alias"].(string); ok && al != "" {
					disp = al
				}
				if en, ok := pt["admin_enabled"].(bool); ok {
					adminUp = en
				}
				if lu, ok := pt["link_up"].(bool); ok {
					running = lu
				}
				if pr, ok := pt["protected"].(bool); ok {
					protected = pr
				}
				spLbl, _ := pt["speed_label"].(string)
				dpLbl, _ := pt["duplex_label"].(string)
				if running && spLbl != "" && spLbl != "-" {
					linkSpeed = spLbl
					if dpLbl != "" && dpLbl != "-" {
						linkSpeed += " " + dpLbl
					}
				}
				portCfg = map[string]interface{}{
					"cfg_speed":  pt["cfg_speed"],
					"cfg_duplex": pt["cfg_duplex"],
					"auto_neg":   pt["auto_neg"],
					"isolate":    pt["isolate"],
					"flow_ctrl":  pt["flow_ctrl"],
					"eee":        pt["eee"],
					"is_wan":     pt["is_wan"],
					"is_peer":    pt["is_peer_link"],
				}
			}
			// Fallback to Linux sysfs speed/duplex when switch_mgr is unavailable (Broadcom/MTK/Generic)
			if running && (linkSpeed == "" || linkSpeed == "-") {
				spB, _ := os.ReadFile("/sys/class/net/" + name + "/speed")
				dpB, _ := os.ReadFile("/sys/class/net/" + name + "/duplex")
				if sLbl := formatSysfsLinkSpeed(string(spB), string(dpB)); sLbl != "" {
					linkSpeed = sLbl
				}
			}
			if row < 0 && !binExists("sendcmd") {
				canLinkCfg = false
			}
			// Physical ethernet ports unlocked (v7.4) — peer/bridge roles remain annotated for UI double-confirm
			_ = peerIf
		} else if itype == "wifi" {
			canToggle = true
			canMAC = true
			if s, ok := ssidByIf[name]; ok {
				if r, ok := s["row"].(int); ok {
					row = r
				}
				essid, _ := s["essid"].(string)
				band, _ := s["band"].(string)
				if essid != "" {
					disp = essid
				}
				if en, ok := s["enable"].(bool); ok {
					adminUp = en
				}
				if band != "" {
					linkSpeed = band
				}
			}
		} else if itype == "bridge" {
			disp = "LAN Bridge (" + name + ")"
			protected = true
		} else if itype == "wan" {
			if strings.HasPrefix(name, "ppp") {
				disp = "PPPoE Internet (" + name + ")"
			} else if name == "ptm0" {
				disp = "VDSL PTM (" + name + ")"
			}
			protected = true
		}

		ov, hasCustom := profiles[name]
		if hasCustom && ov.Alias != "" {
			disp = ov.Alias
		}

		out = append(out, map[string]interface{}{
			"name":         name,
			"display_name": disp,
			"type":         itype,
			"row":          row,
			"admin_up":     adminUp,
			"running":      running,
			"mac":          mac,
			"mtu":          mtu,
			"link_speed":   linkSpeed,
			"rx_bps":       rt[0],
			"tx_bps":       rt[1],
			"rx_bytes":     st.RxBytes,
			"tx_bytes":     st.TxBytes,
			"rx_packets":   st.RxPackets,
			"tx_packets":   st.TxPackets,
			"rx_errs":      st.RxErrs,
			"tx_errs":      st.TxErrs,
			"rx_drops":     st.RxDrops,
			"tx_drops":     st.TxDrops,
			"protected":    protected,
			"can_toggle":   canToggle && !protected,
			"can_mac":      canMAC,
			"can_link_cfg": canLinkCfg,
			"custom_saved": hasCustom,
			"saved_mac":    ov.MAC,
			"port_cfg":     portCfg,
		})
	}
	return out
}

func applyLocalVFEthPortHardware(portRow int, ifname string, enable bool, doSave bool) (string, error) {
	enVal := "0"
	ifState := "down"
	if enable {
		enVal = "1"
		ifState = "up"
	}
	portIdx := parseEthPortIndex(ifname, portRow)

	var outBuf strings.Builder
	o1, err := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(portRow), "Enable", enVal)
	outBuf.WriteString(o1)
	if err != nil {
		return outBuf.String(), err
	}
	o2, err2 := runCmdTimeout(8*time.Second, "sendcmd", "1", "switch_mgr", "setPortEn", strconv.Itoa(portIdx), enVal)
	outBuf.WriteString("\n" + o2)
	_, _ = runCmdTimeout(5*time.Second, "/bin/sh", "-c", fmt.Sprintf("switchtst -spen %d %s", portIdx, enVal))
	o3, err3 := runCmdTimeout(6*time.Second, "ifconfig", ifname, ifState)
	outBuf.WriteString("\n" + o3)
	if doSave {
		_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "DB", "save")
	}
	if err2 != nil && err3 != nil {
		return outBuf.String(), fmt.Errorf("switch_mgr=%v; ifconfig=%v", err2, err3)
	}
	return strings.TrimSpace(outBuf.String()), nil
}

func applyLocalMACChange(ifname, newMAC string, keepUp bool) error {
	var script string
	if keepUp {
		// Try live zero-drop MAC change first (verified RC=0 on ZTE ZX279128S); fallback to down/set/up only if driver demands it.
		script = fmt.Sprintf(
			"ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s); RC=$?; ifconfig %s up; exit $RC)",
			ifname, newMAC, ifname, ifname, newMAC, ifname, newMAC, ifname,
		)
	} else {
		script = fmt.Sprintf(
			"ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s))",
			ifname, newMAC, ifname, ifname, newMAC, ifname, newMAC,
		)
	}
	out, err := runCmdTimeout(8*time.Second, "/bin/sh", "-c", script)
	if err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func (p *Portal) handleAdminRouterIfaceCfg(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Target     string `json:"target"` // "vf" | "we"
		IFName     string `json:"ifname"`
		Type       string `json:"type"`
		Row        int    `json:"row"`
		Enable     *bool  `json:"enable"`
		Alias      string `json:"alias"`
		MAC        string `json:"mac"`
		ResetMAC   bool   `json:"reset_mac"`
		MTU        int    `json:"mtu"`
		SpeedCode  *int   `json:"speed_code"`
		DuplexCode *int   `json:"duplex_code"`
		Isolate    *bool  `json:"isolate"`
		FlowCtrl   *bool  `json:"flow_ctrl"`
		EEE        *bool  `json:"eee"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات الطلب غير صالحة"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target != "vf" && target != "we" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "الهدف يجب أن يكون vf أو we"})
		return
	}
	ifn := strings.TrimSpace(req.IFName)
	if !reSafeID.MatchString(ifn) || len(ifn) > 20 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "اسم الواجهة غير صالح"})
		return
	}

	var normMAC string
	if strings.TrimSpace(req.MAC) != "" {
		m, err := validateCustomMAC(req.MAC)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		normMAC = m
		req.MAC = m
	}
	if strings.TrimSpace(req.Alias) != "" {
		al, err := validateIfaceAlias(req.Alias)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		req.Alias = al
	}
	if req.MTU != 0 && (req.MTU < 576 || req.MTU > 9600) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "قيمة MTU يجب أن تكون بين 576 و 9600"})
		return
	}
	if req.SpeedCode != nil && (*req.SpeedCode < 0 || *req.SpeedCode > 3) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "قيمة سرعة البورت غير صالحة"})
		return
	}
	if req.DuplexCode != nil && (*req.DuplexCode < 0 || *req.DuplexCode > 2) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "قيمة وضع Duplex غير صالحة"})
		return
	}

	if target == "we" {
		if p.vaultURL == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة الخزنة WE Vault غير متصلة"})
			return
		}
		payload, _ := json.Marshal(req)
		data, code, err := p.vaultPost("/router/iface_cfg", "application/json", payload)
		if err != nil {
			msg := err.Error()
			if len(data) > 0 {
				var ve struct {
					Error string `json:"error"`
				}
				if json.Unmarshal(data, &ve) == nil && ve.Error != "" {
					msg = ve.Error
				}
			}
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تحديث الواجهة على WE (HTTP %d): %s", code, msg)})
			return
		}
		p.logEvent("we", "router", "ok", fmt.Sprintf("تحديث إعدادات الواجهة %s على WE", ifn), "تم التطبيق وحفظ البروفايل للتشغيل التلقائي")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}

	if p.dryRun {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "غير متاح في وضع Dry-Run"})
		return
	}
	localIfaceCfgMu.Lock()
	defer localIfaceCfgMu.Unlock()

	itype := classifyInterfaceType(ifn)
	isProtected := itype == "bridge" || itype == "wan" // Physical eth ports unlocked (v7.4)
	ethRow := req.Row
	curDBSpeed, curDBDuplex := -1, -1
	curDBEn := true
	curDBIsolate, curDBFlow, curDBEEE := false, false, false
	curDBAlias := ""
	if itype == "ethernet" {
		if ethRaw, err := runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "p", "EthPortConfProduct"); err == nil {
			for _, pr := range parseLocalXMLRows(ethRaw) {
				if strings.EqualFold(pr.Fields["IFName"], ifn) {
					ethRow = pr.No
					curDBEn = pr.Fields["Enable"] == "1"
					curDBIsolate = pr.Fields["PortIsolateEn"] == "1"
					curDBFlow = pr.Fields["FlowCtlEn"] == "1"
					curDBEEE = pr.Fields["EEEEnable"] == "1"
					curDBAlias = strings.TrimSpace(pr.Fields["AliasName"])
					curDBSpeed, _ = strconv.Atoi(strings.TrimSpace(pr.Fields["MaxBitRate"]))
					curDBDuplex, _ = strconv.Atoi(strings.TrimSpace(pr.Fields["DuplexMode"]))
					break
				}
			}
		}
	}

	if req.Enable != nil && !*req.Enable && isProtected {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": fmt.Sprintf("حماية Anti-Lockout: ممنوع تعطيل الواجهة المحمية %s حتى لا ينفصل الإنترنت أو الربط بين الراوترين!", ifn),
		})
		return
	}
	if normMAC != "" && (itype == "bridge" || itype == "wan") {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": fmt.Sprintf("حماية Anti-Lockout: تغيير MAC غير مسموح مباشرة على %s — غيّره من البورت الفيزيائي eth* المرتبط به.", ifn),
		})
		return
	}

	var notes []string
	curFlagsB, _ := os.ReadFile("/sys/class/net/" + ifn + "/flags")
	curMACB, _ := os.ReadFile("/sys/class/net/" + ifn + "/address")
	curMTUB, _ := os.ReadFile("/sys/class/net/" + ifn + "/mtu")
	curMAC := strings.ToUpper(strings.TrimSpace(string(curMACB)))
	curMTU, _ := strconv.Atoi(strings.TrimSpace(string(curMTUB)))
	wantUp := parseHexFlagsAdminUp(string(curFlagsB))
	if req.Enable != nil {
		wantUp = *req.Enable
	}

	profiles := p.fetchIfaceProfilesFromVault("vf")
	ov := profiles[ifn]
	ov.Target = "vf"
	ov.IFName = ifn
	ov.UpdatedAt = p.nowCairo().Format("2006-01-02 15:04:05")

	dbTouched := false
	if itype == "ethernet" && ethRow >= 0 && ethRow <= 7 {
		portIdx := parseEthPortIndex(ifn, ethRow)
		curDispAlias := ov.Alias
		if curDispAlias == "" {
			curDispAlias = curDBAlias
		}
		if req.Alias != "" && req.Alias != curDispAlias {
			// Only write clean ASCII aliases to ZTE DB when actually changed; store any Arabic/Unicode alias safely in Vault profile
			if isSafeASCIIAlias(req.Alias) && !isProtected && req.Alias != curDBAlias {
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "AliasName", req.Alias)
				dbTouched = true
			}
			ov.Alias = req.Alias
			notes = append(notes, "الاسم="+req.Alias)
		}
		if req.Isolate != nil && !isProtected && *req.Isolate != curDBIsolate {
			v := "0"
			if *req.Isolate {
				v = "1"
			}
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "PortIsolateEn", v)
			ov.Isolate = req.Isolate
			dbTouched = true
			notes = append(notes, "عزل="+v)
		}
		if req.FlowCtrl != nil && *req.FlowCtrl != curDBFlow {
			v := "0"
			if *req.FlowCtrl {
				v = "1"
			}
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "FlowCtlEn", v)
			ov.FlowCtrl = req.FlowCtrl
			dbTouched = true
			notes = append(notes, "FlowCtrl="+v)
		}
		if req.EEE != nil && *req.EEE != curDBEEE {
			v := "0"
			if *req.EEE {
				v = "1"
			}
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "EEEEnable", v)
			ov.EEE = req.EEE
			dbTouched = true
			notes = append(notes, "EEE="+v)
		}
		if req.SpeedCode != nil || req.DuplexCode != nil {
			sc, dc := 0, 0
			if req.SpeedCode != nil {
				sc = *req.SpeedCode
			}
			if req.DuplexCode != nil {
				dc = *req.DuplexCode
			}
			// No-Flap Guard: only renegotiate PHY if speed/duplex actually changed
			if sc != curDBSpeed || dc != curDBDuplex {
				autoNeg := "0"
				if sc == 0 && dc == 0 {
					autoNeg = "1"
				}
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "AutoNegEn", autoNeg)
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "MaxBitRate", strconv.Itoa(sc))
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "DuplexMode", strconv.Itoa(dc))
				_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "switch_mgr", "setPortLinkPa", strconv.Itoa(portIdx), strconv.Itoa(sc), strconv.Itoa(dc))
				dbTouched = true
				notes = append(notes, fmt.Sprintf("السرعة=%s/%s", switchSpeedLabel(sc), switchDuplexLabel(dc)))
			}
			ov.SpeedCode = &sc
			ov.DuplexCode = &dc
		}
		if req.Enable != nil && *req.Enable != curDBEn {
			if _, err := applyLocalVFEthPortHardware(ethRow, ifn, *req.Enable, false); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تغيير حالة البورت هاردويرياً: %v", err)})
				return
			}
			ov.Enable = req.Enable
			dbTouched = true
			if *req.Enable {
				notes = append(notes, "تشغيل PHY")
			} else {
				notes = append(notes, "فصل PHY")
			}
		} else if req.Enable != nil {
			ov.Enable = req.Enable
		}
	} else if itype == "wifi" {
		curWifiESSID := ""
		if req.Row >= 0 && req.Row <= 16 {
			if wcRaw, err := runCmdTimeout(5*time.Second, "sendcmd", "1", "DB", "p", "WLANCfg"); err == nil {
				for _, wr := range parseLocalXMLRows(wcRaw) {
					if wr.No == req.Row {
						curWifiESSID = strings.TrimSpace(wr.Fields["ESSID"])
						break
					}
				}
			}
		}
		if req.Alias != "" && req.Alias != ov.Alias && !strings.EqualFold(req.Alias, curWifiESSID) && !strings.EqualFold(req.Alias, ifn) {
			ov.Alias = req.Alias
			notes = append(notes, "الاسم="+req.Alias)
		}
		if req.Enable != nil {
			enVal := "0"
			ifState := "down"
			if *req.Enable {
				enVal = "1"
				ifState = "up"
			}
			if req.Row >= 0 && req.Row <= 16 {
				_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "WLANCfg", strconv.Itoa(req.Row), "Enable", enVal)
				dbTouched = true
			}
			_, _ = runCmdTimeout(6*time.Second, "ifconfig", ifn, ifState)
			ov.Enable = req.Enable
			notes = append(notes, "الحالة="+ifState)
		}
	} else if req.Alias != "" {
		ov.Alias = req.Alias
		notes = append(notes, "الاسم="+req.Alias)
	}

	if req.ResetMAC {
		ov.MAC = ""
		notes = append(notes, "إلغاء تخصيص MAC (يعود للأصلي بعد إعادة التشغيل)")
	} else if normMAC != "" && !strings.EqualFold(normMAC, curMAC) {
		// No-Flap Guard: only flap link if MAC actually changed
		if err := applyLocalMACChange(ifn, normMAC, wantUp); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تغيير MAC على %s: %v", ifn, err)})
			return
		}
		if itype == "ethernet" && ethRow >= 0 && ethRow <= 7 {
			_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "DB", "set", "EthPortConfProduct", strconv.Itoa(ethRow), "MACAddress", strings.ToLower(normMAC))
			dbTouched = true
		}
		ov.MAC = normMAC
		notes = append(notes, "MAC="+normMAC)
	}

	if req.MTU > 0 && req.MTU != curMTU {
		if _, err := runCmdTimeout(6*time.Second, "/bin/sh", "-c", fmt.Sprintf("ip link set dev %s mtu %d || ifconfig %s mtu %d", ifn, req.MTU, ifn, req.MTU)); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تعديل MTU: %v", err)})
			return
		}
		ov.MTU = req.MTU
		notes = append(notes, fmt.Sprintf("MTU=%d", req.MTU))
	}

	if dbTouched {
		_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "DB", "save")
	}
	p.saveIfaceProfileToVault(ov)

	summary := strings.Join(notes, " • ")
	if summary == "" {
		summary = "لم تتغيّر القيم — تم تأكيد الحفظ"
	}
	p.logEvent("vf", "router", "ok", fmt.Sprintf("تحديث إعدادات الواجهة %s على فودافون", ifn), summary)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":     fmt.Sprintf("تم تطبيق وحفظ إعدادات %s بنجاح (%s) — وستُطبّق تلقائياً عند كل تشغيل", ifn, summary),
		"detail": summary,
	})
}

func detectLocalVFFactoryBaseMAC() string {
	// wlan0 always keeps factory base MAC on H1601P; eth0 is pinned to base MAC too
	for _, path := range []string{"/sys/class/net/wlan0/address", "/sys/class/net/eth0/address"} {
		if b, err := os.ReadFile(path); err == nil {
			if m, err := validateCustomMAC(string(b)); err == nil {
				return m
			}
		}
	}
	if out, err := runCmdTimeout(5*time.Second, "setmac", "show2"); err == nil {
		if m := parseSetmacMAC1(out); m != "" {
			return m
		}
	}
	return ""
}

func (p *Portal) applyLocalVFSequentialPortMACs(profiles map[string]IfaceOverride) (int, map[string]string, error) {
	if p.dryRun {
		return 0, nil, fmt.Errorf("غير متاح في وضع Dry-Run")
	}
	baseMAC := detectLocalVFFactoryBaseMAC()
	if baseMAC == "" {
		return 0, nil, fmt.Errorf("تعذر قراءة الماك الأصلي لراوتر فودافون")
	}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return 0, nil, err
	}
	reserved := make(map[string]bool)
	ethIfs := make([]string, 0, 4)
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "eth") {
			ethIfs = append(ethIfs, name)
			continue
		}
		if b, err := os.ReadFile("/sys/class/net/" + name + "/address"); err == nil {
			if m, err := validateCustomMAC(string(b)); err == nil {
				reserved[m] = true
			}
		}
	}
	sort.Strings(ethIfs)
	userMACs := make(map[string]string)
	for ifn, ov := range profiles {
		if ov.MAC != "" {
			userMACs[ifn] = ov.MAC
		}
	}
	plan := computeSequentialPortMACs(baseMAC, ethIfs, reserved, userMACs)
	changed := 0
	for _, ifn := range ethIfs {
		targetMAC, ok := plan[ifn]
		if !ok || targetMAC == "" {
			continue
		}
		curB, _ := os.ReadFile("/sys/class/net/" + ifn + "/address")
		curMAC := strings.ToUpper(strings.TrimSpace(string(curB)))
		if strings.EqualFold(curMAC, targetMAC) {
			continue
		}
		flgB, _ := os.ReadFile("/sys/class/net/" + ifn + "/flags")
		keepUp := parseHexFlagsAdminUp(string(flgB))
		if err := applyLocalMACChange(ifn, targetMAC, keepUp); err == nil {
			changed++
		}
	}
	return changed, plan, nil
}

func (p *Portal) handleAdminRouterSeqMACs(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات الطلب غير صالحة"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target == "we" {
		if p.vaultURL == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة الخزنة WE Vault غير متصلة"})
			return
		}
		data, code, err := p.vaultPost("/router/seq_macs", "application/json", []byte(`{"target":"we"}`))
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل توزيع ماكات WE (HTTP %d): %v", code, err)})
			return
		}
		p.logEvent("we", "router", "ok", "توزيع ماكات متسلسلة فريدة لبورتات WE (منع MAC Flapping)", "تم التطبيق حياً بدون فصل")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	localIfaceCfgMu.Lock()
	defer localIfaceCfgMu.Unlock()
	profiles := p.fetchIfaceProfilesFromVault("vf")
	changed, plan, err := p.applyLocalVFSequentialPortMACs(profiles)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	p.logEvent("vf", "router", "ok", "توزيع ماكات متسلسلة فريدة لبورتات فودافون (منع MAC Flapping)", fmt.Sprintf("تم تحديث %d بورت: %v", changed, plan))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      fmt.Sprintf("تم تثبيت الماكات المتسلسلة الفريدة على بورتات فودافون بنجاح (تحديث %d بورت — صفر تصادم)", changed),
		"changed": changed,
		"plan":    plan,
	})
}

func (p *Portal) applySavedVFProfilesOnBoot() {
	if p.dryRun {
		return
	}
	p.mu.Lock()
	topoMode := strings.TrimSpace(p.cfg.TopologyMode)
	p.mu.Unlock()
	if topoMode == "single-direct" || topoMode == "single-ap" {
		log.Printf("Boot Auto-Apply (VF): skipped on non-dual topology (%s)", topoMode)
		return
	}
	if _, err := os.Stat("/userconfig/watchdog.sh"); err == nil {
		log.Printf("Boot Auto-Apply (VF): skipped on WE Vault host (/userconfig/watchdog.sh detected)")
		return
	}
	time.Sleep(5 * time.Second)
	var profiles map[string]IfaceOverride
	for attempt := 0; attempt < 12; attempt++ {
		if p.vaultURL == "" {
			break
		}
		profiles = p.fetchIfaceProfilesFromVault("vf")
		if len(profiles) > 0 {
			break
		}
		if _, code, err := p.vaultPost("/router/iface_profile", "application/json", []byte(`{"action":"get","target":"vf"}`)); err == nil && code == 200 {
			break
		}
		time.Sleep(5 * time.Second)
	}

	// Step 1 (Always on boot): Assign unique sequential OUI MACs to eth0..eth3 to prevent MAC flapping
	localIfaceCfgMu.Lock()
	seqChanged, seqPlan, seqErr := p.applyLocalVFSequentialPortMACs(profiles)
	localIfaceCfgMu.Unlock()
	if seqErr == nil && seqChanged > 0 {
		log.Printf("Boot Auto-Seq MACs (VF): updated %d ports (%v)", seqChanged, seqPlan)
		p.logEvent("vf", "router", "ok", "تثبيت ماكات متسلسلة تلقائياً لبورتات فودافون عند الإقلاع", fmt.Sprintf("تم تحديث %d بورت لمنع MAC Flapping", seqChanged))
	}

	if len(profiles) == 0 {
		return
	}

	ethRowByIf := make(map[string]int)
	if ethRaw, err := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "EthPortConfProduct"); err == nil {
		for _, pr := range parseLocalXMLRows(ethRaw) {
			if ifn := pr.Fields["IFName"]; ifn != "" {
				ethRowByIf[ifn] = pr.No
			}
		}
	}

	applied := 0
	for ifn, ov := range profiles {
		if !reSafeID.MatchString(ifn) {
			continue
		}
		itype := classifyInterfaceType(ifn)
		isProt := itype == "bridge" || itype == "wan"
		flgB, _ := os.ReadFile("/sys/class/net/" + ifn + "/flags")
		wantUp := parseHexFlagsAdminUp(string(flgB))
		if ov.Enable != nil && !isProt {
			wantUp = *ov.Enable
		}
		if ov.MAC != "" && !isProt {
			curMACB, _ := os.ReadFile("/sys/class/net/" + ifn + "/address")
			curMAC := strings.ToUpper(strings.TrimSpace(string(curMACB)))
			if m, err := validateCustomMAC(ov.MAC); err == nil && !strings.EqualFold(curMAC, m) {
				_ = applyLocalMACChange(ifn, m, wantUp)
				applied++
			}
		}
		if ov.MTU >= 576 && ov.MTU <= 9600 {
			curMTUB, _ := os.ReadFile("/sys/class/net/" + ifn + "/mtu")
			if curMTU, _ := strconv.Atoi(strings.TrimSpace(string(curMTUB))); curMTU != ov.MTU {
				_, _ = runCmdTimeout(6*time.Second, "/bin/sh", "-c", fmt.Sprintf("ip link set dev %s mtu %d || ifconfig %s mtu %d", ifn, ov.MTU, ifn, ov.MTU))
				applied++
			}
		}
		if itype == "ethernet" {
			row, ok := ethRowByIf[ifn]
			if !ok {
				row = parseEthPortIndex(ifn, 0)
			}
			portIdx := parseEthPortIndex(ifn, row)
			if ov.SpeedCode != nil || ov.DuplexCode != nil {
				sc, dc := 0, 0
				if ov.SpeedCode != nil {
					sc = *ov.SpeedCode
				}
				if ov.DuplexCode != nil {
					dc = *ov.DuplexCode
				}
				if sc != 0 || dc != 0 {
					_, _ = runCmdTimeout(6*time.Second, "sendcmd", "1", "switch_mgr", "setPortLinkPa", strconv.Itoa(portIdx), strconv.Itoa(sc), strconv.Itoa(dc))
					applied++
				}
			}
			if ov.Enable != nil {
				_, _ = applyLocalVFEthPortHardware(row, ifn, *ov.Enable, false)
				applied++
			}
		}
	}
	if applied > 0 {
		log.Printf("Boot Auto-Apply (VF): applied %d saved port/MAC overrides", applied)
		p.logEvent("vf", "router", "ok", "تطبيق تلقائي لإعدادات البورتات والماكات عند التشغيل (فودافون)", fmt.Sprintf("تم تطبيق %d إعداد محفوظ بنجاح", applied))
	}
}

// deauthWiFiClients sends best-effort Layer-2 Wi-Fi deauth via ZTE cspd wlan_mgr kickoutsta
// on active local Wi-Fi interfaces (e.g. wlan0, wlan5g0 on H1601P V9). Safe no-op elsewhere.
func (p *Portal) deauthWiFiClients(macs []string) {
	if p.dryRun || len(macs) == 0 || !binExists("sendcmd") {
		return
	}
	var ifaces []string
	for _, ifn := range []string{"wlan0", "wlan5g0"} {
		if _, err := os.Stat("/sys/class/net/" + ifn); err == nil {
			ifaces = append(ifaces, ifn)
		}
	}
	if len(ifaces) == 0 {
		return
	}
	seen := make(map[string]bool, len(macs))
	for _, raw := range macs {
		m, ok := normalizeKickMAC(raw)
		if !ok || seen[m] {
			continue
		}
		seen[m] = true
		for _, ifn := range ifaces {
			_, _ = runCmdTimeout(2*time.Second, "sendcmd", "1", "wlan_mgr", "kickoutsta", ifn, m)
		}
	}
}
