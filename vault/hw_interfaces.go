package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type weRateSample struct {
	At      time.Time
	RxBytes uint64
	TxBytes uint64
}

type cpuTickSample struct {
	Total uint64
	Idle  uint64
}

var (
	vaultNetRateMu sync.Mutex
	vaultNetPrev   = make(map[string]weRateSample)
	vaultCPUPrev   = make(map[string]cpuTickSample)
	vaultIfaceMu   sync.Mutex
)

func computeVaultCPUPercent(target, statLine string) int {
	f := strings.Fields(statLine)
	if len(f) < 5 || f[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i := 1; i < len(f); i++ {
		v, _ := strconv.ParseUint(f[i], 10, 64)
		total += v
		if i == 4 || i == 5 {
			idle += v
		}
	}
	vaultNetRateMu.Lock()
	prev, ok := vaultCPUPrev[target]
	vaultCPUPrev[target] = cpuTickSample{Total: total, Idle: idle}
	vaultNetRateMu.Unlock()
	if !ok || total <= prev.Total {
		return 0
	}
	dt := total - prev.Total
	di := uint64(0)
	if idle >= prev.Idle {
		di = idle - prev.Idle
	}
	if dt == 0 || di > dt {
		return 0
	}
	return int(((dt - di) * 100) / dt)
}

func (rc *RouterController) getIfaceProfiles(target string) map[string]IfaceOverride {
	prefix := "ifcfg|" + target + "|"
	out := make(map[string]IfaceOverride)
	rc.mu.Lock()
	for k, v := range rc.auth.WiFiPassCache {
		if strings.HasPrefix(k, prefix) {
			var ov IfaceOverride
			if json.Unmarshal([]byte(v), &ov) == nil && ov.IFName != "" {
				out[ov.IFName] = ov
			}
		}
	}
	rc.mu.Unlock()
	return out
}

func (rc *RouterController) setIfaceProfile(ov IfaceOverride) {
	if ov.Target == "" || ov.IFName == "" {
		return
	}
	b, err := json.Marshal(ov)
	if err != nil {
		return
	}
	key := "ifcfg|" + ov.Target + "|" + ov.IFName
	rc.mu.Lock()
	if rc.auth.WiFiPassCache == nil {
		rc.auth.WiFiPassCache = make(map[string]string)
	}
	rc.auth.WiFiPassCache[key] = string(b)
	_ = rc.saveAuthLocked()
	rc.mu.Unlock()
}

func (rc *RouterController) syncPortEnableOverride(target, ifname string, enable bool) {
	if target == "" || ifname == "" {
		return
	}
	profiles := rc.getIfaceProfiles(target)
	ov := profiles[ifname]
	ov.Target = target
	ov.IFName = ifname
	en := enable
	ov.Enable = &en
	ov.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
	rc.setIfaceProfile(ov)
}

func (rc *RouterController) handleIfaceProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action  string        `json:"action"` // "get" | "set" | "delete"
		Target  string        `json:"target"`
		IFName  string        `json:"ifname"`
		Profile IfaceOverride `json:"profile"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target != "vf" && target != "we" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "هدف غير صالح"})
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "set":
		req.Profile.Target = target
		rc.setIfaceProfile(req.Profile)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	case "delete":
		key := "ifcfg|" + target + "|" + strings.TrimSpace(req.IFName)
		rc.mu.Lock()
		delete(rc.auth.WiFiPassCache, key)
		_ = rc.saveAuthLocked()
		rc.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	default:
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":       true,
			"profiles": rc.getIfaceProfiles(target),
		})
	}
}

func (rc *RouterController) buildVaultInterfaces(target, netdevRaw, ifmetaRaw string, ports []RouterPortInfo, ssids []RouterSSIDInfo, profiles map[string]IfaceOverride) ([]InterfaceInfo, map[string][2]uint64) {
	stats := parseVaultNetDev(netdevRaw)
	now := time.Now()
	rates := make(map[string][2]uint64)

	vaultNetRateMu.Lock()
	for name, st := range stats {
		key := target + "|" + name
		if prev, ok := vaultNetPrev[key]; ok {
			dt := now.Sub(prev.At).Seconds()
			if dt >= 0.25 && dt < 300 && st.RxBytes >= prev.RxBytes && st.TxBytes >= prev.TxBytes {
				rates[name] = [2]uint64{
					uint64((float64(st.RxBytes-prev.RxBytes) * 8.0) / dt),
					uint64((float64(st.TxBytes-prev.TxBytes) * 8.0) / dt),
				}
			}
		}
		vaultNetPrev[key] = weRateSample{At: now, RxBytes: st.RxBytes, TxBytes: st.TxBytes}
	}
	vaultNetRateMu.Unlock()

	type metaRec struct {
		MAC, Oper, Carrier string
		MTU                int
		AdminUp            bool
	}
	meta := make(map[string]metaRec)
	for _, ln := range strings.Split(ifmetaRaw, "\n") {
		p := strings.Split(strings.TrimSpace(ln), "|")
		if len(p) < 6 || p[0] == "" {
			continue
		}
		mtu, _ := strconv.Atoi(strings.TrimSpace(p[2]))
		fls := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(p[3])), "0x")
		fv, _ := strconv.ParseUint(fls, 16, 64)
		meta[p[0]] = metaRec{
			MAC:     strings.ToUpper(strings.TrimSpace(p[1])),
			MTU:     mtu,
			AdminUp: (fv & 0x1) != 0,
			Oper:    strings.TrimSpace(p[4]),
			Carrier: strings.TrimSpace(p[5]),
		}
	}

	portByIf := make(map[string]RouterPortInfo)
	for _, pt := range ports {
		portByIf[pt.IFName] = pt
	}
	ssidByIf := make(map[string]RouterSSIDInfo)
	for _, s := range ssids {
		if s.IFName != "" {
			ssidByIf[s.IFName] = s
		}
	}
	if profiles == nil {
		profiles = rc.getIfaceProfiles(target)
	}

	var names []string
	for name := range stats {
		if vaultClassifyIface(name) != "" {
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
		ti, tj := vaultClassifyIface(names[i]), vaultClassifyIface(names[j])
		if typeRank(ti) != typeRank(tj) {
			return typeRank(ti) < typeRank(tj)
		}
		return names[i] < names[j]
	})

	var out []InterfaceInfo
	for _, name := range names {
		itype := vaultClassifyIface(name)
		st := stats[name]
		rt := rates[name]
		m := meta[name]

		info := InterfaceInfo{
			Name:        name,
			DisplayName: strings.ToUpper(name),
			Type:        itype,
			Row:         -1,
			AdminUp:     m.AdminUp,
			Running:     m.AdminUp && (m.Oper == "up" || m.Carrier == "1"),
			MAC:         m.MAC,
			MTU:         m.MTU,
			LinkSpeed:   "-",
			RxBps:       rt[0],
			TxBps:       rt[1],
			RxBytes:     st.RxBytes,
			TxBytes:     st.TxBytes,
			RxPackets:   st.RxPackets,
			TxPackets:   st.TxPackets,
			RxErrs:      st.RxErrs,
			TxErrs:      st.TxErrs,
			RxDrops:     st.RxDrops,
			TxDrops:     st.TxDrops,
		}

		if itype == "ethernet" {
			info.CanMAC = true
			info.CanLinkCfg = true
			if pt, ok := portByIf[name]; ok {
				info.Row = pt.Row
				info.DisplayName = pt.Alias
				info.AdminUp = pt.AdminEnabled
				info.Running = pt.LinkUp
				info.Protected = false
				info.CanToggle = true
				if info.Running && pt.SpeedLabel != "" && pt.SpeedLabel != "-" {
					info.LinkSpeed = pt.SpeedLabel
					if pt.DuplexLabel != "" && pt.DuplexLabel != "-" {
						info.LinkSpeed += " " + pt.DuplexLabel
					}
				}
				info.PortCfg = map[string]interface{}{
					"cfg_speed":  pt.CfgSpeed,
					"cfg_duplex": pt.CfgDuplex,
					"auto_neg":   pt.AutoNeg,
					"isolate":    pt.Isolate,
					"flow_ctrl":  pt.FlowCtrl,
					"eee":        pt.EEE,
					"is_wan":     pt.IsWAN,
					"is_peer":    pt.IsPeerLink,
					"is_bridge":  pt.IsBridgeLink,
				}
			}
		} else if itype == "wifi" {
			info.CanToggle = true
			info.CanMAC = true
			if s, ok := ssidByIf[name]; ok {
				info.Row = s.Row
				if s.ESSID != "" {
					info.DisplayName = s.ESSID
				}
				info.AdminUp = s.Enable
				info.LinkSpeed = s.Band
			}
		} else if itype == "bridge" {
			info.DisplayName = "LAN Bridge (br0)"
			info.Protected = true
		} else if itype == "wan" {
			if name == "pon0" || name == "pon" {
				info.DisplayName = "GPON Fiber (" + name + ")"
			}
			info.Protected = true
		}

		if ov, ok := profiles[name]; ok {
			info.CustomSaved = true
			info.SavedMAC = ov.MAC
			if ov.Alias != "" {
				info.DisplayName = ov.Alias
			}
		}
		out = append(out, info)
	}
	return out, rates
}

func (rc *RouterController) handleIfaceCfg(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target     string `json:"target"`
		IFName     string `json:"ifname"`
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
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target != "we" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "هذه النقطة مخصّصة لراوتر WE"})
		return
	}
	ifn := strings.TrimSpace(req.IFName)
	if !reIdentSafe.MatchString(ifn) || len(ifn) > 20 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "اسم الواجهة غير صالح"})
		return
	}

	var normMAC string
	if strings.TrimSpace(req.MAC) != "" {
		m, err := validateVaultMAC(req.MAC)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		normMAC = m
	}
	alias := strings.TrimSpace(req.Alias)
	if len(alias) > 32 || strings.ContainsAny(alias, "\r\n\x00'\"`$;|&<>\\") {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "الاسم غير صالح"})
		return
	}
	if req.MTU != 0 && (req.MTU < 576 || req.MTU > 9600) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "قيمة MTU غير صالحة"})
		return
	}

	vaultIfaceMu.Lock()
	defer vaultIfaceMu.Unlock()

	cur := rc.collectStatus("we")
	itype := vaultClassifyIface(ifn)
	isProt := itype == "bridge" || itype == "wan"
	ethRow := req.Row
	wantUp := true
	curMAC := ""
	curMTU := 0
	curDBEn := true
	curDBSpeed, curDBDuplex := -1, -1
	curDBIsolate, curDBFlow, curDBEEE := false, false, false
	curAlias := ""
	curWifiUp := false

	for _, pt := range cur.Ports {
		if strings.EqualFold(pt.IFName, ifn) {
			ethRow = pt.Row
			wantUp = pt.AdminEnabled
			curDBEn = pt.AdminEnabled
			curDBIsolate = pt.Isolate
			curDBFlow = pt.FlowCtrl
			curDBEEE = pt.EEE
			curAlias = strings.TrimSpace(pt.Alias)
			curDBSpeed = pt.CfgSpeed
			curDBDuplex = pt.CfgDuplex
			curMAC = pt.MAC
			curMTU = pt.MTU
			// Physical eth ports unlocked on WE (v7.4) — bridge/peer roles kept for UI double-confirm
			_ = pt.Protected
			break
		}
	}
	for _, inf := range cur.Interfaces {
		if strings.EqualFold(inf.Name, ifn) {
			if curMAC == "" {
				curMAC = inf.MAC
			}
			if curMTU == 0 {
				curMTU = inf.MTU
			}
			if curAlias == "" {
				curAlias = strings.TrimSpace(inf.DisplayName)
			}
			if itype != "ethernet" {
				wantUp = inf.AdminUp
				curWifiUp = inf.AdminUp && inf.Running
			}
			break
		}
	}
	if req.Enable != nil {
		wantUp = *req.Enable
	}
	if req.Enable != nil && !*req.Enable && isProt {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("حماية Anti-Lockout: ممنوع تعطيل الواجهة المحمية %s على WE!", ifn),
		})
		return
	}
	if normMAC != "" && (itype == "bridge" || itype == "wan") {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("حماية Anti-Lockout: تغيير MAC غير مسموح على %s.", ifn),
		})
		return
	}

	profiles := rc.getIfaceProfiles("we")
	ov := profiles[ifn]
	ov.Target = "we"
	ov.IFName = ifn
	ov.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")

	var cmds []string
	var notes []string
	dbTouched := false

	if itype == "ethernet" && ethRow >= 0 && ethRow <= 7 {
		portIdx := vaultEthPortIdx(ifn, ethRow)
		if alias != "" && alias != curAlias {
			if isVaultASCIIAlias(alias) && !isProt {
				cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d AliasName '%s'", ethRow, alias))
				dbTouched = true
			}
			ov.Alias = alias
			notes = append(notes, "الاسم="+alias)
		}
		if req.Isolate != nil && !isProt && *req.Isolate != curDBIsolate {
			v := "0"
			if *req.Isolate {
				v = "1"
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d PortIsolateEn %s", ethRow, v))
			ov.Isolate = req.Isolate
			dbTouched = true
			notes = append(notes, "عزل="+v)
		}
		if req.FlowCtrl != nil && *req.FlowCtrl != curDBFlow {
			v := "0"
			if *req.FlowCtrl {
				v = "1"
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d FlowCtlEn %s", ethRow, v))
			ov.FlowCtrl = req.FlowCtrl
			dbTouched = true
			notes = append(notes, "FlowCtrl="+v)
		}
		if req.EEE != nil && *req.EEE != curDBEEE {
			v := "0"
			if *req.EEE {
				v = "1"
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d EEEEnable %s", ethRow, v))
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
			if sc != curDBSpeed || dc != curDBDuplex {
				autoNeg := "0"
				if sc == 0 && dc == 0 {
					autoNeg = "1"
				}
				cmds = append(cmds,
					fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d AutoNegEn %s", ethRow, autoNeg),
					fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d MaxBitRate %d", ethRow, sc),
					fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d DuplexMode %d", ethRow, dc),
					fmt.Sprintf("sendcmd 1 switch_mgr setPortLinkPa %d %d %d", portIdx, sc, dc),
				)
				dbTouched = true
				notes = append(notes, fmt.Sprintf("السرعة=%s/%s", vaultSwitchSpeedLabel(sc), vaultSwitchDuplexLabel(dc)))
			}
			ov.SpeedCode = &sc
			ov.DuplexCode = &dc
		}
		if req.Enable != nil && *req.Enable != curDBEn {
			enVal, ifSt := "0", "down"
			if *req.Enable {
				enVal, ifSt = "1", "up"
			}
			cmds = append(cmds,
				fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d Enable %s", ethRow, enVal),
				fmt.Sprintf("sendcmd 1 switch_mgr setPortEn %d %s", portIdx, enVal),
				fmt.Sprintf("switchtst -spen %d %s", portIdx, enVal),
				fmt.Sprintf("ifconfig %s %s", ifn, ifSt),
			)
			ov.Enable = req.Enable
			dbTouched = true
			notes = append(notes, "الحالة="+ifSt)
		} else if req.Enable != nil {
			ov.Enable = req.Enable
		}
	} else if itype == "wifi" {
		if alias != "" && alias != curAlias && !strings.EqualFold(alias, ifn) {
			ov.Alias = alias
			notes = append(notes, "الاسم="+alias)
		}
		if req.Enable != nil {
			if !*req.Enable {
				if req.Row >= 0 && req.Row <= 16 {
					cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WLANCfg %d Enable 0", req.Row))
					dbTouched = true
				}
				cmds = append(cmds, fmt.Sprintf("ifconfig %s down", ifn))
				ov.Enable = req.Enable
				notes = append(notes, "الحالة=down")
			} else {
				if req.Row >= 0 && req.Row <= 16 {
					cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WLANCfg %d Enable 1", req.Row))
					dbTouched = true
				}
				// Security Guard: never run raw `ifconfig wlanX up` on WE MT7603/MT7613 without WPA2PSK key sync
				if !curWifiUp {
					notes = append(notes, "تفعيل DB (فعّل البث المشفّر من تبويب الواي فاي أو أعد تشغيل WE)")
				} else {
					notes = append(notes, "الواجهة مفعّلة ومشفّرة بالفعل")
				}
				ov.Enable = req.Enable
			}
		}
	} else if alias != "" {
		ov.Alias = alias
		notes = append(notes, "الاسم="+alias)
	}

	if req.ResetMAC {
		ov.MAC = ""
		notes = append(notes, "إلغاء تخصيص MAC (يعود للأصلي بعد إعادة التشغيل)")
	} else if normMAC != "" && !strings.EqualFold(normMAC, curMAC) {
		if wantUp {
			cmds = append(cmds, fmt.Sprintf("ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s); ifconfig %s up)", ifn, normMAC, ifn, ifn, normMAC, ifn, normMAC, ifn))
		} else {
			cmds = append(cmds, fmt.Sprintf("ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s))", ifn, normMAC, ifn, ifn, normMAC, ifn, normMAC))
		}
		if itype == "ethernet" && ethRow >= 0 && ethRow <= 7 {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d MACAddress %s", ethRow, strings.ToLower(normMAC)))
			dbTouched = true
		}
		ov.MAC = normMAC
		notes = append(notes, "MAC="+normMAC)
	}

	if req.MTU > 0 && req.MTU != curMTU {
		cmds = append(cmds, fmt.Sprintf("(ip link set dev %s mtu %d || ifconfig %s mtu %d)", ifn, req.MTU, ifn, req.MTU))
		ov.MTU = req.MTU
		notes = append(notes, fmt.Sprintf("MTU=%d", req.MTU))
	}

	if dbTouched {
		cmds = append(cmds, "sendcmd 1 DB save")
	}

	if len(cmds) > 0 {
		if _, err := rc.weExecTimeout(strings.Join(cmds, "; "), 15*time.Second); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}
	rc.setIfaceProfile(ov)

	summary := strings.Join(notes, " • ")
	if summary == "" {
		summary = "لم تتغيّر القيم — تم تأكيد الحفظ"
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":     fmt.Sprintf("تم تطبيق وحفظ إعدادات %s على WE بنجاح (%s) — وستُطبّق تلقائياً عند كل تشغيل", ifn, summary),
		"detail": summary,
	})
}

func (rc *RouterController) applyWESequentialPortMACs(profiles map[string]IfaceOverride) (int, map[string]string, error) {
	script := `echo "@@SETMAC@@"; setmac show 2>/dev/null; echo "@@NETMACS@@"; for d in /sys/class/net/*; do n=${d##*/}; echo "$n|$(cat $d/address 2>/dev/null)|$(cat $d/flags 2>/dev/null)"; done`
	raw, err := rc.weExecTimeout(script, 10*time.Second)
	if err != nil {
		return 0, nil, err
	}
	parts := strings.Split(raw, "@@NETMACS@@")
	setmacPart := ""
	netPart := raw
	if len(parts) >= 2 {
		setmacPart = parts[0]
		netPart = parts[1]
	}

	curMACs := make(map[string]string)
	curUp := make(map[string]bool)
	reserved := make(map[string]bool)
	ethIfs := make([]string, 0, 4)

	for _, ln := range strings.Split(netPart, "\n") {
		f := strings.Split(strings.TrimSpace(ln), "|")
		if len(f) < 3 || f[0] == "" {
			continue
		}
		name := strings.TrimSpace(f[0])
		mac, mErr := validateVaultMAC(f[1])
		fls := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f[2])), "0x")
		fv, _ := strconv.ParseUint(fls, 16, 64)
		if mErr == nil {
			curMACs[name] = mac
		}
		curUp[name] = (fv & 0x1) != 0
		if strings.HasPrefix(name, "eth") {
			ethIfs = append(ethIfs, name)
		} else if mErr == nil {
			reserved[mac] = true
		}
	}
	sort.Strings(ethIfs)

	baseMAC := parseVaultSetmacMAC1(setmacPart)
	if baseMAC == "" {
		baseMAC = curMACs["wlan0"]
	}
	if baseMAC == "" {
		baseMAC = curMACs["eth0"]
	}
	if baseMAC == "" {
		return 0, nil, fmt.Errorf("تعذر قراءة الماك الأصلي لراوتر WE")
	}

	userMACs := make(map[string]string)
	for ifn, ov := range profiles {
		if ov.MAC != "" {
			userMACs[ifn] = ov.MAC
		}
	}
	plan := computeVaultSequentialPortMACs(baseMAC, ethIfs, reserved, userMACs)

	var cmds []string
	changed := 0
	for _, ifn := range ethIfs {
		targetMAC, ok := plan[ifn]
		if !ok || targetMAC == "" || strings.EqualFold(curMACs[ifn], targetMAC) {
			continue
		}
		if curUp[ifn] {
			cmds = append(cmds, fmt.Sprintf("ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s); ifconfig %s up)", ifn, targetMAC, ifn, ifn, targetMAC, ifn, targetMAC, ifn))
		} else {
			cmds = append(cmds, fmt.Sprintf("ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s))", ifn, targetMAC, ifn, ifn, targetMAC, ifn, targetMAC))
		}
		changed++
	}
	if len(cmds) > 0 {
		if _, err := rc.weExecTimeout(strings.Join(cmds, "; "), 12*time.Second); err != nil {
			return 0, plan, err
		}
	}
	return changed, plan, nil
}

func (rc *RouterController) handleSeqMACs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	vaultIfaceMu.Lock()
	defer vaultIfaceMu.Unlock()
	profiles := rc.getIfaceProfiles("we")
	changed, plan, err := rc.applyWESequentialPortMACs(profiles)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      fmt.Sprintf("تم تثبيت الماكات المتسلسلة الفريدة على بورتات WE بنجاح (تحديث %d بورت — صفر تصادم)", changed),
		"changed": changed,
		"plan":    plan,
	})
}

func (rc *RouterController) applySavedWEProfilesOnBoot() {
	time.Sleep(4 * time.Second)
	profiles := rc.getIfaceProfiles("we")

	// Step 1 (Always on boot): Assign unique sequential factory-block MACs to eth0..eth3 to prevent MAC flapping
	vaultIfaceMu.Lock()
	seqChanged, seqPlan, seqErr := rc.applyWESequentialPortMACs(profiles)
	vaultIfaceMu.Unlock()
	if seqErr == nil && seqChanged > 0 {
		log.Printf("Boot Auto-Seq MACs (WE): updated %d ports (%v)", seqChanged, seqPlan)
	}

	if len(profiles) == 0 {
		return
	}
	cur := rc.collectStatus("we")
	rowMap := make(map[string]int)
	upMap := make(map[string]bool)
	macMap := make(map[string]string)
	mtuMap := make(map[string]int)
	for _, pt := range cur.Ports {
		rowMap[pt.IFName] = pt.Row
		upMap[pt.IFName] = pt.AdminEnabled
		macMap[pt.IFName] = pt.MAC
		mtuMap[pt.IFName] = pt.MTU
	}
	for _, inf := range cur.Interfaces {
		if _, ok := upMap[inf.Name]; !ok {
			upMap[inf.Name] = inf.AdminUp
		}
		if macMap[inf.Name] == "" {
			macMap[inf.Name] = inf.MAC
		}
		if mtuMap[inf.Name] == 0 {
			mtuMap[inf.Name] = inf.MTU
		}
	}
	applied := 0
	for ifn, ov := range profiles {
		if !reIdentSafe.MatchString(ifn) {
			continue
		}
		itype := vaultClassifyIface(ifn)
		isProt := itype == "bridge" || itype == "wan"
		wantUp := upMap[ifn]
		if ov.Enable != nil && !isProt {
			wantUp = *ov.Enable
		}
		var cmds []string
		if ov.MAC != "" && !isProt {
			if m, err := validateVaultMAC(ov.MAC); err == nil && !strings.EqualFold(macMap[ifn], m) {
				if wantUp {
					cmds = append(cmds, fmt.Sprintf("ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s); ifconfig %s up)", ifn, m, ifn, ifn, m, ifn, m, ifn))
				} else {
					cmds = append(cmds, fmt.Sprintf("ip link set dev %s address %s || (ifconfig %s down; (ip link set dev %s address %s || ifconfig %s hw ether %s))", ifn, m, ifn, ifn, m, ifn, m))
				}
			}
		}
		if ov.MTU >= 576 && ov.MTU <= 9600 && mtuMap[ifn] != ov.MTU {
			cmds = append(cmds, fmt.Sprintf("(ip link set dev %s mtu %d || ifconfig %s mtu %d)", ifn, ov.MTU, ifn, ov.MTU))
		}
		if itype == "ethernet" {
			portIdx := vaultEthPortIdx(ifn, rowMap[ifn])
			if ov.SpeedCode != nil || ov.DuplexCode != nil {
				sc, dc := 0, 0
				if ov.SpeedCode != nil {
					sc = *ov.SpeedCode
				}
				if ov.DuplexCode != nil {
					dc = *ov.DuplexCode
				}
				if sc != 0 || dc != 0 {
					cmds = append(cmds, fmt.Sprintf("sendcmd 1 switch_mgr setPortLinkPa %d %d %d", portIdx, sc, dc))
				}
			}
			if ov.Enable != nil {
				enVal, ifSt := "0", "down"
				if *ov.Enable {
					enVal, ifSt = "1", "up"
				}
				cmds = append(cmds,
					fmt.Sprintf("sendcmd 1 switch_mgr setPortEn %d %s", portIdx, enVal),
					fmt.Sprintf("switchtst -spen %d %s", portIdx, enVal),
					fmt.Sprintf("ifconfig %s %s", ifn, ifSt),
				)
			}
		}
		if len(cmds) > 0 {
			_, _ = rc.weExecTimeout(strings.Join(cmds, "; "), 12*time.Second)
			applied++
		}
	}
	if applied > 0 {
		log.Printf("Boot Auto-Apply (WE): applied saved overrides to %d interfaces", applied)
	}
}
