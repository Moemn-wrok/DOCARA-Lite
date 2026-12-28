package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var vfWANApplyMu sync.Mutex
var smartRebootInFlight atomic.Bool

func (p *Portal) fetchWANCacheFromVault() map[string]string {
	res := make(map[string]string)
	if p.vaultURL == "" {
		return res
	}
	payload, _ := json.Marshal(map[string]interface{}{"action": "get"})
	body, _, err := p.vaultPost("/router/wan_cache", "application/json", payload)
	if err != nil || len(body) == 0 {
		return res
	}
	var resp struct {
		OK    bool              `json:"ok"`
		Cache map[string]string `json:"cache"`
	}
	if json.Unmarshal(body, &resp) == nil && resp.Cache != nil {
		return resp.Cache
	}
	return res
}

func (p *Portal) saveWANCacheToVault(pppRow int, user, pass string) {
	if p.vaultURL == "" {
		return
	}
	req := map[string]interface{}{
		"action":  "set",
		"ppp_row": pppRow,
	}
	hasAny := false
	if strings.TrimSpace(user) != "" && !isStarsOnly(user) {
		req["username"] = strings.TrimSpace(user)
		hasAny = true
	}
	if pass != "" && !isStarsOnly(pass) {
		req["password"] = pass
		hasAny = true
	}
	if !hasAny {
		return
	}
	payload, _ := json.Marshal(req)
	_, _, _ = p.vaultPost("/router/wan_cache", "application/json", payload)
}

func (p *Portal) collectLocalVFWANFull() map[string]interface{} {
	wanCPPPOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "WANCPPP")
	pppOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "PPPIF")
	ipOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "IPInterface")
	ethLinkOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "EthLink")
	ethVlanOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "EthVlan")
	wancdOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "WANCD")
	dslChOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "DSLChannel")
	ptmOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "PTMLink")
	atmOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "ATMLink")
	mgtOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "MgtServer")
	pppMgrOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "ppp_mgr", "show", "all")

	wanCache := p.fetchWANCacheFromVault()
	livePPP := parseVFPPPMgrShowAll(pppMgrOut)

	type rowEntry struct {
		No     int
		Fields map[string]string
	}
	indexByView := func(raw string) map[string]rowEntry {
		m := make(map[string]rowEntry)
		for _, r := range parseLocalXMLRows(raw) {
			vn := r.Fields["ViewName"]
			if vn != "" {
				m[vn] = rowEntry{No: r.No, Fields: r.Fields}
			}
		}
		return m
	}

	pppByView := indexByView(pppOut)
	ipByView := indexByView(ipOut)
	ethByView := indexByView(ethLinkOut)
	vlanByView := indexByView(ethVlanOut)
	wancdByView := indexByView(wancdOut)

	var conns []map[string]interface{}
	for _, r := range parseLocalXMLRows(wanCPPPOut) {
		pppVN := r.Fields["PPPInterface"]
		ipVN := r.Fields["IPInterface"]
		ethVN := r.Fields["EthLink"]
		vlanVN := r.Fields["EthVlan"]
		wancdVN := r.Fields["WANCDViewName"]

		pppR, hasPPP := pppByView[pppVN]
		ipR, hasIP := ipByView[ipVN]
		ethR, hasEth := ethByView[ethVN]
		vlanR, hasVlan := vlanByView[vlanVN]
		wcdR := wancdByView[wancdVN]

		medium := "ethernet"
		if strings.HasPrefix(wancdVN, "IGD.WD1") || wcdR.Fields["PTMLink"] != "" || wcdR.Fields["ATMLink"] != "" {
			medium = "dsl"
		} else if strings.HasPrefix(wancdVN, "IGD.WD3") {
			medium = "3g"
		}

		user := ""
		pass := ""
		userMasked := false
		passMasked := false
		pppRow := -1
		enable := false
		mtu := "1492"
		v4 := true
		v6 := false

		if hasPPP {
			pppRow = pppR.No
			enable = pppR.Fields["Enable"] == "1"
			if m := strings.TrimSpace(pppR.Fields["MaxMRUSize"]); m != "" {
				mtu = m
			}
			v4 = pppR.Fields["IPCPEnable"] == "1"
			v6 = pppR.Fields["IPv6CPEnable"] == "1"

			u := pppR.Fields["Username"]
			if u == "" || isStarsOnly(u) {
				if cu := wanCache[fmt.Sprintf("vf_wan_u|%d", pppRow)]; cu != "" {
					user = cu
				} else {
					userMasked = true
				}
			} else {
				user = u
			}

			pw := pppR.Fields["Password"]
			if pw == "" || isStarsOnly(pw) {
				if cp := wanCache[fmt.Sprintf("vf_wan_p|%d", pppRow)]; cp != "" {
					pass = cp
				} else {
					passMasked = true
				}
			} else {
				pass = pw
			}
		}

		ipRow := -1
		isNat := true
		isBridge := r.Fields["ConnType"] == "0"
		servMask := 1
		if hasIP {
			ipRow = ipR.No
			isNat = ipR.Fields["IsNat"] == "1"
			if ipR.Fields["IsBridge"] == "1" {
				isBridge = true
			}
			if sm, err := strconv.Atoi(strings.TrimSpace(ipR.Fields["tServList"])); err == nil {
				servMask = sm
			}
			if ipR.Fields["IPv4Enable"] != "" {
				v4 = ipR.Fields["IPv4Enable"] == "1"
			}
			if ipR.Fields["IPv6Enable"] != "" {
				v6 = ipR.Fields["IPv6Enable"] == "1"
			}
		}

		ethRow := -1
		vlanEn := false
		vlanID := 0
		vlanPrio := 0
		vlanRow := -1
		if hasEth {
			ethRow = ethR.No
			vlanEn = ethR.Fields["VlanEnable"] == "1"
			if pVal, err := strconv.Atoi(strings.TrimSpace(ethR.Fields["8021Priority"])); err == nil {
				vlanPrio = pVal
			}
		}
		if hasVlan {
			vlanRow = vlanR.No
			if vlanR.Fields["VlanEnable"] == "1" {
				vlanEn = true
			}
			if vid, err := strconv.Atoi(strings.TrimSpace(vlanR.Fields["VLANID"])); err == nil {
				vlanID = vid
			}
			if pVal, err := strconv.Atoi(strings.TrimSpace(vlanR.Fields["8021Priority"])); err == nil {
				vlanPrio = pVal
			}
		}

		live := livePPP[pppVN]
		sFlags := decodeVFServList(servMask)
		connName := r.Fields["WANCName"]
		if connName == "" && hasIP {
			connName = ipR.Fields["WanName"]
		}

		conns = append(conns, map[string]interface{}{
			"wanc_row":      r.No,
			"wanc_view":     r.Fields["ViewName"],
			"wanc_name":     connName,
			"medium":        medium,
			"is_bridge":     isBridge,
			"ppp_row":       pppRow,
			"ppp_view":      pppVN,
			"ip_row":        ipRow,
			"ip_view":       ipVN,
			"eth_row":       ethRow,
			"eth_view":      ethVN,
			"vlan_row":      vlanRow,
			"vlan_view":     vlanVN,
			"enable":        enable,
			"username":      user,
			"user_masked":   userMasked,
			"password":      pass,
			"pass_masked":   passMasked,
			"mtu":           mtu,
			"ip_version":    vfIPVersionFromFlags(v4, v6),
			"is_nat":        isNat,
			"serv_mask":     servMask,
			"serv_internet": sFlags.Internet,
			"serv_tr069":    sFlags.TR069,
			"serv_voip":     sFlags.VoIP,
			"serv_iptv":     sFlags.IPTV,
			"serv_labels":   formatVFServListLabels(servMask),
			"vlan_enable":   vlanEn,
			"vlan_id":       vlanID,
			"vlan_prio":     vlanPrio,
			"live_status":   live.V4Status,
			"live_ip":       live.LocalIP,
			"live_gw":       live.RemoteIP,
			"live_dns1":     live.DNS1,
			"live_dns2":     live.DNS2,
			"live_ifname":   live.RealIFName,
			"live_mtu":      live.ConsultMTU,
		})
	}

	var dslCh map[string]interface{}
	if chRows := parseLocalXMLRows(dslChOut); len(chRows) > 0 {
		c := chRows[0]
		dslCh = map[string]interface{}{
			"row":        c.No,
			"enable":     c.Fields["Enable"] == "1",
			"status":     c.Fields["Status"],
			"encap_used": c.Fields["LinkEncapsulationUsed"],
		}
	}

	var ptmLinks []map[string]interface{}
	for _, r := range parseLocalXMLRows(ptmOut) {
		ptmLinks = append(ptmLinks, map[string]interface{}{
			"row":    r.No,
			"view":   r.Fields["ViewName"],
			"alias":  r.Fields["Alias"],
			"enable": r.Fields["Enable"] == "1",
			"status": r.Fields["Status"],
		})
	}

	var atmLinks []map[string]interface{}
	for _, r := range parseLocalXMLRows(atmOut) {
		atmLinks = append(atmLinks, map[string]interface{}{
			"row":      r.No,
			"view":     r.Fields["ViewName"],
			"alias":    r.Fields["Alias"],
			"enable":   r.Fields["Enable"] == "1",
			"dest":     r.Fields["DestAddress"],
			"encap":    r.Fields["ATMEncapsulation"],
			"qos":      r.Fields["QoSClass"],
			"linktype": r.Fields["LinkType"],
		})
	}

	var tr069 map[string]interface{}
	if mRows := parseLocalXMLRows(mgtOut); len(mRows) > 0 {
		m := mRows[0]
		tr069 = map[string]interface{}{
			"row":             m.No,
			"enabled":         m.Fields["Tr069Enable"] == "1",
			"periodic_inform": m.Fields["PeriodicInformEnable"] == "1",
			"url":             m.Fields["URL"],
		}
	}

	return map[string]interface{}{
		"connections": conns,
		"dsl_channel": dslCh,
		"ptm_links":   ptmLinks,
		"atm_links":   atmLinks,
		"tr069":       tr069,
	}
}

func (p *Portal) handleAdminRouterWANCache(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		PPPRow   int    `json:"ppp_row"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	if req.PPPRow < 0 || req.PPPRow > 16 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رقم صف PPP غير صالح"})
		return
	}
	u := strings.TrimSpace(req.Username)
	pw := req.Password
	if (u == "" || isStarsOnly(u)) && (pw == "" || isStarsOnly(pw)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "أدخل اسم المستخدم أو كلمة المرور أولاً (بدون نجوم)"})
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة الخزنة WE Vault غير متصلة لحفظ الكاش"})
		return
	}
	p.saveWANCacheToVault(req.PPPRow, u, pw)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok": "تم حفظ بيانات الاتصال للعرض بأمان دون تعديل الراوتر",
	})
}

func (p *Portal) handleAdminRouterWANApply(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	if p.dryRun {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "غير متاح في وضع Dry-Run"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	var req struct {
		Mode        string `json:"mode"` // "update_ppp" | "reconnect_ppp" | "toggle_tr069" | "update_atm"
		WANCRow     int    `json:"wanc_row"`
		PPPRow      int    `json:"ppp_row"`
		PPPView     string `json:"ppp_view"`
		IPRow       int    `json:"ip_row"`
		EthRow      int    `json:"eth_row"`
		EthView     string `json:"eth_view"`
		VlanRow     int    `json:"vlan_row"`
		WANCName    string `json:"wanc_name"`
		Enable      bool   `json:"enable"`
		Username    string `json:"username"`
		Password    string `json:"password"`
		MTU         int    `json:"mtu"`
		IPVersion   string `json:"ip_version"`
		IsNat       bool   `json:"is_nat"`
		ServInt     bool   `json:"serv_internet"`
		ServTR069   bool   `json:"serv_tr069"`
		ServVoIP    bool   `json:"serv_voip"`
		ServIPTV    bool   `json:"serv_iptv"`
		VlanEnable  bool   `json:"vlan_enable"`
		VlanID      int    `json:"vlan_id"`
		VlanPrio    int    `json:"vlan_prio"`
		Reconnect   bool   `json:"reconnect"`
		TR069Enable bool   `json:"tr069_enable"`
		ATMRow      int    `json:"atm_row"`
		ATMDest     string `json:"atm_dest"`
		ATMEncap    string `json:"atm_encap"`
		ATMQoS      string `json:"atm_qos"`
		ATMEnable   bool   `json:"atm_enable"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات الطلب غير صالحة"})
		return
	}

	vfWANApplyMu.Lock()
	defer vfWANApplyMu.Unlock()

	dbSet := func(tbl string, row int, key, val string) error {
		_, err := runCmdTimeout(10*time.Second, "sendcmd", "1", "DB", "set", tbl, strconv.Itoa(row), key, val)
		return err
	}

	switch req.Mode {
	case "reconnect_ppp":
		pv := strings.TrimSpace(req.PPPView)
		if !strings.HasPrefix(pv, "DEV.PPP.IF") || len(pv) > 24 || strings.ContainsAny(pv, " ;&|`$\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "معرّف PPP غير صالح"})
			return
		}
		_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "ppp_mgr", "event", "disconnect", pv, "0")
		time.Sleep(1500 * time.Millisecond)
		if _, err := runCmdTimeout(10*time.Second, "sendcmd", "1", "ppp_mgr", "event", "connect", pv, "0"); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("تعذر إعادة ربط PPPoE: %v", err)})
			return
		}
		p.logEvent("vf", "router", "ok", "إعادة ربط اتصال PPPoE على فودافون", pv)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": "تم إرسال أمر إعادة ربط PPPoE بنجاح (انتظر 5-10 ثوانٍ لتحديث الـ IP)"})
		return

	case "toggle_tr069":
		v := "0"
		word := "تعطيل"
		if req.TR069Enable {
			v = "1"
			word = "تفعيل"
		}
		if err := dbSet("MgtServer", 0, "Tr069Enable", v); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تعديل MgtServer: %v", err)})
			return
		}
		_ = dbSet("MgtServer", 0, "PeriodicInformEnable", v)
		_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "DB", "save")
		p.logEvent("vf", "router", "ok", fmt.Sprintf("%s خدمة TR-069 العامة على فودافون", word), "MgtServer[0].Tr069Enable="+v)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": fmt.Sprintf("تم %s TR-069 العام وحفظه بنجاح", word)})
		return

	case "update_atm":
		if req.ATMRow < 0 || req.ATMRow > 16 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رقم صف ATM غير صالح"})
			return
		}
		vpi, vci, ok := parseVPIVCISafe(req.ATMDest)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "صيغة VPI/VCI غير صالحة (مثال: 0/35)"})
			return
		}
		en := "0"
		if req.ATMEnable {
			en = "1"
		}
		if err := dbSet("ATMLink", req.ATMRow, "DestAddress", fmt.Sprintf("%d/%d", vpi, vci)); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		_ = dbSet("ATMLink", req.ATMRow, "Enable", en)
		if req.ATMEncap == "0" || req.ATMEncap == "1" {
			_ = dbSet("ATMLink", req.ATMRow, "ATMEncapsulation", req.ATMEncap)
		}
		if req.ATMQoS != "" && reSafeID.MatchString(req.ATMQoS) {
			_ = dbSet("ATMLink", req.ATMRow, "QoSClass", req.ATMQoS)
		}
		_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "DB", "save")
		p.logEvent("vf", "router", "ok", "تحديث إعدادات ATM (VPI/VCI) على فودافون", fmt.Sprintf("ATMLink[%d]=%d/%d", req.ATMRow, vpi, vci))
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": fmt.Sprintf("تم تحديث وحفظ ATM (%d/%d) بنجاح", vpi, vci)})
		return

	case "update_ppp":
		servMask := encodeVFServList(vfServListFlags{
			Internet: req.ServInt,
			TR069:    req.ServTR069,
			VoIP:     req.ServVoIP,
			IPTV:     req.ServIPTV,
		})
		if err := validateVFWANUpdate(req.WANCName, req.IPVersion, req.MTU, servMask, req.VlanEnable, req.VlanID, req.VlanPrio, req.Username, req.Password); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if req.WANCRow < 0 || req.WANCRow > 16 || req.PPPRow < 0 || req.PPPRow > 16 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "أرقام صفوف WAN غير صالحة"})
			return
		}

		enStr := "0"
		if req.Enable {
			enStr = "1"
		}
		natStr := "0"
		if req.IsNat {
			natStr = "1"
		}
		vlanStr := "0"
		if req.VlanEnable {
			vlanStr = "1"
		}
		v4Str, v6Str := vfIPFlagsFromVersion(req.IPVersion)
		mtuStr := strconv.Itoa(req.MTU)
		connName := strings.TrimSpace(req.WANCName)

		var auditParts []string

		if err := dbSet("WANCPPP", req.WANCRow, "WANCName", connName); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تحديث اسم الاتصال: %v", err)})
			return
		}
		auditParts = append(auditParts, "Name="+connName)

		if err := dbSet("PPPIF", req.PPPRow, "Enable", enStr); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تحديث PPPIF: %v", err)})
			return
		}
		_ = dbSet("PPPIF", req.PPPRow, "MaxMRUSize", mtuStr)
		_ = dbSet("PPPIF", req.PPPRow, "IPCPEnable", v4Str)
		_ = dbSet("PPPIF", req.PPPRow, "IPv6CPEnable", v6Str)

		uTrim := strings.TrimSpace(req.Username)
		if uTrim != "" && !isStarsOnly(uTrim) {
			if err := dbSet("PPPIF", req.PPPRow, "Username", uTrim); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تحديث Username: %v", err)})
				return
			}
			auditParts = append(auditParts, "User="+uTrim)
		}
		if req.Password != "" && !isStarsOnly(req.Password) {
			if err := dbSet("PPPIF", req.PPPRow, "Password", req.Password); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تحديث Password: %v", err)})
				return
			}
			auditParts = append(auditParts, "Pass=***")
		}
		p.saveWANCacheToVault(req.PPPRow, uTrim, req.Password)

		if req.IPRow >= 0 && req.IPRow <= 32 {
			_ = dbSet("IPInterface", req.IPRow, "WanName", connName)
			_ = dbSet("IPInterface", req.IPRow, "Enable", enStr)
			_ = dbSet("IPInterface", req.IPRow, "MaxMTUSize", mtuStr)
			_ = dbSet("IPInterface", req.IPRow, "IPv4Enable", v4Str)
			_ = dbSet("IPInterface", req.IPRow, "IPv6Enable", v6Str)
			_ = dbSet("IPInterface", req.IPRow, "IsForwardv4", v4Str)
			_ = dbSet("IPInterface", req.IPRow, "IsForwardv6", v6Str)
			_ = dbSet("IPInterface", req.IPRow, "IsNat", natStr)
			_ = dbSet("IPInterface", req.IPRow, "tServList", strconv.Itoa(servMask))
			auditParts = append(auditParts, fmt.Sprintf("Serv=%d(%s)", servMask, strings.Join(formatVFServListLabels(servMask), "+")), "NAT="+natStr, "MTU="+mtuStr)
		}

		if req.EthRow >= 0 && req.EthRow <= 32 {
			_ = dbSet("EthLink", req.EthRow, "VlanEnable", vlanStr)
			_ = dbSet("EthLink", req.EthRow, "8021Priority", strconv.Itoa(req.VlanPrio))
		}
		if req.VlanRow >= 0 && req.VlanRow <= 16 {
			_ = dbSet("EthVlan", req.VlanRow, "VlanEnable", vlanStr)
			if !req.VlanEnable {
				_ = dbSet("EthVlan", req.VlanRow, "Enable", "0")
			}
			if req.VlanEnable {
				_ = dbSet("EthVlan", req.VlanRow, "Enable", "1")
				_ = dbSet("EthVlan", req.VlanRow, "VLANID", strconv.Itoa(req.VlanID))
				_ = dbSet("EthVlan", req.VlanRow, "8021Priority", strconv.Itoa(req.VlanPrio))
			}
		} else if req.VlanEnable && req.EthView != "" {
			if _, aerr := runCmdTimeout(10*time.Second, "sendcmd", "1", "DB", "addr", "EthVlan"); aerr == nil {
				vOut, _ := runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "p", "EthVlan")
				vRows := parseLocalXMLRows(vOut)
				if len(vRows) > 0 {
					nr := vRows[len(vRows)-1].No
					vn := fmt.Sprintf("DEV.ETH.VLAN%d", nr+1)
					_ = dbSet("EthVlan", nr, "ViewName", vn)
					_ = dbSet("EthVlan", nr, "Enable", "1")
					_ = dbSet("EthVlan", nr, "VlanEnable", "1")
					_ = dbSet("EthVlan", nr, "LowerLayers", req.EthView)
					_ = dbSet("EthVlan", nr, "VLANID", strconv.Itoa(req.VlanID))
					_ = dbSet("EthVlan", nr, "8021Priority", strconv.Itoa(req.VlanPrio))
					_ = dbSet("WANCPPP", req.WANCRow, "EthVlan", vn)
					auditParts = append(auditParts, fmt.Sprintf("VLAN=%d/p%d", req.VlanID, req.VlanPrio))
				}
			}
		}

		_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "DB", "save")

		pv := strings.TrimSpace(req.PPPView)
		liveMsg := "وتحديث صفحة الراوتر لحظياً"
		if strings.HasPrefix(pv, "DEV.PPP.IF") && len(pv) <= 24 && !strings.ContainsAny(pv, " ;&|`$\r\n") {
			_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "ppp_mgr", "event", "set", pv, "0")
			if req.Reconnect {
				_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "ppp_mgr", "event", "disconnect", pv, "0")
				if req.Enable {
					time.Sleep(1200 * time.Millisecond)
					_, _ = runCmdTimeout(10*time.Second, "sendcmd", "1", "ppp_mgr", "event", "connect", pv, "0")
					liveMsg = "وتحديث صفحة الراوتر وإعادة ربط PPPoE لحظياً"
				}
			}
		}

		p.logEvent("vf", "router", "ok", fmt.Sprintf("تعديل اتصال WAN (%s) على فودافون", connName), strings.Join(auditParts, " | "))
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     fmt.Sprintf("تم حفظ اتصال WAN (%s) %s بنجاح (بدون قيود فودافون)", connName, liveMsg),
			"detail": fmt.Sprintf("تم حفظ اتصال WAN (%s) %s بنجاح", connName, liveMsg),
		})
		return

	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وضع عملية WAN غير معروف"})
	}
}

func (p *Portal) handleAdminRouterReboot(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Target string `json:"target"` // "vf" | "we" | "both"
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target != "vf" && target != "we" && target != "both" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "الهدف يجب أن يكون vf أو we أو both"})
		return
	}

	if !smartRebootInFlight.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "يوجد أمر إعادة تشغيل قيد التنفيذ بالفعل"})
		return
	}
	keepLocked := false
	defer func() {
		if !keepLocked {
			smartRebootInFlight.Store(false)
		}
	}()

	if (target == "we" || target == "both") && p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة الخزنة WE Vault غير متصلة — تعذر إرسال أمر إعادة تشغيل راوتر WE"})
		return
	}

	// Log & flush ALL quotas/events to WE Vault BEFORE initiating any router shutdown
	switch target {
	case "we":
		p.logEvent("we", "router", "warn", "إعادة تشغيل راوتر WE (F670L) من البورتال", "تم حفظ الأرصدة وإرسال أمر reboot آمن إلى WE")
	case "both":
		p.logEvent("vf", "router", "warn", "إعادة تشغيل الراوترين معاً (WE + Vodafone)", "تم حفظ الأرصدة وتأكيد WE ثم جدولة reboot لفودافون")
	default:
		p.logEvent("vf", "router", "warn", "إعادة تشغيل راوتر فودافون (H1601P) من البورتال", "تم حفظ الأرصدة وقاعدة البيانات ثم جدولة reboot")
	}
	p.flushDirtySync(true)

	if target == "we" || target == "both" {
		payload, _ := json.Marshal(map[string]string{"target": "we"})
		data, code, err := p.vaultPost("/router/reboot", "application/json", payload)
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
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("فشل تأكيد إعادة تشغيل WE (HTTP %d): %s", code, msg)})
			return
		}
	}

	if target == "we" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     "تم حفظ الأرصدة وإرسال أمر إعادة تشغيل راوتر WE (F670L) بنجاح — سيستغرق ~45 ثانية للعودة.",
			"target": "we",
		})
		return
	}

	// VF only or Both (WE already confirmed its delayed reboot above)
	if !p.dryRun {
		_, _ = runCmdTimeout(8*time.Second, "sendcmd", "1", "DB", "save")
	}
	msg := "تم حفظ الأرصدة وإعدادات الراوتر — جاري إعادة تشغيل راوتر فودافون الآن..."
	if target == "both" {
		msg = "تم حفظ الأرصدة وتأكيد إعادة تشغيل WE — جاري إعادة تشغيل راوتر فودافون الآن (الراوترين معاً)..."
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":     msg,
		"target": target,
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	if !p.dryRun {
		keepLocked = true
		go func() {
			defer smartRebootInFlight.Store(false)
			time.Sleep(2 * time.Second)
			log.Printf("SmartReboot: executing local VF reboot (target=%s)", target)
			_, _ = runCmdTimeout(8*time.Second, "/bin/sh", "-c", "sync; /sbin/reboot || reboot")
		}()
	}
}
