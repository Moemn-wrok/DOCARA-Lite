// DOCARA-Lite — WAN Handover Engine (Dynamic ViewName Resolution + LAN/OMCI Protection)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"fmt"
	"strconv"
	"strings"
)

// WANHandoverConfig stores reusable PPPoE / VLAN / 802.1p / Bridge PortBinding settings in config.json.
// Automatically omitted in handleAdminExportCleanConfig so ISP credentials never leak.
type WANHandoverConfig struct {
	Enabled         bool   `json:"enabled"`
	PPPUsername     string `json:"ppp_username"`
	PPPPassword     string `json:"ppp_password,omitempty"`
	MTU             int    `json:"mtu"`
	VlanEnable      bool   `json:"vlan_enable"`
	VlanID          int    `json:"vlan_id"`
	VlanPrio        int    `json:"vlan_prio"` // 802.1p (0..7)
	BridgeVlanEn    bool   `json:"bridge_vlan_enable"`
	BridgeVlanID    int    `json:"bridge_vlan_id"`
	BridgeVlanPrio  int    `json:"bridge_vlan_prio"`
	BridgeLANPort   int    `json:"bridge_lan_port"` // 1..4 (LAN1=BRPORT2 .. LAN4=BRPORT5)
	BindAllLANOnPPP bool   `json:"bind_all_lan_on_ppp"`
}

// zteXMLRow represents a single <Row No="N"> from sendcmd 1 DB p <Table>.
type zteXMLRow struct {
	No     int
	Fields map[string]string
}

// zteWANLayout holds dynamically resolved row indices by ViewName (NEVER hardcoded row=0)
// and strict protection sets for LAN interfaces and WANCIP rows (e.g. omci_ipv4_static_2).
type zteWANLayout struct {
	ProtectedEthLinks map[string]bool
	ProtectedEthVlans map[string]bool
	ProtectedIPs      map[string]bool

	HasPPP   bool
	WANCRow  int
	WANCName string
	PPPView  string
	PPPRow   int
	IPView   string
	IPRow    int
	EthView  string
	EthRow   int
	VlanView string
	VlanRow  int
	PPPPBRow int

	HasBridge    bool
	BridgeRow    int
	BridgeBrport string
	BridgePBRow  int
}

func defaultWANHandoverConfig() WANHandoverConfig {
	return WANHandoverConfig{
		Enabled:         false,
		MTU:             1492,
		VlanEnable:      true,
		VlanID:          10,
		VlanPrio:        0,
		BridgeVlanEn:    true,
		BridgeVlanID:    10,
		BridgeVlanPrio:  0,
		BridgeLANPort:   1,
		BindAllLANOnPPP: true,
	}
}

func isMaskedStars(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r != '*' && r != '•' {
			return false
		}
	}
	return true
}

func sanitizeZTEVal(s string, maxLen int) (string, error) {
	v := strings.TrimSpace(s)
	if len(v) > maxLen {
		return "", fmt.Errorf("القيمة تتجاوز الحد الأقصى (%d حرف)", maxLen)
	}
	if strings.ContainsAny(v, " \t\r\n'\"`;|&$<>\\") {
		return "", fmt.Errorf("القيمة تحتوي على مسافات أو رموز غير مسموحة في sendcmd")
	}
	return v, nil
}

// validateWANHandoverConfig validates and normalizes saved WAN Handover settings.
func validateWANHandoverConfig(in WANHandoverConfig, existingPass string) (WANHandoverConfig, error) {
	out := in
	if out.MTU == 0 {
		out.MTU = 1492
	}
	if out.MTU < 576 || out.MTU > 1500 {
		return out, fmt.Errorf("قيمة MTU يجب أن تكون بين 576 و1500")
	}
	if out.VlanEnable && (out.VlanID < 1 || out.VlanID > 4094) {
		return out, fmt.Errorf("قيمة VLAN ID للـ PPPoE يجب أن تكون بين 1 و4094")
	}
	if out.VlanPrio < 0 || out.VlanPrio > 7 {
		return out, fmt.Errorf("قيمة 802.1p للـ PPPoE يجب أن تكون بين 0 و7")
	}
	if out.BridgeVlanEn && (out.BridgeVlanID < 1 || out.BridgeVlanID > 4094) {
		return out, fmt.Errorf("قيمة VLAN ID للـ Bridge يجب أن تكون بين 1 و4094")
	}
	if out.BridgeVlanPrio < 0 || out.BridgeVlanPrio > 7 {
		return out, fmt.Errorf("قيمة 802.1p للـ Bridge يجب أن تكون بين 0 و7")
	}
	if out.BridgeLANPort == 0 {
		out.BridgeLANPort = 1
	}
	if out.BridgeLANPort < 1 || out.BridgeLANPort > 4 {
		return out, fmt.Errorf("بورت ربط الـ Bridge يجب أن يكون بين LAN1 وLAN4")
	}
	u, err := sanitizeZTEVal(out.PPPUsername, 96)
	if err != nil {
		return out, fmt.Errorf("اسم مستخدم PPPoE غير صالح: %v", err)
	}
	out.PPPUsername = u

	pw := strings.TrimSpace(out.PPPPassword)
	if pw == "" || isMaskedStars(pw) {
		out.PPPPassword = existingPass
	} else {
		cleanPW, err := sanitizeZTEVal(pw, 96)
		if err != nil {
			return out, fmt.Errorf("كلمة مرور PPPoE غير صالحة: %v", err)
		}
		out.PPPPassword = cleanPW
	}
	return out, nil
}

// zteLANPortToBRPort maps LAN1..LAN4 to ZTE BridgePort ViewName (verified on F670L & H1601P: LAN1=BRPORT2).
func zteLANPortToBRPort(lanPort int) string {
	if lanPort < 1 || lanPort > 4 {
		lanPort = 1
	}
	return fmt.Sprintf("DEV.BRIDGING.BR1.BRPORT%d", lanPort+1)
}

func parseZTEXMLRowsPure(raw string) []zteXMLRow {
	var rows []zteXMLRow
	var cur *zteXMLRow
	n := len(raw)
	for i := 0; i < n; i++ {
		if raw[i] != '<' {
			continue
		}
		inQuote := false
		end := -1
		for j := i + 1; j < n; j++ {
			if raw[j] == '"' {
				inQuote = !inQuote
			} else if raw[j] == '>' && !inQuote {
				end = j
				break
			}
		}
		if end < 0 {
			break
		}
		tag := raw[i : end+1]
		i = end
		switch {
		case strings.HasPrefix(tag, "<Row "):
			if cur != nil {
				rows = append(rows, *cur)
			}
			noStr, ok := extractZTEAttr(tag, "No")
			if !ok {
				cur = nil
				continue
			}
			rowNo, err := strconv.Atoi(noStr)
			if err != nil {
				cur = nil
				continue
			}
			cur = &zteXMLRow{No: rowNo, Fields: make(map[string]string, 12)}
		case strings.HasPrefix(tag, "</Row"):
			if cur != nil {
				rows = append(rows, *cur)
				cur = nil
			}
		case cur != nil && strings.HasPrefix(tag, "<DM "):
			if k, ok := extractZTEAttr(tag, "name"); ok {
				v, _ := extractZTEAttr(tag, "val")
				cur.Fields[k] = v
			}
		}
	}
	if cur != nil {
		rows = append(rows, *cur)
	}
	return rows
}

// buildZTEWANInspectSteps reads WANCPPP, WANCIP, PPPIF (redacted), IPInterface, EthLink, EthVlan, PortBinding
// in 7 short steps (<= 160B each, zero /dev/null, zero password disclosure).
func buildZTEWANInspectSteps() []TopoProbeStep {
	return []TopoProbeStep{
		{"W_WANC", `sendcmd 1 DB p WANCPPP 2>&1`},
		{"W_WCIP", `sendcmd 1 DB p WANCIP 2>&1`},
		{"W_PPP", `sendcmd 1 DB p PPPIF 2>&1 | awk '!/[Pp]ass/{print}'`},
		{"W_IP", `sendcmd 1 DB p IPInterface 2>&1 | awk '/<Row|<\/Row|ViewName|Alias|WanName|LowerLayers/{print}'`},
		{"W_ETH", `sendcmd 1 DB p EthLink 2>&1 | awk '/<Row|<\/Row|ViewName|Alias|LowerLayers|VlanEnable|8021Priority/{print}'`},
		{"W_VLN", `sendcmd 1 DB p EthVlan 2>&1`},
		{"W_PB", `sendcmd 1 DB p PortBinding 2>&1`},
	}
}

// parseZTEWANLayoutFromTables resolves exact row indices by ViewName and strictly isolates LAN & WANCIP (OMCI) rows.
func parseZTEWANLayoutFromTables(wancRaw, wcipRaw, pppRaw, ipRaw, ethRaw, vlnRaw, pbRaw string) zteWANLayout {
	lay := zteWANLayout{
		ProtectedEthLinks: map[string]bool{"DEV.ETH.LINK1": true},
		ProtectedEthVlans: map[string]bool{},
		ProtectedIPs:      map[string]bool{"DEV.IP.IF1": true},
		WANCRow:           -1,
		PPPRow:            -1,
		IPRow:             -1,
		EthRow:            -1,
		VlanRow:           -1,
		PPPPBRow:          -1,
		BridgeRow:         -1,
		BridgePBRow:       -1,
	}

	// 1. Protect EVERY resource owned by WANCIP (e.g. omci_ipv4_static_2, Dongle_HSI, Route_3G)
	for _, r := range parseZTEXMLRowsPure(wcipRaw) {
		if v := strings.TrimSpace(r.Fields["EthLink"]); v != "" {
			lay.ProtectedEthLinks[v] = true
		}
		if v := strings.TrimSpace(r.Fields["EthVlan"]); v != "" {
			lay.ProtectedEthVlans[v] = true
		}
		if v := strings.TrimSpace(r.Fields["IPInterface"]); v != "" {
			lay.ProtectedIPs[v] = true
		}
	}

	// 2. Also protect LAN rows explicitly by Alias
	ipRows := parseZTEXMLRowsPure(ipRaw)
	for _, r := range ipRows {
		alias := strings.ToUpper(strings.TrimSpace(r.Fields["Alias"]))
		wn := strings.ToLower(strings.TrimSpace(r.Fields["WanName"]))
		if alias == "LAN" || strings.Contains(wn, "omci") {
			if vn := strings.TrimSpace(r.Fields["ViewName"]); vn != "" {
				lay.ProtectedIPs[vn] = true
			}
		}
	}
	ethRows := parseZTEXMLRowsPure(ethRaw)
	for _, r := range ethRows {
		alias := strings.ToUpper(strings.TrimSpace(r.Fields["Alias"]))
		ll := strings.ToUpper(strings.TrimSpace(r.Fields["LowerLayers"]))
		if alias == "LAN_LINK" || strings.Contains(ll, "BRPORT1") {
			if vn := strings.TrimSpace(r.Fields["ViewName"]); vn != "" {
				lay.ProtectedEthLinks[vn] = true
			}
		}
	}

	// 3. Locate routing PPPoE row & visible Bridge row in WANCPPP
	for _, r := range parseZTEXMLRowsPure(wancRaw) {
		ct := strings.TrimSpace(r.Fields["ConnType"])
		pppVN := strings.TrimSpace(r.Fields["PPPInterface"])
		brp := strings.TrimSpace(r.Fields["Brport"])
		name := strings.TrimSpace(r.Fields["WANCName"])
		hidden := strings.TrimSpace(r.Fields["HideListView"]) == "1"

		if ct == "1" && pppVN != "" && !lay.HasPPP {
			lay.HasPPP = true
			lay.WANCRow = r.No
			lay.WANCName = name
			lay.PPPView = pppVN
			lay.IPView = strings.TrimSpace(r.Fields["IPInterface"])
			lay.EthView = strings.TrimSpace(r.Fields["EthLink"])
			lay.VlanView = strings.TrimSpace(r.Fields["EthVlan"])
		}
		if ct == "4" && brp != "" && !hidden {
			if !lay.HasBridge || strings.EqualFold(name, "Bridge") {
				lay.HasBridge = true
				lay.BridgeRow = r.No
				lay.BridgeBrport = brp
			}
		}
	}

	// 4. Resolve exact row numbers ONLY for non-protected ViewNames
	if lay.HasPPP {
		for _, r := range parseZTEXMLRowsPure(pppRaw) {
			if strings.TrimSpace(r.Fields["ViewName"]) == lay.PPPView {
				lay.PPPRow = r.No
				break
			}
		}
		if lay.PPPRow < 0 {
			lay.HasPPP = false
		}
	}
	if lay.HasPPP && lay.IPView != "" && !lay.ProtectedIPs[lay.IPView] {
		for _, r := range ipRows {
			if strings.TrimSpace(r.Fields["ViewName"]) == lay.IPView {
				lay.IPRow = r.No
				break
			}
		}
	}
	if lay.HasPPP && lay.EthView != "" && !lay.ProtectedEthLinks[lay.EthView] {
		for _, r := range ethRows {
			if strings.TrimSpace(r.Fields["ViewName"]) == lay.EthView {
				lay.EthRow = r.No
				break
			}
		}
	}
	if lay.HasPPP && lay.VlanView != "" && !lay.ProtectedEthVlans[lay.VlanView] {
		for _, r := range parseZTEXMLRowsPure(vlnRaw) {
			if strings.TrimSpace(r.Fields["ViewName"]) == lay.VlanView {
				lay.VlanRow = r.No
				break
			}
		}
	}

	// 5. Resolve exact PortBinding rows for Bridge & PPPoE
	for _, r := range parseZTEXMLRowsPure(pbRaw) {
		wvn := strings.TrimSpace(r.Fields["WANViewName"])
		if lay.HasBridge && wvn == lay.BridgeBrport && lay.BridgePBRow < 0 {
			lay.BridgePBRow = r.No
		}
		if lay.HasPPP && lay.IPView != "" && wvn == lay.IPView && lay.PPPPBRow < 0 {
			lay.PPPPBRow = r.No
		}
	}
	return lay
}

func parseZTEWANLayout(raw string) zteWANLayout {
	sec := splitProbeSections(raw)
	return parseZTEWANLayoutFromTables(
		sec["W_WANC"], sec["W_WCIP"], sec["W_PPP"],
		sec["W_IP"], sec["W_ETH"], sec["W_VLN"], sec["W_PB"],
	)
}

func isSafePPPViewName(pv string) bool {
	return strings.HasPrefix(pv, "DEV.PPP.IF") && len(pv) <= 24 && !strings.ContainsAny(pv, " \t\r\n'\"`;|&$")
}

// buildZTEBridgePortBindStepsForLayout updates the exact resolved Bridge PortBinding row (NEVER hardcoded 0).
func buildZTEBridgePortBindStepsForLayout(lay zteWANLayout, bindLANPort int, enableBridgeBind bool) []TopoProbeStep {
	if !lay.HasBridge || lay.BridgePBRow < 0 {
		return nil
	}
	lanVal := ""
	if enableBridgeBind {
		lanVal = zteLANPortToBRPort(bindLANPort)
	}
	return []TopoProbeStep{
		{"W_PB", fmt.Sprintf(`sendcmd 1 DB set PortBinding %d LANViewName "%s" 2>&1; echo "PB_OK"`, lay.BridgePBRow, lanVal)},
		{"W_SAVE", `sendcmd 1 DB save 2>&1; echo "DB_SAVED"`},
	}
}

// buildZTEPPPToggleStepsForLayout safely enables/disables the exact resolved PPPoE connection.
// Never touches LAN_LINK (EthLink 0), LAN IPInterface (row 0), or any omci_ipv4_static_2 row!
// Every step is <= 215 bytes with zero /dev/null.
func buildZTEPPPToggleStepsForLayout(lay zteWANLayout, cfg WANHandoverConfig, enablePPP bool) []TopoProbeStep {
	if !lay.HasPPP || lay.PPPRow < 0 || !isSafePPPViewName(lay.PPPView) {
		return nil
	}
	en := "0"
	if enablePPP {
		en = "1"
	}
	steps := []TopoProbeStep{
		{"W_PPP_EN", fmt.Sprintf(`sendcmd 1 DB set PPPIF %d Enable %s 2>&1; sendcmd 1 DB set PPPIF %d MaxMRUSize %d 2>&1`, lay.PPPRow, en, lay.PPPRow, cfg.MTU)},
	}
	if lay.IPRow >= 0 {
		steps = append(steps,
			TopoProbeStep{"W_IP_EN", fmt.Sprintf(`sendcmd 1 DB set IPInterface %d Enable %s 2>&1; sendcmd 1 DB set IPInterface %d MaxMTUSize %d 2>&1`, lay.IPRow, en, lay.IPRow, cfg.MTU)},
		)
	}
	if enablePPP && cfg.PPPUsername != "" {
		steps = append(steps, TopoProbeStep{"W_PPP_U", fmt.Sprintf(`sendcmd 1 DB set PPPIF %d Username "%s" 2>&1`, lay.PPPRow, cfg.PPPUsername)})
	}
	if enablePPP && cfg.PPPPassword != "" {
		steps = append(steps, TopoProbeStep{"W_PPP_P", fmt.Sprintf(`sendcmd 1 DB set PPPIF %d Password "%s" 2>&1`, lay.PPPRow, cfg.PPPPassword)})
	}
	if enablePPP {
		if lay.EthRow >= 0 {
			if lay.supportsPPPVlan() {
				vEn := "0"
				if cfg.VlanEnable {
					vEn = "1"
				}
				steps = append(steps,
					TopoProbeStep{"W_ETH_V", fmt.Sprintf(`sendcmd 1 DB set EthLink %d Enable 1 2>&1; sendcmd 1 DB set EthLink %d VlanEnable %s 2>&1`, lay.EthRow, lay.EthRow, vEn)},
					TopoProbeStep{"W_ETH_P", fmt.Sprintf(`sendcmd 1 DB set EthLink %d 8021Priority %d 2>&1`, lay.EthRow, cfg.VlanPrio)},
				)
			} else {
				// Ethernet WAN behind an external tagging Bridge (e.g., Vodafone H1601P behind WE Bridge):
				// NEVER enable VLAN on EthLink (prevents Q-in-Q double-tagging blackout).
				steps = append(steps,
					TopoProbeStep{"W_ETH_V", fmt.Sprintf(`sendcmd 1 DB set EthLink %d Enable 1 2>&1; sendcmd 1 DB set EthLink %d VlanEnable 0 2>&1`, lay.EthRow, lay.EthRow)},
					TopoProbeStep{"W_ETH_P", fmt.Sprintf(`sendcmd 1 DB set EthLink %d 8021Priority 0 2>&1`, lay.EthRow)},
				)
			}
		}
		if lay.VlanRow >= 0 {
			if cfg.VlanEnable {
				steps = append(steps,
					TopoProbeStep{"W_VLN1", fmt.Sprintf(`sendcmd 1 DB set EthVlan %d Enable 1 2>&1; sendcmd 1 DB set EthVlan %d VlanEnable 1 2>&1`, lay.VlanRow, lay.VlanRow)},
					TopoProbeStep{"W_VLN2", fmt.Sprintf(`sendcmd 1 DB set EthVlan %d VLANID %d 2>&1; sendcmd 1 DB set EthVlan %d 8021Priority %d 2>&1`, lay.VlanRow, cfg.VlanID, lay.VlanRow, cfg.VlanPrio)},
				)
			} else {
				steps = append(steps,
					TopoProbeStep{"W_VLN0", fmt.Sprintf(`sendcmd 1 DB set EthVlan %d Enable 0 2>&1; sendcmd 1 DB set EthVlan %d VlanEnable 0 2>&1`, lay.VlanRow, lay.VlanRow)},
				)
			}
		}
		steps = append(steps,
			TopoProbeStep{"W_SAVE", `sendcmd 1 DB save 2>&1; echo "DB_SAVED"`},
			TopoProbeStep{"W_SET", fmt.Sprintf(`sendcmd 1 ppp_mgr event set %s 0 2>&1; echo "PPP_SET"`, lay.PPPView)},
			TopoProbeStep{"W_DISC", fmt.Sprintf(`sendcmd 1 ppp_mgr event disconnect %s 0 2>&1; sleep 1; echo "PPP_DISC"`, lay.PPPView)},
			TopoProbeStep{"W_CONN", fmt.Sprintf(`sendcmd 1 ppp_mgr event connect %s 0 2>&1; echo "PPP_CONN"`, lay.PPPView)},
		)
	} else {
		steps = append(steps,
			TopoProbeStep{"W_SAVE", `sendcmd 1 DB save 2>&1; echo "DB_SAVED"`},
			TopoProbeStep{"W_SET", fmt.Sprintf(`sendcmd 1 ppp_mgr event set %s 0 2>&1; echo "PPP_SET"`, lay.PPPView)},
			TopoProbeStep{"W_DISC", fmt.Sprintf(`sendcmd 1 ppp_mgr event disconnect %s 0 2>&1; echo "PPP_DISC"`, lay.PPPView)},
		)
	}
	return steps
}

// buildZTERestoreDualWatchdogStepsForLayout restores DOCARA_MODE=dual, disables any WE PPPoE, and re-binds WE Bridge.
func buildZTERestoreDualWatchdogStepsForLayout(lay zteWANLayout, bridgeLANPort int) []TopoProbeStep {
	steps := []TopoProbeStep{
		{"W_DUAL", `[ -d /userconfig ] && echo "DOCARA_MODE=dual" > /userconfig/docara_mode.env; echo "DUAL_OK"`},
	}
	if lay.HasPPP {
		steps = append(steps, buildZTEPPPToggleStepsForLayout(lay, defaultWANHandoverConfig(), false)...)
	}
	steps = append(steps, buildZTEBridgePortBindStepsForLayout(lay, bridgeLANPort, true)...)
	return steps
}

// zteLANIPLayout holds the dynamically resolved LAN IPv4Address row (DEV.IP.IF1.V4ADDR1 / LAN_IPADDR).
// Strictly protects WAN & OMCI IPv4Address rows (e.g., DEV.IP.IF5.V4ADDR1 / DEV.IP.IF3.V4ADDR1).
type zteLANIPLayout struct {
	HasLANIP bool
	LANIPRow int
	LANIP    string
}

func buildZTELANIPInspectSteps() []TopoProbeStep {
	return []TopoProbeStep{
		{"W_IP4", `sendcmd 1 DB p IPv4Address 2>&1 | awk '/<Row|<\/Row|ViewName|Alias|IPAddress/{print}'`},
	}
}

func parseZTELANIPLayoutFromTable(raw string) zteLANIPLayout {
	lay := zteLANIPLayout{LANIPRow: -1}
	for _, r := range parseZTEXMLRowsPure(raw) {
		vn := strings.TrimSpace(r.Fields["ViewName"])
		al := strings.ToUpper(strings.TrimSpace(r.Fields["Alias"]))
		if vn == "DEV.IP.IF1.V4ADDR1" || al == "LAN_IPADDR" {
			lay.HasLANIP = true
			lay.LANIPRow = r.No
			lay.LANIP = strings.TrimSpace(r.Fields["IPAddress"])
			break
		}
	}
	return lay
}

func parseZTELANIPLayout(raw string) zteLANIPLayout {
	sec := splitProbeSections(raw)
	return parseZTELANIPLayoutFromTable(sec["W_IP4"])
}

// computeSafeDHCPPoolForIP returns a collision-free .50..250 DHCP pool in the same /24 as routerIP.
func computeSafeDHCPPoolForIP(routerIP string) (minIP, maxIP string, ok bool) {
	clean, err := validateTopologyTargetIP(routerIP)
	if err != nil {
		return "", "", false
	}
	parts := strings.Split(clean, ".")
	if len(parts) != 4 {
		return "", "", false
	}
	prefix := parts[0] + "." + parts[1] + "." + parts[2]
	return prefix + ".50", prefix + ".250", true
}

// buildZTEEnableDHCPSteps fixes DHCP4sPool[0] (preventing MinAddress=10.0.0.1 / wrong DNS) and enables DHCP4sServer[0].
func buildZTEEnableDHCPSteps(routerIP string) []TopoProbeStep {
	minIP, maxIP, ok := computeSafeDHCPPoolForIP(routerIP)
	if !ok {
		return nil
	}
	cleanIP, _ := validateTopologyTargetIP(routerIP)
	return []TopoProbeStep{
		{"W_DP1", fmt.Sprintf(`sendcmd 1 DB set DHCP4sPool 0 MinAddress "%s" 2>&1; sendcmd 1 DB set DHCP4sPool 0 MaxAddress "%s" 2>&1`, minIP, maxIP)},
		{"W_DP2", fmt.Sprintf(`sendcmd 1 DB set DHCP4sPool 0 IPRouters "%s" 2>&1; sendcmd 1 DB set DHCP4sPool 0 DnsServerSource 0 2>&1`, cleanIP)},
		{"W_DP3", `sendcmd 1 DB set DHCP4sPool 0 DNSServers1 "163.121.128.134" 2>&1; sendcmd 1 DB set DHCP4sPool 0 DNSServers2 "8.8.8.8" 2>&1`},
		{"W_DP4", `sendcmd 1 DB set DHCP4sServer 0 Enable 1 2>&1; sendcmd 1 DB save 2>&1; echo "DHCP_ON"`},
	}
}

func buildZTEDisableDHCPSteps() []TopoProbeStep {
	return []TopoProbeStep{
		{"W_DPOFF", `sendcmd 1 DB set DHCP4sServer 0 Enable 0 2>&1; sendcmd 1 DB save 2>&1; echo "DHCP_OFF"`},
	}
}

// buildZTEArmDelayedLANIPSwapSteps updates IPv4Address LAN row, saves DB, and arms a SIGHUP-safe delayed `ifconfig br0`.
// Runs ONLY AFTER /healthz passes so the old router drops the IP first (zero IP collision).
func buildZTEArmDelayedLANIPSwapSteps(lanIPRow int, newIP string, delaySec int) []TopoProbeStep {
	cleanIP, err := validateTopologyTargetIP(newIP)
	if err != nil || lanIPRow < 0 {
		return nil
	}
	if delaySec < 3 {
		delaySec = 3
	}
	if delaySec > 30 {
		delaySec = 30
	}
	return []TopoProbeStep{
		{"W_IPSET", fmt.Sprintf(`sendcmd 1 DB set IPv4Address %d IPAddress "%s" 2>&1; sendcmd 1 DB save 2>&1; echo "IP_DB_OK"`, lanIPRow, cleanIP)},
		{"W_IPGO", fmt.Sprintf(`(trap "" HUP; sleep %d; ifconfig br0 "%s" netmask 255.255.255.0 up) >/tmp/ip_swap.log 2>&1 & echo "IP_ARMED"`, delaySec, cleanIP)},
	}
}

// buildZTERemoteLANIPRebootSteps updates a uid=500 ZTE router's LAN IP (e.g. Vodafone returning to 10.0.0.1) and arms delayed reboot.
func buildZTERemoteLANIPRebootSteps(lanIPRow int, newIP string, delaySec int) []TopoProbeStep {
	cleanIP, err := validateTopologyTargetIP(newIP)
	if err != nil || lanIPRow < 0 {
		return nil
	}
	if delaySec < 3 {
		delaySec = 3
	}
	if delaySec > 30 {
		delaySec = 30
	}
	return []TopoProbeStep{
		{"W_IPSET", fmt.Sprintf(`sendcmd 1 DB set IPv4Address %d IPAddress "%s" 2>&1; sendcmd 1 DB set IPv4Address %d Gateway "%s" 2>&1`, lanIPRow, cleanIP, lanIPRow, cleanIP)},
		{"W_SAVE", `sendcmd 1 DB save 2>&1; echo "DB_SAVED"`},
		{"W_REBOOT", fmt.Sprintf(`(trap "" HUP; sleep %d; sync; /sbin/reboot || reboot) >/tmp/rb_swap.log 2>&1 & echo "RB_ARMED"`, delaySec)},
	}
}

// supportsPPPVlan returns true ONLY when the PPPoE WANCPPP row owns an explicit EthVlan row
// (e.g., WE F670L PON WAN on VLAN 10). Returns false on Ethernet WAN behind a tagging Bridge
// (e.g., Vodafone H1601P V9), preventing Q-in-Q double-tagging blackouts.
func (lay zteWANLayout) supportsPPPVlan() bool {
	return lay.VlanRow >= 0
}

// applyTargetWANPreFlightGuard blocks automated WAN handover during Pre-Flight if the target
// router lacks a pre-created PPPoE connection (PPPIF RowCount=0), preventing internet blackout.
func applyTargetWANPreFlightGuard(plan *TopologySwitchPlan, targetIP string, lay zteWANLayout) {
	if plan == nil {
		return
	}
	if !lay.HasPPP {
		plan.Allowed = false
		plan.Blockers = append(plan.Blockers,
			fmt.Sprintf("حارس حماية الإنترنت (WAN): الراوتر المستهدف (%s) لا يحتوي على اتصال PPPoE مُنشأ مسبقاً (PPPIF RowCount=0) — تم منع التبديل التلقائي لـ WAN لحماية الإنترنت من الانقطاع. أنشئ اتصال PPPoE مرة واحدة من صفحة WAN بالراوتر المستهدف ثم أعد المحاولة، أو ألغِ تحديد «نقل اتصال WAN تلقائياً».", targetIP))
		return
	}
	vlanDesc := "VLAN=Off (حماية من تضارب Q-in-Q)"
	if lay.supportsPPPVlan() {
		vlanDesc = fmt.Sprintf("EthVlan[%d] مدعوم", lay.VlanRow)
	}
	plan.ActionsSummary = append(plan.ActionsSummary,
		fmt.Sprintf("تحقق WAN على %s: اتصال PPPoE جاهز (%s | EthLink[%d] | %s) ✓", targetIP, lay.PPPView, lay.EthRow, vlanDesc))
}

// buildZTEWANHandoverStepsForTarget safely builds Bridge-unbind + PPPoE-enable steps ONLY when
// the target router has a verified PPPoE connection (HasPPP==true). Refuses to unbind Bridge otherwise.
func buildZTEWANHandoverStepsForTarget(lay zteWANLayout, cfg WANHandoverConfig) ([]TopoProbeStep, bool) {
	if !lay.HasPPP || lay.PPPRow < 0 || !isSafePPPViewName(lay.PPPView) {
		return nil, false
	}
	var steps []TopoProbeStep
	if lay.HasBridge && lay.BridgePBRow >= 0 {
		steps = append(steps, buildZTEBridgePortBindStepsForLayout(lay, cfg.BridgeLANPort, false)...)
	}
	steps = append(steps, buildZTEPPPToggleStepsForLayout(lay, cfg, true)...)
	return steps, len(steps) > 0
}
