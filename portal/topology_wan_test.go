package main

import (
	"strings"
	"testing"
)

const realVodafoneH1601PWANC = `<Tbl name="WANCPPP" RowCount="1">
	<Row No="0">
		<DM name="ViewName" val="IGD.WD2.WCD1.WCPPP1" isSave="1"/>
		<DM name="HideListView" val="0" isSave="1"/>
		<DM name="WANCName" val="Ahmed" isSave="1"/>
		<DM name="ConnType" val="1" isSave="1"/>
		<DM name="IPInterface" val="DEV.IP.IF3" isSave="1"/>
		<DM name="PPPInterface" val="DEV.PPP.IF1" isSave="1"/>
		<DM name="EthVlan" val="" isSave="1"/>
		<DM name="EthLink" val="DEV.ETH.LINK2" isSave="1"/>
		<DM name="Brport" val="" isSave="1"/>
	</Row>
</Tbl>`

const realVodafoneH1601PWCIP = `<Tbl name="WANCIP" RowCount="1">
	<Row No="0">
		<DM name="WANCName" val="Route_3G" isSave="1"/>
		<DM name="IPInterface" val="DEV.IP.IF2" isSave="1"/>
		<DM name="EthVlan" val="" isSave="1"/>
		<DM name="EthLink" val="" isSave="1"/>
	</Row>
</Tbl>`

const realVodafoneH1601PPPP = `<Tbl name="PPPIF" RowCount="1">
	<Row No="0">
		<DM name="ViewName" val="DEV.PPP.IF1" isSave="1"/>
		<DM name="Enable" val="1" isSave="1"/>
	</Row>
</Tbl>`

const realVodafoneH1601PIP = `<Tbl name="IPInterface" RowCount="3">
	<Row No="0"><DM name="ViewName" val="DEV.IP.IF1"/><DM name="Alias" val="LAN"/></Row>
	<Row No="1"><DM name="ViewName" val="DEV.IP.IF2"/><DM name="Alias" val="3G"/><DM name="WanName" val="Route_3G"/></Row>
	<Row No="2"><DM name="ViewName" val="DEV.IP.IF3"/><DM name="Alias" val="IP_IF3"/><DM name="WanName" val="Ahmed"/></Row>
</Tbl>`

const realVodafoneH1601PEth = `<Tbl name="EthLink" RowCount="2">
	<Row No="0"><DM name="ViewName" val="DEV.ETH.LINK1"/><DM name="Alias" val="LAN_LINK"/><DM name="LowerLayers" val="DEV.BRIDGING.BR1.BRPORT1"/></Row>
	<Row No="1"><DM name="ViewName" val="DEV.ETH.LINK2"/><DM name="Alias" val="ETH_LINK2"/><DM name="LowerLayers" val="DEV.ETH.IF4"/></Row>
</Tbl>`

const realVodafoneH1601PPB = `<Tbl name="PortBinding" RowCount="1">
	<Row No="0"><DM name="WANViewName" val="DEV.IP.IF3"/><DM name="LANViewName" val="DEV.BRIDGING.BR1.BRPORT2,DEV.BRIDGING.BR1.BRPORT3"/></Row>
</Tbl>`

const realWEF670LWANC = `<Tbl name="WANCPPP" RowCount="2">
	<Row No="0">
		<DM name="HideListView" val="0"/>
		<DM name="WANCName" val="Bridge"/>
		<DM name="ConnType" val="4"/>
		<DM name="Brport" val="DEV.BRIDGING.BR1.BRPORT17"/>
	</Row>
	<Row No="1">
		<DM name="HideListView" val="0"/>
		<DM name="WANCName" val="wan_port"/>
		<DM name="ConnType" val="4"/>
		<DM name="Brport" val="DEV.BRIDGING.BR1.BRPORT14"/>
	</Row>
</Tbl>`

const realWEF670LWCIP = `<Tbl name="WANCIP" RowCount="2">
	<Row No="0">
		<DM name="WANCName" val="omci_ipv4_static_2"/>
		<DM name="IPInterface" val="DEV.IP.IF5"/>
		<DM name="EthVlan" val="DEV.ETH.VLAN2"/>
		<DM name="EthLink" val="DEV.ETH.LINK3"/>
	</Row>
	<Row No="1">
		<DM name="WANCName" val="Dongle_HSI"/>
		<DM name="IPInterface" val="DEV.IP.IF4"/>
	</Row>
</Tbl>`

const realWEF670LIP = `<Tbl name="IPInterface" RowCount="4">
	<Row No="0"><DM name="ViewName" val="DEV.IP.IF1"/><DM name="Alias" val="LAN"/></Row>
	<Row No="1"><DM name="ViewName" val="DEV.IP.IF2"/><DM name="WanName" val="l2tp_internet"/></Row>
	<Row No="2"><DM name="ViewName" val="DEV.IP.IF4"/><DM name="WanName" val="Dongle_HSI"/></Row>
	<Row No="3"><DM name="ViewName" val="DEV.IP.IF5"/><DM name="WanName" val="omci_ipv4_static_2"/></Row>
</Tbl>`

const realWEF670LEth = `<Tbl name="EthLink" RowCount="2">
	<Row No="0"><DM name="ViewName" val="DEV.ETH.LINK1"/><DM name="Alias" val="LAN_LINK"/><DM name="LowerLayers" val="DEV.BRIDGING.BR1.BRPORT1"/></Row>
	<Row No="1"><DM name="ViewName" val="DEV.ETH.LINK3"/><DM name="Alias" val="ETH_LINK3"/><DM name="LowerLayers" val="DEV.OPTICAL.IF1"/></Row>
</Tbl>`

const realWEF670LVln = `<Tbl name="EthVlan" RowCount="1">
	<Row No="0"><DM name="ViewName" val="DEV.ETH.VLAN2"/><DM name="LowerLayers" val="DEV.ETH.LINK3"/><DM name="VLANID" val="943"/></Row>
</Tbl>`

const realWEF670LPB = `<Tbl name="PortBinding" RowCount="1">
	<Row No="0"><DM name="WANViewName" val="DEV.BRIDGING.BR1.BRPORT17"/><DM name="LANViewName" val="DEV.BRIDGING.BR1.BRPORT2"/></Row>
</Tbl>`

func TestWANHandover_RealVodafoneH1601P_And_WEF670L_DynamicResolution(t *testing.T) {
	// 1. Regression check: DHCPCFG probe step MUST include $0
	for _, st := range buildReadOnlyTelnetProbeSteps() {
		if st.Section == "DHCPCFG" && (!strings.Contains(st.Cmd, `"ZTE_D4:"$0`) || !strings.Contains(st.Cmd, `"UCI_D:"$0`)) {
			t.Fatalf("DHCPCFG step missing $0: %s", st.Cmd)
		}
	}

	// 2. Real Vodafone H1601P V9 resolution: MUST pick EthRow=1 (DEV.ETH.LINK2), IPRow=2 (DEV.IP.IF3), PPPRow=0
	vfLay := parseZTEWANLayoutFromTables(realVodafoneH1601PWANC, realVodafoneH1601PWCIP, realVodafoneH1601PPPP, realVodafoneH1601PIP, realVodafoneH1601PEth, `<Tbl name="EthVlan" RowCount="0"></Tbl>`, realVodafoneH1601PPB)
	if !vfLay.HasPPP || vfLay.PPPRow != 0 || vfLay.IPRow != 2 || vfLay.EthRow != 1 || vfLay.VlanRow != -1 || vfLay.PPPPBRow != 0 {
		t.Fatalf("unexpected Vodafone H1601P WAN layout: %+v", vfLay)
	}
	if !vfLay.ProtectedEthLinks["DEV.ETH.LINK1"] || !vfLay.ProtectedIPs["DEV.IP.IF1"] {
		t.Fatal("LAN interfaces must be protected on Vodafone")
	}

	cfg, err := validateWANHandoverConfig(WANHandoverConfig{
		Enabled: true, PPPUsername: "12345678@isp.example", PPPPassword: "******",
		MTU: 1492, VlanEnable: true, VlanID: 10, VlanPrio: 0, BridgeVlanEn: true, BridgeVlanID: 10, BridgeLANPort: 1,
	}, "realPass123")
	if err != nil || cfg.PPPPassword != "realPass123" {
		t.Fatalf("validateWANHandoverConfig failed: err=%v cfg=%+v", err, cfg)
	}
	if _, err := validateWANHandoverConfig(WANHandoverConfig{PPPUsername: "user;reboot", MTU: 1492, BridgeLANPort: 1}, ""); err == nil {
		t.Fatal("shell metachar in PPPUsername must be rejected")
	}

	vfSteps := buildZTEPPPToggleStepsForLayout(vfLay, cfg, true)
	for i, st := range vfSteps {
		if strings.Contains(st.Cmd, "EthLink 0 ") || strings.Contains(st.Cmd, "IPInterface 0 ") {
			t.Fatalf("CRITICAL BUG: Vodafone PPPoE step touched LAN row 0: %s", st.Cmd)
		}
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 || strings.Contains(wire, "/dev/null") {
			t.Fatalf("invalid wire step %d (%dB): %s", i, len(wire), wire)
		}
	}

	// 3. Real WE F670L resolution: BridgePBRow=0, HasPPP=false, and omci_ipv4_static_2 100% protected!
	weLay := parseZTEWANLayoutFromTables(realWEF670LWANC, realWEF670LWCIP, `<Tbl name="PPPIF" RowCount="0"></Tbl>`, realWEF670LIP, realWEF670LEth, realWEF670LVln, realWEF670LPB)
	if weLay.HasPPP || !weLay.HasBridge || weLay.BridgePBRow != 0 || weLay.BridgeBrport != "DEV.BRIDGING.BR1.BRPORT17" {
		t.Fatalf("unexpected WE F670L layout: %+v", weLay)
	}
	if !weLay.ProtectedEthLinks["DEV.ETH.LINK3"] || !weLay.ProtectedEthVlans["DEV.ETH.VLAN2"] || !weLay.ProtectedIPs["DEV.IP.IF5"] {
		t.Fatal("omci_ipv4_static_2 resources MUST be strictly protected on WE F670L")
	}

	// 4. Simulated WE F670L after user creates 1 PPPoE connection (EthLink[2], EthVlan[1], IPInterface[4])
	weWithPPPWANC := strings.Replace(realWEF670LWANC, "</Tbl>", `<Row No="2"><DM name="WANCName" val="WE_PPP"/><DM name="ConnType" val="1"/><DM name="PPPInterface" val="DEV.PPP.IF1"/><DM name="IPInterface" val="DEV.IP.IF6"/><DM name="EthLink" val="DEV.ETH.LINK4"/><DM name="EthVlan" val="DEV.ETH.VLAN3"/></Row></Tbl>`, 1)
	weWithPPPIP := strings.Replace(realWEF670LIP, "</Tbl>", `<Row No="4"><DM name="ViewName" val="DEV.IP.IF6"/><DM name="WanName" val="WE_PPP"/></Row></Tbl>`, 1)
	weWithPPPEth := strings.Replace(realWEF670LEth, "</Tbl>", `<Row No="2"><DM name="ViewName" val="DEV.ETH.LINK4"/><DM name="LowerLayers" val="DEV.OPTICAL.IF1"/></Row></Tbl>`, 1)
	weWithPPPVln := strings.Replace(realWEF670LVln, "</Tbl>", `<Row No="1"><DM name="ViewName" val="DEV.ETH.VLAN3"/><DM name="LowerLayers" val="DEV.ETH.LINK4"/><DM name="VLANID" val="10"/></Row></Tbl>`, 1)
	weLay2 := parseZTEWANLayoutFromTables(weWithPPPWANC, realWEF670LWCIP, realVodafoneH1601PPPP, weWithPPPIP, weWithPPPEth, weWithPPPVln, realWEF670LPB)
	if !weLay2.HasPPP || weLay2.PPPRow != 0 || weLay2.IPRow != 4 || weLay2.EthRow != 2 || weLay2.VlanRow != 1 {
		t.Fatalf("unexpected WE+PPPoE layout: %+v", weLay2)
	}

	allWESteps := append(buildZTEWANInspectSteps(), buildZTEBridgePortBindStepsForLayout(weLay2, 1, false)...)
	allWESteps = append(allWESteps, buildZTEPPPToggleStepsForLayout(weLay2, cfg, true)...)
	allWESteps = append(allWESteps, buildZTERestoreDualWatchdogStepsForLayout(weLay2, 1)...)
	hasVlan10 := false
	hasPPPSet := false
	for i, st := range allWESteps {
		if strings.Contains(st.Cmd, "EthLink 0 ") || strings.Contains(st.Cmd, "EthLink 1 ") || strings.Contains(st.Cmd, "EthVlan 0 ") || strings.Contains(st.Cmd, "IPInterface 0 ") || strings.Contains(st.Cmd, "IPInterface 3 ") {
			t.Fatalf("CRITICAL BUG: WE step touched LAN or omci_ipv4_static_2: %s", st.Cmd)
		}
		if strings.Contains(st.Cmd, "EthVlan 1 VLANID 10") {
			hasVlan10 = true
		}
		if strings.Contains(st.Cmd, "ppp_mgr event set DEV.PPP.IF1 0") {
			hasPPPSet = true
		}
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 || strings.Contains(wire, "/dev/null") {
			t.Fatalf("WE step %d (%s) invalid wire (%dB): %s", i, st.Section, len(wire), wire)
		}
	}
	if !hasVlan10 || !hasPPPSet {
		t.Fatalf("expected EthVlan 1 VLANID 10 (%v) and ppp_mgr event set (%v)", hasVlan10, hasPPPSet)
	}
}

func TestStage5_VarReclaim_DHCPFix_And_ZeroCollisionIPSwap(t *testing.T) {
	// 1. REAL WE F670L /var state: 788 KB free + 11.5 MB stopped /var/apps/docara_portal + 7.5 MB /var/docara_vault
	staleRaw := "SZ:/var/apps/docara_portal:11796640\nSZ:/var/docara_vault:7733408\n"
	psOnlyVault := "2201 root 9500 S /var/docara_vault -http 9090\n"
	staleKB, vaultKB := parseStaleVarSizes(staleRaw, psOnlyVault)
	if staleKB < 11000 || vaultKB < 7500 {
		t.Fatalf("expected staleKB>=11000 and vaultKB>=7500, got stale=%d vault=%d", staleKB, vaultKB)
	}
	staleRunning, _ := parseStaleVarSizes(staleRaw, psOnlyVault+"3300 root 14000 S /var/apps/docara_portal\n")
	if staleRunning != 0 {
		t.Fatalf("running docara_portal must never be counted as stale, got %d KB", staleRunning)
	}

	// Pre-flight ALLOWS WE migration when /var has 788 KB free + 11520 KB stale + 7552 KB vault
	vfProf := &NodeProfile{IP: "10.0.0.1", Reachable: true, HasSendcmd: true, EUID: 500}
	weProf := &NodeProfile{
		IP: "10.0.0.2", Reachable: true, HasSendcmd: true, HasWget: true, MatchesHostBin: true,
		RAMTotalMB: 96, USBWritable: true, USBMounts: []string{"/mnt/usb1_1_1"}, USBFreeKB: 7366184, USBNoExec: true,
		VarFreeKB: 788, VarStalePortalKB: staleKB, VarVaultKB: vaultKB, VaultRunning: true, WatchdogRunning: true,
	}
	weProf.Advice.CanBePortal = true
	plan := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "single-direct", ExecutionScope: "remote_migrate", TargetIP: "10.0.0.2",
		NewRouterIP: "10.0.0.1", SwapLANIP: true, StopTargetVault: true, DemoteOldPortal: true, DisableOldDHCP: true,
	}, vfProf, weProf, 8080, "http://10.0.0.2:9090")
	if !plan.Allowed || !plan.PreStopVaultForVar || !plan.SwapLANIP || plan.OldRouterNewIP != "10.0.0.2" || plan.HealthzGateURL != "http://10.0.0.2:8080/healthz" {
		t.Fatalf("Stage 5 pre-flight failed for real WE F670L state: %+v", plan)
	}

	// Guard: SwapLANIP without DemoteOldPortal MUST be blocked
	badPlan := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "single-direct", ExecutionScope: "remote_migrate", TargetIP: "10.0.0.2",
		NewRouterIP: "10.0.0.1", SwapLANIP: true, StopTargetVault: true, DemoteOldPortal: false,
	}, vfProf, weProf, 8080, "http://10.0.0.2:9090")
	if badPlan.Allowed {
		t.Fatal("SwapLANIP without DemoteOldPortal must be blocked to prevent IP collision")
	}

	// 2. REAL WE F670L IPv4Address table: picks row 0 (LAN_IPADDR) & NEVER touches row 1 (OMCI)
	weIP4 := `<Tbl name="IPv4Address" RowCount="2"><Row No="0"><DM name="ViewName" val="DEV.IP.IF1.V4ADDR1"/><DM name="Alias" val="LAN_IPADDR"/><DM name="IPAddress" val="10.0.0.2"/></Row><Row No="1"><DM name="ViewName" val="DEV.IP.IF5.V4ADDR1"/><DM name="Alias" val="IP_IF5_V4ADDR1"/><DM name="IPAddress" val="10.173.192.65"/></Row></Tbl>`
	weIPLay := parseZTELANIPLayoutFromTable(weIP4)
	if !weIPLay.HasLANIP || weIPLay.LANIPRow != 0 || weIPLay.LANIP != "10.0.0.2" {
		t.Fatalf("unexpected WE IPv4Address layout: %+v", weIPLay)
	}

	// 3. Safe DHCP pool fixes WE's broken MinAddress=10.0.0.1
	minP, maxP, ok := computeSafeDHCPPoolForIP("10.0.0.1")
	if !ok || minP != "10.0.0.50" || maxP != "10.0.0.250" {
		t.Fatalf("unexpected DHCP pool: %s..%s (ok=%v)", minP, maxP, ok)
	}

	// 4. All Telnet steps MUST be <= 215 bytes with ZERO /dev/null
	stgSteps, err := buildRemoteMigrationStageSteps("http://10.0.0.1:8080/topo-stg/tok123", "/mnt/usb1_1_1", "/var/apps", []string{"docara_portal", "config.json"}, true, false, true, true)
	if err != nil {
		t.Fatalf("buildRemoteMigrationStageSteps failed: %v", err)
	}
	allSteps := append(buildReadOnlyTelnetProbeSteps(), stgSteps...)
	allSteps = append(allSteps, buildZTELANIPInspectSteps()...)
	allSteps = append(allSteps, buildZTEEnableDHCPSteps("10.0.0.1")...)
	allSteps = append(allSteps, buildZTEDisableDHCPSteps()...)
	allSteps = append(allSteps, buildZTEArmDelayedLANIPSwapSteps(0, "10.0.0.1", 15)...)
	allSteps = append(allSteps, buildZTERemoteLANIPRebootSteps(0, "10.0.0.1", 5)...)
	for i, st := range allSteps {
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 {
			t.Fatalf("Step %d (%s) wire length %d > 215: %s", i, st.Section, len(wire), wire)
		}
		if strings.Contains(wire, "/dev/null") {
			t.Fatalf("Step %d (%s) must never use /dev/null", i, st.Section)
		}
	}
}

func TestStage6_WANBlackoutAndDoubleVlanPrevention(t *testing.T) {
	// 1. REAL Vodafone H1601P V9 (Ethernet WAN behind WE Bridge: EthVlan="", VlanRow=-1, EthRow=1):
	//    Even when config has VlanEnable=true & VlanID=10 (for WE PON), Vodafone MUST get VlanEnable 0 & Enable 1!
	vfWanc := `<Tbl name="WANCPPP" RowCount="1"><Row No="0"><DM name="WANCName" val="Ahmed"/><DM name="ConnType" val="1"/><DM name="IPInterface" val="DEV.IP.IF3"/><DM name="PPPInterface" val="DEV.PPP.IF1"/><DM name="EthVlan" val=""/><DM name="EthLink" val="DEV.ETH.LINK2"/></Row></Tbl>`
	vfPPP := `<Tbl name="PPPIF" RowCount="1"><Row No="0"><DM name="ViewName" val="DEV.PPP.IF1"/><DM name="Enable" val="0"/></Row></Tbl>`
	vfIP := `<Tbl name="IPInterface" RowCount="3"><Row No="0"><DM name="ViewName" val="DEV.IP.IF1"/><DM name="Alias" val="LAN"/></Row><Row No="2"><DM name="ViewName" val="DEV.IP.IF3"/><DM name="Alias" val="IP_IF3"/></Row></Tbl>`
	vfEth := `<Tbl name="EthLink" RowCount="2"><Row No="0"><DM name="ViewName" val="DEV.ETH.LINK1"/><DM name="Alias" val="LAN_LINK"/><DM name="LowerLayers" val="DEV.BRIDGING.BR1.BRPORT1"/></Row><Row No="1"><DM name="ViewName" val="DEV.ETH.LINK2"/><DM name="Alias" val="ETH_LINK2"/><DM name="LowerLayers" val="DEV.ETH.IF4"/></Row></Tbl>`

	vfLay := parseZTEWANLayoutFromTables(vfWanc, "", vfPPP, vfIP, vfEth, "", "")
	if !vfLay.HasPPP || vfLay.VlanRow != -1 || vfLay.supportsPPPVlan() || vfLay.EthRow != 1 {
		t.Fatalf("unexpected Vodafone layout: %+v", vfLay)
	}
	cfg := defaultWANHandoverConfig()
	cfg.VlanEnable = true
	cfg.VlanID = 10
	cfg.PPPUsername = "12345678@isp.example"
	vfSteps := buildZTEPPPToggleStepsForLayout(vfLay, cfg, true)
	vfJoined := ""
	for i, st := range vfSteps {
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 || strings.Contains(wire, "/dev/null") {
			t.Fatalf("invalid VF wire step %d (%s): len=%d %s", i, st.Section, len(wire), wire)
		}
		vfJoined += st.Cmd + "\n"
	}
	if strings.Contains(vfJoined, "EthLink 1 VlanEnable 1") {
		t.Fatalf("CRITICAL REGRESSION: Vodafone Ethernet WAN must NEVER get VlanEnable 1 (double-tagging blackout)!\n%s", vfJoined)
	}
	if !strings.Contains(vfJoined, "EthLink 1 Enable 1") || !strings.Contains(vfJoined, "EthLink 1 VlanEnable 0") {
		t.Fatalf("Vodafone must get EthLink 1 Enable 1 and VlanEnable 0!\n%s", vfJoined)
	}

	// 2. REAL WE F670L PON (EthVlan="DEV.ETH.VLAN2", VlanRow=1, EthRow=2) MUST get VlanEnable 1 + VLANID 10
	//    and MUST NEVER touch LAN_LINK (row 0) or omci_ipv4_static_2 (EthLink 1 / EthVlan 0)!
	weWancPPP := `<Tbl name="WANCPPP" RowCount="2"><Row No="0"><DM name="WANCName" val="Ahmed"/><DM name="ConnType" val="1"/><DM name="IPInterface" val="DEV.IP.IF4"/><DM name="PPPInterface" val="DEV.PPP.IF1"/><DM name="EthVlan" val="DEV.ETH.VLAN2"/><DM name="EthLink" val="DEV.ETH.LINK3"/></Row><Row No="1"><DM name="WANCName" val="DOCARA"/><DM name="ConnType" val="4"/><DM name="Brport" val="DEV.BRIDGING.BR1.BRPORT15"/></Row></Tbl>`
	weWcip := `<Tbl name="WANCIP" RowCount="1"><Row No="0"><DM name="WANCName" val="omci_ipv4_static_2"/><DM name="IPInterface" val="DEV.IP.IF3"/><DM name="EthVlan" val="DEV.ETH.VLAN1"/><DM name="EthLink" val="DEV.ETH.LINK2"/></Row></Tbl>`
	weIP := `<Tbl name="IPInterface" RowCount="3"><Row No="0"><DM name="ViewName" val="DEV.IP.IF1"/><DM name="Alias" val="LAN"/></Row><Row No="1"><DM name="ViewName" val="DEV.IP.IF3"/><DM name="WanName" val="omci_ipv4_static_2"/></Row><Row No="2"><DM name="ViewName" val="DEV.IP.IF4"/></Row></Tbl>`
	weEth := `<Tbl name="EthLink" RowCount="3"><Row No="0"><DM name="ViewName" val="DEV.ETH.LINK1"/><DM name="Alias" val="LAN_LINK"/></Row><Row No="1"><DM name="ViewName" val="DEV.ETH.LINK2"/><DM name="LowerLayers" val="DEV.OPTICAL.IF1"/></Row><Row No="2"><DM name="ViewName" val="DEV.ETH.LINK3"/><DM name="LowerLayers" val="DEV.OPTICAL.IF1"/></Row></Tbl>`
	weVln := `<Tbl name="EthVlan" RowCount="2"><Row No="0"><DM name="ViewName" val="DEV.ETH.VLAN1"/><DM name="VLANID" val="943"/></Row><Row No="1"><DM name="ViewName" val="DEV.ETH.VLAN2"/><DM name="VLANID" val="10"/></Row></Tbl>`
	wePB := `<Tbl name="PortBinding" RowCount="1"><Row No="0"><DM name="WANViewName" val="DEV.BRIDGING.BR1.BRPORT15"/><DM name="LANViewName" val="DEV.BRIDGING.BR1.BRPORT2"/></Row></Tbl>`

	wePPPLay := parseZTEWANLayoutFromTables(weWancPPP, weWcip, vfPPP, weIP, weEth, weVln, wePB)
	if !wePPPLay.HasPPP || !wePPPLay.supportsPPPVlan() || wePPPLay.EthRow != 2 || wePPPLay.VlanRow != 1 {
		t.Fatalf("unexpected WE PON PPP layout: %+v", wePPPLay)
	}
	weSteps, ok := buildZTEWANHandoverStepsForTarget(wePPPLay, cfg)
	if !ok || len(weSteps) == 0 {
		t.Fatal("expected valid handover steps when WE has PPPoE")
	}
	weJoined := ""
	for i, st := range weSteps {
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 || strings.Contains(wire, "/dev/null") {
			t.Fatalf("invalid WE wire step %d (%s): len=%d %s", i, st.Section, len(wire), wire)
		}
		weJoined += st.Cmd + "\n"
	}
	if !strings.Contains(weJoined, "EthLink 2 Enable 1") || !strings.Contains(weJoined, "EthLink 2 VlanEnable 1") || !strings.Contains(weJoined, "EthVlan 1 VLANID 10") {
		t.Fatalf("WE PON must enable EthLink 2 & EthVlan 1 VLANID 10:\n%s", weJoined)
	}
	if strings.Contains(weJoined, "EthLink 0 ") || strings.Contains(weJoined, "EthLink 1 ") || strings.Contains(weJoined, "EthVlan 0 ") {
		t.Fatalf("CRITICAL: WE handover touched protected LAN or OMCI row!\n%s", weJoined)
	}

	// 3. REAL WE F670L Bridge-ONLY state (PPPIF RowCount=0):
	//    Pre-Flight MUST BLOCK and buildZTEWANHandoverStepsForTarget MUST REFUSE to unbind Bridge!
	weBridgeOnlyWanc := `<Tbl name="WANCPPP" RowCount="1"><Row No="0"><DM name="WANCName" val="DOCARA"/><DM name="ConnType" val="4"/><DM name="Brport" val="DEV.BRIDGING.BR1.BRPORT15"/></Row></Tbl>`
	weBridgeOnlyLay := parseZTEWANLayoutFromTables(weBridgeOnlyWanc, weWcip, `<Tbl name="PPPIF" RowCount="0"></Tbl>`, weIP, weEth, weVln, wePB)
	if weBridgeOnlyLay.HasPPP || !weBridgeOnlyLay.HasBridge {
		t.Fatalf("expected Bridge-only layout with HasPPP=false, got: %+v", weBridgeOnlyLay)
	}
	if badSteps, badOK := buildZTEWANHandoverStepsForTarget(weBridgeOnlyLay, cfg); badOK || len(badSteps) != 0 {
		t.Fatalf("CRITICAL REGRESSION: must NEVER unbind Bridge when HasPPP=false! got %d steps", len(badSteps))
	}
	plan := TopologySwitchPlan{Allowed: true}
	applyTargetWANPreFlightGuard(&plan, "10.0.0.2", weBridgeOnlyLay)
	if plan.Allowed || len(plan.Blockers) == 0 {
		t.Fatalf("Pre-Flight MUST block WAN handover when target has PPPIF RowCount=0: %+v", plan)
	}
}
