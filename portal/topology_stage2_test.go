package main

import (
	"strings"
	"testing"
)

func TestStage2_RealZTEAndOpenWrtDHCPDetection(t *testing.T) {
	// Exact multi-line Vodafone H1601P V9 capture (defval="1" + RebootRequestEnable val="1" + Enable val="0") -> MUST be false!
	zteOff := strings.Join([]string{
		`ZTE_D4: <DM name="RebootRequestEnable" val="1" defval="1" isSave="1"/>`,
		`ZTE_D4: <DM defval="1" isSave="1" name="Enable" val="0"/>`,
		`ZTE_D4: <DM name="ExtInformEnable" val="0" defval="0" isSave="1"/>`,
	}, "\n")
	act, back := detectActualDHCPState(zteOff, "1111 root dnsmasq", true, false)
	if act || back != "zte-sendcmd" {
		t.Fatalf("ZTE DHCP4sServer=0 with defval=1 and RebootRequestEnable=1 must be inactive, got act=%v back=%q", act, back)
	}

	// ZTE router with DHCP4sServer Enable="1" -> MUST be true!
	zteOn := `ZTE_D4: <DM defval="1" isSave="1" name="Enable" val="1"/>`
	act, back = detectActualDHCPState(zteOn, "1111 root dnsmasq", true, false)
	if !act || back != "zte-sendcmd" {
		t.Fatalf("ZTE DHCP4sServer=1 must be active, got act=%v back=%q", act, back)
	}

	// OpenWrt with option ignore '1' -> MUST be false!
	uciOff := "UCI_D: option ignore '1'"
	act, back = detectActualDHCPState(uciOff, "1200 root dnsmasq", false, true)
	if act || back != "openwrt-uci" {
		t.Fatalf("OpenWrt ignore=1 must be inactive, got act=%v back=%q", act, back)
	}

	// OpenWrt without ignore -> active when dnsmasq running
	act, back = detectActualDHCPState("", "1200 root dnsmasq", false, true)
	if !act || back != "openwrt-uci" {
		t.Fatalf("OpenWrt without ignore must be active, got act=%v back=%q", act, back)
	}
}

func TestStage2_PairedNodeValidationAndCRUD(t *testing.T) {
	// Reject local router IP, public IP, invalid role, bad MAC
	if _, err := validatePairedNodeInput(PairedNode{IP: "10.0.0.1", Role: "managed_ap"}, "10.0.0.1"); err == nil {
		t.Fatal("must reject pairing local router IP")
	}
	if _, err := validatePairedNodeInput(PairedNode{IP: "8.8.8.8", Role: "managed_ap"}, "10.0.0.1"); err == nil {
		t.Fatal("must reject public IP")
	}
	if _, err := validatePairedNodeInput(PairedNode{IP: "10.0.0.5", Role: "root_admin"}, "10.0.0.1"); err == nil {
		t.Fatal("must reject unknown role")
	}
	if _, err := validatePairedNodeInput(PairedNode{IP: "10.0.0.5", Role: "managed_ap", MAC: "ZZ:11:22"}, "10.0.0.1"); err == nil {
		t.Fatal("must reject invalid MAC")
	}

	n1, err := validatePairedNodeInput(PairedNode{
		IP: "10.0.0.5", MAC: "aa:bb:cc:dd:ee:05", Name: "AP <Room> 2", Role: "managed_ap", Vendor: "ZTE / ZXIC", Tier: 2, RAMTotalMB: 96,
	}, "10.0.0.1")
	if err != nil {
		t.Fatalf("valid paired node rejected: %v", err)
	}
	if n1.MAC != "AA:BB:CC:DD:EE:05" || strings.ContainsAny(n1.Name, "<>") {
		t.Fatalf("MAC normalization or HTML stripping failed: %+v", n1)
	}

	var list []PairedNode
	list, err = upsertPairedNode(list, n1)
	if err != nil || len(list) != 1 {
		t.Fatalf("upsert failed: len=%d err=%v", len(list), err)
	}
	n2, _ := validatePairedNodeInput(PairedNode{IP: "10.0.0.2", Role: "vault", Name: "WE Vault"}, "10.0.0.1")
	list, err = upsertPairedNode(list, n2)
	if err != nil || len(list) != 2 || list[0].IP != "10.0.0.2" {
		t.Fatalf("sorted upsert failed: %+v err=%v", list, err)
	}

	// Update existing IP in-place
	n1.Name = "AP Updated"
	list, err = upsertPairedNode(list, n1)
	if err != nil || len(list) != 2 || list[1].Name != "AP Updated" {
		t.Fatalf("in-place update failed: %+v", list)
	}

	list, removed := removePairedNode(list, "10.0.0.5")
	if !removed || len(list) != 1 || list[0].IP != "10.0.0.2" {
		t.Fatalf("remove failed: removed=%v list=%+v", removed, list)
	}
}

func TestStage2_ZeroLockoutGuardsAndDemotionSteps(t *testing.T) {
	opts := APDemotionOptions{DisableDHCP: true, StopPortal: true, CleanFirewall: true, ConfirmZeroLockin: true}

	// 1. Local portal router MUST be blocked by Zero-Lockout guard
	localVF := &NodeProfile{IP: "10.0.0.1", IsLocal: true, Reachable: true, HasSendcmd: true}
	pLocal := evaluatePureAPDemotionPreFlight(localVF, "10.0.0.1", "http://10.0.0.2:9090", 4, false, opts)
	if pLocal.Allowed || len(pLocal.Blockers) == 0 {
		t.Fatalf("Zero-Lockout MUST block demoting active local portal: %+v", pLocal)
	}

	// 2. Stopping active Vault when local Portal is Tier 4 with no local USB MUST be blocked
	weVault := &NodeProfile{IP: "10.0.0.2", IsLocal: false, Reachable: true, EUID: 0, HasSendcmd: true}
	optsStopVault := opts
	optsStopVault.StopVault = true
	pVaultBlock := evaluatePureAPDemotionPreFlight(weVault, "10.0.0.1", "http://10.0.0.2:9090", 4, false, optsStopVault)
	if pVaultBlock.Allowed {
		t.Fatalf("Zero-Lockout MUST block stopping active Vault for Tier-4 local portal without USB: %+v", pVaultBlock)
	}

	// 3. Remote secondary ZTE router -> ALLOWED with zte-sendcmd adapter
	zteAP := &NodeProfile{IP: "10.0.0.3", IsLocal: false, Reachable: true, EUID: 0, HasSendcmd: true}
	pZTE := evaluatePureAPDemotionPreFlight(zteAP, "10.0.0.1", "http://10.0.0.2:9090", 4, false, opts)
	if !pZTE.Allowed || pZTE.Adapter != "zte-sendcmd" {
		t.Fatalf("expected allowed zte-sendcmd demotion plan, got: %+v", pZTE)
	}

	stepsZTE := buildPureAPDemotionSteps(zteAP, opts)
	hasDHCP4Set := false
	hasDBSave := false
	for i, st := range stepsZTE {
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 {
			t.Fatalf("ZTE demotion step %d (%s) too long (%d bytes): %s", i, st.Section, len(wire), wire)
		}
		if strings.Contains(wire, "/dev/null") {
			t.Fatalf("ZTE demotion step %d (%s) must not use /dev/null", i, st.Section)
		}
		if strings.Contains(st.Cmd, "sendcmd 1 DB set DHCP4sServer 0 Enable 0") {
			hasDHCP4Set = true
		}
		if strings.Contains(st.Cmd, "sendcmd 1 DB save") {
			hasDBSave = true
		}
	}
	if !hasDHCP4Set || !hasDBSave {
		t.Fatalf("ZTE demotion steps missing DHCP4sServer disable or DB save")
	}

	// 4. OpenWrt adapter check
	owrtAP := &NodeProfile{IP: "10.0.0.5", IsLocal: false, Reachable: true, EUID: 0, HasUCI: true}
	stepsOW := buildPureAPDemotionSteps(owrtAP, opts)
	hasUCI := false
	for i, st := range stepsOW {
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 || strings.Contains(wire, "/dev/null") {
			t.Fatalf("OpenWrt step %d failed safety constraint: len=%d", i, len(wire))
		}
		if strings.Contains(st.Cmd, "uci set dhcp.lan.ignore=1") {
			hasUCI = true
		}
	}
	if !hasUCI {
		t.Fatal("OpenWrt demotion steps missing uci dhcp.lan.ignore=1")
	}
}

func TestStage2_ParseAPDemotionVerifyResult(t *testing.T) {
	zteAP := &NodeProfile{IP: "10.0.0.3", Reachable: true, HasSendcmd: true}
	opts := APDemotionOptions{DisableDHCP: true, StopPortal: true, CleanFirewall: true}

	cleanOut := topologyProbeBegin + "\n" +
		"===SEC:V_PS===\n\n" +
		"===SEC:V_IPT===\n\n" +
		"===SEC:V_DHCP===\nZTE_D4: <DM defval=\"1\" name=\"Enable\" val=\"0\"/>\n" +
		topologyProbeEnd
	vOK := parseAPDemotionVerifyResult(cleanOut, zteAP, opts)
	if !vOK.VerifiedClean || !vOK.PortalStopped || !vOK.FirewallClean || !vOK.DHCPDisabled {
		t.Fatalf("expected clean verification, got: %+v", vOK)
	}

	dirtyOut := topologyProbeBegin + "\n" +
		"===SEC:V_PS===\n1234 root /var/apps/docara_portal\n" +
		"===SEC:V_IPT===\nDOCARA_NAT\nDOCARA_FWD\n" +
		"===SEC:V_DHCP===\nZTE_D4: <DM defval=\"1\" name=\"Enable\" val=\"1\"/>\n" +
		topologyProbeEnd
	vFail := parseAPDemotionVerifyResult(dirtyOut, zteAP, opts)
	if vFail.VerifiedClean || vFail.PortalStopped || vFail.FirewallClean || vFail.DHCPDisabled || len(vFail.RemainingChains) != 2 {
		t.Fatalf("expected dirty verification failure with 2 remaining chains, got: %+v", vFail)
	}
}
