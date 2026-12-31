package main

import (
	"strings"
	"testing"
)

func TestLiveWiFi_WE24G_SSIDChangeRequiresPassCache(t *testing.T) {
	states := map[int]weLiveRowState{
		0: {Row: 0, IfName: "wlan0", IsUp: true, LiveESSID: "DOCARA"},
	}
	changes := []wifiDBChange{
		{Table: "WLANCfg", Row: 0, Key: "Enable", Val: "1"},
		{Table: "WLANCfg", Row: 0, Key: "ESSIDHideEnable", Val: "1"},
		{Table: "WLANCfg", Row: 0, Key: "ESSID", Val: "DOCARA_NEW"},
	}

	planNoPass := buildWELiveWiFiPlan(changes, states, nil)
	if !planNoPass.NeedsPassCache {
		t.Fatalf("expected NeedsPassCache=true on 2.4GHz SSID change without password")
	}
	if planNoPass.PendingRows[0] != "DOCARA_NEW" {
		t.Fatalf("expected row 0 pending DOCARA_NEW, got %v", planNoPass.PendingRows)
	}
	joinedNoPass := strings.Join(planNoPass.Cmds, " ; ")
	if strings.Contains(joinedNoPass, "set 'SSID=") {
		t.Fatalf("2.4GHz plan without pass must not set SSID live: %s", joinedNoPass)
	}
	if !strings.Contains(joinedNoPass, "HideSSID=1") {
		t.Fatalf("expected safe HideSSID=1 to still apply: %s", joinedNoPass)
	}

	planWithPass := buildWELiveWiFiPlan(changes, states, map[int]string{0: "Secret1234"})
	if planWithPass.NeedsPassCache || len(planWithPass.PendingRows) != 0 || !planWithPass.AppliedRows[0] {
		t.Fatalf("expected clean live apply with cached pass, got %+v", planWithPass)
	}
	joinedWithPass := strings.Join(planWithPass.Cmds, " ; ")
	if !strings.Contains(joinedWithPass, "WPAPSK=Secret1234") || !strings.Contains(joinedWithPass, "SSID=DOCARA_NEW") {
		t.Fatalf("expected SSID and WPAPSK commands, got: %s", joinedWithPass)
	}
}

func TestLiveWiFi_WE24G_FlagsOnlyDoesNotRequirePass(t *testing.T) {
	states := map[int]weLiveRowState{
		0: {Row: 0, IfName: "wlan0", IsUp: true, LiveESSID: "DOCARA"},
	}
	changes := []wifiDBChange{
		{Table: "WLANCfg", Row: 0, Key: "Enable", Val: "1"},
		{Table: "WLANCfg", Row: 0, Key: "ESSIDHideEnable", Val: "1"},
		{Table: "WLANCfg", Row: 0, Key: "ESSID", Val: "DOCARA"},
	}
	plan := buildWELiveWiFiPlan(changes, states, nil)
	if plan.NeedsPassCache || len(plan.PendingRows) != 0 || !plan.AppliedRows[0] {
		t.Fatalf("unchanged SSID on 2.4GHz should apply flags without password: %+v", plan)
	}
	if strings.Contains(strings.Join(plan.Cmds, " ; "), "set 'SSID=") {
		t.Fatalf("should not resend unchanged SSID: %v", plan.Cmds)
	}
}

func TestLiveWiFi_WE5G_SSIDChangeAutoPMKAndDownGuard(t *testing.T) {
	states := map[int]weLiveRowState{
		4: {Row: 4, IfName: "wlan5", IsUp: true, LiveESSID: "DOCARA"},
		7: {Row: 7, IfName: "wlan8", IsUp: false, LiveESSID: ""},
	}
	plan5G := buildWELiveWiFiPlan([]wifiDBChange{
		{Table: "WLANCfg", Row: 4, Key: "Enable", Val: "1"},
		{Table: "WLANCfg", Row: 4, Key: "ESSID", Val: "DOCARA_5G_NEW"},
	}, states, nil)
	if plan5G.NeedsPassCache || len(plan5G.PendingRows) != 0 || !plan5G.AppliedRows[4] {
		t.Fatalf("expected 5GHz live SSID change to succeed without pass cache: %+v", plan5G)
	}
	if !strings.Contains(strings.Join(plan5G.Cmds, " ; "), "iwpriv wlan5 set 'SSID=DOCARA_5G_NEW'") {
		t.Fatalf("unexpected 5GHz commands: %v", plan5G.Cmds)
	}

	planDownNoPass := buildWELiveWiFiPlan([]wifiDBChange{
		{Table: "WLANCfg", Row: 7, Key: "Enable", Val: "1"},
		{Table: "WLANCfg", Row: 7, Key: "ESSID", Val: "GUEST_5G"},
	}, states, nil)
	if !planDownNoPass.SkippedOpen || len(planDownNoPass.Cmds) != 0 || planDownNoPass.PendingRows[7] != "GUEST_5G" {
		t.Fatalf("DOWN interface without pass must not be brought up: %+v", planDownNoPass)
	}

	planDownWithPass := buildWELiveWiFiPlan([]wifiDBChange{
		{Table: "WLANCfg", Row: 7, Key: "Enable", Val: "1"},
		{Table: "WLANCfg", Row: 7, Key: "ESSID", Val: "GUEST_5G"},
		{Table: "WLANPSK", Row: 7, Key: "KeyPassphrase", Val: "GuestPass123"},
	}, states, nil)
	if planDownWithPass.SkippedOpen || !planDownWithPass.AppliedRows[7] {
		t.Fatalf("DOWN interface with pass should apply live: %+v", planDownWithPass)
	}
	joined := strings.Join(planDownWithPass.Cmds, " ; ")
	if !strings.Contains(joined, "ifconfig wlan8 up") || !strings.Contains(joined, "AuthMode=WPA2PSK") || !strings.Contains(joined, "WPAPSK=GuestPass123") {
		t.Fatalf("missing WPA2PSK/AES bring-up sequence: %s", joined)
	}
}

func TestLiveWiFi_ParseIFConfigUpMapAndVFScript(t *testing.T) {
	raw := "wlan0     Link encap:Ethernet  HWaddr 20:30:40:50:60:CE\n          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n\nwlan3     Link encap:Ethernet  HWaddr 22:30:40:50:60:CE\n          BROADCAST MULTICAST  MTU:1500  Metric:1\n"
	m := parseIFConfigUpMap(raw)
	if !m["wlan0"] || m["wlan3"] {
		t.Fatalf("unexpected parseIFConfigUpMap result: %v", m)
	}
	applied, failed := parseVFApplyScriptResults("VF_APPLY_OK:0\nVF_APPLY_BUSY:1\n", []int{0, 1})
	if len(applied) != 1 || applied[0] != 0 || len(failed) != 1 || failed[0] != 1 {
		t.Fatalf("unexpected VF script parse: applied=%v failed=%v", applied, failed)
	}
}
func TestLiveWiFi_WEMissingStateFallsBackSafely(t *testing.T) {
	plan := buildWELiveWiFiPlan([]wifiDBChange{
		{Table: "WLANCfg", Row: 0, Key: "Enable", Val: "1"},
		{Table: "WLANCfg", Row: 0, Key: "ESSID", Val: "DOCARA_SAFE"},
	}, nil, map[int]string{0: "Secret1234"})
	if len(plan.Cmds) != 0 || plan.PendingRows[0] != "DOCARA_SAFE" {
		t.Fatalf("missing live state must skip runtime commands safely: %+v", plan)
	}
}

func TestLiveWiFi_WEPSKRowViewNameAlignment(t *testing.T) {
	states := map[int]weLiveRowState{
		0: {Row: 0, PSKRow: 2, HasPSKRow: true, IfName: "wlan0", IsUp: true, LiveESSID: "DOCARA"},
	}
	plan := buildWELiveWiFiPlan([]wifiDBChange{
		{Table: "WLANCfg", Row: 0, Key: "ESSID", Val: "DOCARA_ALIGNED"},
		{Table: "WLANPSK", Row: 2, Key: "KeyPassphrase", Val: "AlignedPass99"},
	}, states, nil)
	if !plan.AppliedRows[0] || len(plan.PendingRows) != 0 {
		t.Fatalf("expected ViewName-aligned PSK row 2 to apply to WLANCfg row 0: %+v", plan)
	}
	joined := strings.Join(plan.Cmds, " && ")
	if !strings.Contains(joined, "WPAPSK=AlignedPass99") || !strings.Contains(joined, "SSID=DOCARA_ALIGNED") {
		t.Fatalf("missing aligned SSID/WPAPSK commands: %s", joined)
	}
}
func TestWlandDiagSSIDInfo_ParseByViewNameNotRowNo(t *testing.T) {
	sample := `<Row No="0"> <DM name="Band" val="2G"/> <DM name="ViewName" val="DEV.WIFI.AP1"/>  <DM name="ESSID" val="DOCARA"/> </Row>
<Row No="4"> <DM name="Band" val="2G"/> <DM name="ViewName" val="DEV.WIFI.RADIO1.BSS1"/>  <DM name="ESSID" val="Netsphere2.4g"/> </Row>
<Row No="5"> <DM name="Band" val="5G"/> <DM name="ViewName" val="DEV.WIFI.AP5"/>  <DM name="ESSID" val="DOCARA 5G"/> </Row>
<Row No="6"> <DM name="Band" val="5G"/> <DM name="ViewName" val="DEV.WIFI.AP6"/>  <DM name="ESSID" val="******"/> </Row>`
	m := parseWlandDiagSSIDInfo(sample)
	if m["DEV.WIFI.AP1"] != "DOCARA" {
		t.Fatalf("expected DEV.WIFI.AP1=DOCARA, got %q", m["DEV.WIFI.AP1"])
	}
	if m["DEV.WIFI.AP5"] != "DOCARA 5G" {
		t.Fatalf("expected DEV.WIFI.AP5='DOCARA 5G', got %q", m["DEV.WIFI.AP5"])
	}
	if _, masked := m["DEV.WIFI.AP6"]; masked {
		t.Fatalf("masked ESSID must be ignored")
	}
}

func TestWESSIDAutoSync_DetectsDriftAndRespectsGuards(t *testing.T) {
	cands := []weSSIDDriftCandidate{
		{Row: 0, ViewName: "DEV.WIFI.AP1", IfName: "wlan0", Enable: true, DBESSID: "DOCARA", LiveESSID: "DOCARA"},
		{Row: 4, ViewName: "DEV.WIFI.AP5", IfName: "wlan5", Enable: true, DBESSID: "DOCARA", LiveESSID: "DOCARA6"},
		{Row: 5, ViewName: "DEV.WIFI.AP6", IfName: "wlan6", Enable: false, DBESSID: "SSID6", LiveESSID: "OLD6"},
		{Row: 1, ViewName: "DEV.WIFI.AP2", IfName: "wlan1", Enable: true, DBESSID: "NEW2", LiveESSID: "OLD2", HasPending: true},
	}
	ch := buildWESSIDAutoSyncChanges(cands)
	if len(ch) != 1 || ch[0].Row != 4 || ch[0].Val != "DOCARA" || ch[0].Key != "ESSID" {
		t.Fatalf("expected only Row 4 -> DOCARA drift sync, got %+v", ch)
	}
}
func TestLiveWiFi_VFMultiAPReloadScript(t *testing.T) {
	if !vfNeedsMultiAPReloadVault([]wifiDBChange{{Table: "MultiAPMaster", Row: 0, Key: "EnBandSteer", Val: "0"}}) {
		t.Fatalf("expected MultiAPMaster to trigger reloadcfg")
	}
	sc := buildVFApplyScript([]int{0, 1}, true)
	if !strings.Contains(sc, "sendcmd multiapd.map.master reloadcfg") || strings.Contains(sc, "/dev/null") {
		t.Fatalf("unexpected VF apply script: %s", sc)
	}
	scOnlyMap := buildVFApplyScript(nil, true)
	if !strings.Contains(scOnlyMap, "VF_MAP_OK") || strings.Contains(scOnlyMap, "wlansetall") {
		t.Fatalf("standalone reloadcfg script should not reset cards: %s", scOnlyMap)
	}
}
