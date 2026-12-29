package main

import (
	"testing"
	"time"
)

func TestLiveWiFi_VFAffectedCardsMapping(t *testing.T) {
	cases := []struct {
		name    string
		changes []wifiDBChange
		want    []int
	}{
		{"2.4GHz SSID", []wifiDBChange{{Table: "WLANCfg", Row: 0, Key: "ESSID", Val: "A"}}, []int{0}},
		{"5GHz SSID", []wifiDBChange{{Table: "WLANCfg", Row: 7, Key: "ESSID", Val: "B"}}, []int{1}},
		{"5GHz PSK", []wifiDBChange{{Table: "WLANPSK", Row: 4, Key: "KeyPassphrase", Val: "12345678"}}, []int{1}},
		{"2.4GHz Radio", []wifiDBChange{{Table: "WLANBase", Row: 0, Key: "Channel", Val: "6"}}, []int{0}},
		{"DualBandSync", []wifiDBChange{{Table: "WLANSetting", Row: 0, Key: "DualBandSync", Val: "1"}}, []int{0, 1}},
		{"Non-WiFi Table", []wifiDBChange{{Table: "PPPIF", Row: 0, Key: "Username", Val: "u"}}, nil},
	}
	for _, tc := range cases {
		got := vfAffectedCards(tc.changes)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
			}
		}
	}
}

func TestLiveWiFi_VFApplyCardsLiveIdlePolling(t *testing.T) {
	statusCalls := 0
	var setAllCards []string
	execFn := func(bin string, args ...string) (string, error) {
		if len(args) >= 3 && args[2] == "status" {
			statusCalls++
			if statusCalls == 1 || statusCalls >= 4 {
				return "g_bConfigPidIdle = 1\nbCardIn = 1\n", nil
			}
			return "g_bConfigPidIdle = 0\nbCardIn = 1\n", nil
		}
		if len(args) >= 4 && args[2] == "wlansetall" {
			setAllCards = append(setAllCards, args[3])
			return "", nil
		}
		return "", nil
	}
	var sleeps []time.Duration
	sleepFn := func(d time.Duration) { sleeps = append(sleeps, d) }

	applied, failed := vfApplyCardsLive([]int{1}, execFn, sleepFn)
	if len(failed) != 0 || len(applied) != 1 || applied[0] != 1 {
		t.Fatalf("unexpected apply result: applied=%v failed=%v", applied, failed)
	}
	if len(setAllCards) != 1 || setAllCards[0] != "1" {
		t.Fatalf("expected wlansetall 1, got %v", setAllCards)
	}
	if len(sleeps) < 1 || sleeps[0] != 3*time.Second {
		t.Fatalf("expected initial 3s grace sleep, got %v", sleeps)
	}
}
func TestLiveWiFi_VFMultiAPReloadAndBandSteering(t *testing.T) {
	if !vfNeedsMultiAPReload([]wifiDBChange{{Table: "MultiAPMaster", Row: 0, Key: "EnBandSteer", Val: "0"}}) {
		t.Fatalf("MultiAPMaster must require multiapd reloadcfg")
	}
	if !vfNeedsMultiAPReload([]wifiDBChange{{Table: "WLANSetting", Row: 0, Key: "DualBandSync", Val: "0"}}) {
		t.Fatalf("WLANSetting must require multiapd reloadcfg")
	}
	if vfNeedsMultiAPReload([]wifiDBChange{{Table: "PPPIF", Row: 0, Key: "Username", Val: "u"}}) {
		t.Fatalf("PPPIF must not trigger multiapd reloadcfg")
	}

	reloaded := false
	execFn := func(bin string, args ...string) (string, error) {
		if bin == "sendcmd" && len(args) == 2 && args[0] == "multiapd.map.master" && args[1] == "reloadcfg" {
			reloaded = true
			return "reload map db ok!\n", nil
		}
		return "", nil
	}
	ok, applied, failed := vfApplyBatchLiveLocal([]wifiDBChange{{Table: "MultiAPMaster", Row: 0, Key: "EnBandSteer", Val: "0"}}, execFn)
	if !ok || !reloaded || len(applied) != 0 || len(failed) != 0 {
		t.Fatalf("standalone MultiAPMaster reload failed: ok=%v reloaded=%v applied=%v failed=%v", ok, reloaded, applied, failed)
	}
}

func TestLiveWiFi_VFWlandDiagParseAndAutoSync(t *testing.T) {
	sample := `<Row No="0"> <DM name="Band" val="2G"/> <DM name="ViewName" val="DEV.WIFI.AP1"/>  <DM name="ESSID" val="DOCARA"/> </Row>
<Row No="5"> <DM name="Band" val="5G"/> <DM name="ViewName" val="DEV.WIFI.AP5"/>  <DM name="ESSID" val="DOCARA_5G"/> </Row>
<Row No="6"> <DM name="Band" val="5G"/> <DM name="ViewName" val="DEV.WIFI.AP6"/>  <DM name="ESSID" val="***"/> </Row>`
	m := parseWlandDiagSSIDInfoVF(sample)
	if m["DEV.WIFI.AP1"] != "DOCARA" || m["DEV.WIFI.AP5"] != "DOCARA_5G" {
		t.Fatalf("unexpected parsed map: %+v", m)
	}
	if _, ok := m["DEV.WIFI.AP6"]; ok {
		t.Fatalf("masked SSID must be ignored")
	}

	cards := buildVFSSIDAutoSyncCards([]vfSSIDDriftCandidate{
		{Row: 0, ViewName: "DEV.WIFI.AP1", IfName: "wlan0", Enable: true, DBESSID: "DOCARA", LiveESSID: "DOCARA"},
		{Row: 4, ViewName: "DEV.WIFI.AP5", IfName: "wlan5g0", Enable: true, DBESSID: "DOCARA_5G", LiveESSID: "DOCARA"},
		{Row: 5, ViewName: "DEV.WIFI.AP6", IfName: "wlan5g1", Enable: false, DBESSID: "SSID6", LiveESSID: "OLD6"},
		{Row: 1, ViewName: "DEV.WIFI.AP2", IfName: "wlan1", Enable: true, DBESSID: "NEW2", LiveESSID: "OLD2", HasPending: true},
	})
	if len(cards) != 1 || cards[0] != 1 {
		t.Fatalf("expected only card 1 (5GHz) drift sync, got %v", cards)
	}
}
