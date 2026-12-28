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
