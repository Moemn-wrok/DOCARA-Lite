package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBugB_ResolveESSID_DBFirstAndMaskedFallback(t *testing.T) {
	cases := []struct {
		name string
		db   string
		iw   string
		want string
	}{
		{"db overrides stale iwconfig", "NewWiFi", "OldWiFi", "NewWiFi"},
		{"masked db falls back to iwconfig", "***", "LiveWiFi", "LiveWiFi"},
		{"empty db falls back to iwconfig", "", "LiveWiFi", "LiveWiFi"},
		{"both empty", "", "", ""},
		{"trimmed db wins", "  NewWiFi  ", "OldWiFi", "NewWiFi"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveESSID(tc.db, tc.iw); got != tc.want {
				t.Fatalf("resolveESSID(%q, %q) = %q, want %q", tc.db, tc.iw, got, tc.want)
			}
		})
	}
}

func TestBugB_ComputeSSIDMismatch(t *testing.T) {
	live, pending := computeSSIDMismatch("NewWiFi", "OldWiFi", "NewWiFi")
	if !pending || live != "OldWiFi" {
		t.Fatalf("expected pending_reboot=true live=OldWiFi, got pending=%v live=%q", pending, live)
	}
	live, pending = computeSSIDMismatch("SameWiFi", "SameWiFi", "SameWiFi")
	if pending || live != "SameWiFi" {
		t.Fatalf("expected pending_reboot=false, got pending=%v live=%q", pending, live)
	}
	_, pending = computeSSIDMismatch("****", "OldWiFi", "OldWiFi")
	if pending {
		t.Fatalf("masked DB ESSID must not report pending_reboot")
	}
}

func TestBugB_RemoteWEEmptySSIDsClearsCacheWhenOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":       true,
			"clients":  []WiFiClientSnap{},
			"ssids":    []string{},
			"ssids_ok": true,
		})
	}))
	defer srv.Close()

	p := &Portal{
		vaultURL:    srv.URL,
		vaultClient: srv.Client(),
		probeClient: srv.Client(),
		weSSIDNames: []string{"2.4GHz: OldWE"},
	}
	_, ssids, ok := p.readRemoteWEWiFiClients()
	if !ok {
		t.Fatalf("expected ssidsOK=true")
	}
	if len(ssids) != 0 {
		t.Fatalf("expected empty SSID slice, got %v", ssids)
	}
	p.refreshSSIDsCache("we")
	if len(p.weSSIDNames) != 0 {
		t.Fatalf("expected cached weSSIDNames to be cleared, got %v", p.weSSIDNames)
	}
}

func TestF24_PickBetterWiFiClientIgnoresZeroRSSI(t *testing.T) {
	valid := WiFiClientSnap{MAC: "AA:BB:CC:DD:EE:01", RSSI: -58}
	unknown := WiFiClientSnap{MAC: "AA:BB:CC:DD:EE:01", RSSI: 0}

	if pickBetterWiFiClient(valid, unknown, true) {
		t.Fatalf("unknown RSSI (0) must not overwrite valid RSSI (-58)")
	}
	if !pickBetterWiFiClient(unknown, valid, true) {
		t.Fatalf("valid RSSI (-58) must overwrite unknown RSSI (0)")
	}
	stronger := WiFiClientSnap{MAC: "AA:BB:CC:DD:EE:01", RSSI: -45}
	if !pickBetterWiFiClient(valid, stronger, true) {
		t.Fatalf("stronger RSSI (-45) must overwrite weaker (-58)")
	}
	if !pickBetterWiFiClient(WiFiClientSnap{}, unknown, false) {
		t.Fatalf("first entry must always be accepted")
	}
}
