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

func TestBugB_ReconcileESSID_MaskedPendingAndAutoClear(t *testing.T) {
	entry := PendingSSIDEntry{ESSID: "DOCARA2", LiveAtApply: "DOCARA", UpdatedAt: 1700000000}

	// Masked DB ("***" for VF and "******" for WE) + stale iwconfig -> show cached DOCARA2 + pending_reboot=true
	for _, masked := range []string{"***", "******"} {
		essid, live, pending, clear := reconcileESSID(masked, "DOCARA", entry, true)
		if essid != "DOCARA2" || live != "DOCARA" || !pending || clear {
			t.Fatalf("masked=%q: got essid=%q live=%q pending=%v clear=%v; want DOCARA2/DOCARA/true/false", masked, essid, live, pending, clear)
		}
	}

	// Post-reboot: live iwconfig matches cached DOCARA2 -> auto-clear cache, pending_reboot=false
	essid, live, pending, clear := reconcileESSID("***", "DOCARA2", entry, true)
	if essid != "DOCARA2" || live != "DOCARA2" || pending || !clear {
		t.Fatalf("post-reboot: got essid=%q live=%q pending=%v clear=%v; want DOCARA2/DOCARA2/false/true", essid, live, pending, clear)
	}

	// External change: live iwconfig differs from LiveAtApply -> auto-clear cache, return OTHER, pending_reboot=false
	essid, live, pending, clear = reconcileESSID("******", "OTHER", entry, true)
	if essid != "OTHER" || live != "OTHER" || pending || !clear {
		t.Fatalf("external change: got essid=%q live=%q pending=%v clear=%v; want OTHER/OTHER/false/true", essid, live, pending, clear)
	}

	// Empty live iwconfig (e.g. radio down) -> keep cached ESSID, no false pending_reboot or clear
	essid, live, pending, clear = reconcileESSID("***", "", entry, true)
	if essid != "DOCARA2" || live != "" || pending || clear {
		t.Fatalf("empty live: got essid=%q live=%q pending=%v clear=%v; want DOCARA2/''/false/false", essid, live, pending, clear)
	}

	// Unmasked DB value wins and clears any stale cache entry
	essid, live, pending, clear = reconcileESSID("FromDB", "DOCARA", entry, true)
	if essid != "FromDB" || live != "DOCARA" || !pending || !clear {
		t.Fatalf("unmasked DB: got essid=%q live=%q pending=%v clear=%v; want FromDB/DOCARA/true/true", essid, live, pending, clear)
	}
}

func TestBugB_VFSSIDCacheSyncAndMerge(t *testing.T) {
	store := map[string]PendingSSIDEntry{
		"vf:0": {ESSID: "FROM_VAULT", LiveAtApply: "DOCARA", UpdatedAt: 100},
		"vf:1": {ESSID: "FROM_VAULT_5G", LiveAtApply: "DOCARA_5G", UpdatedAt: 100},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "cache": store})
		case http.MethodPost:
			var req struct {
				Action      string `json:"action"`
				Target      string `json:"target"`
				Row         int    `json:"row"`
				ESSID       string `json:"essid"`
				LiveAtApply string `json:"live_at_apply"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			k := pendingSSIDKey(req.Target, req.Row)
			if req.Action == "delete" {
				delete(store, k)
			} else {
				store[k] = PendingSSIDEntry{ESSID: req.ESSID, LiveAtApply: req.LiveAtApply, UpdatedAt: 200}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true})
		}
	}))
	defer srv.Close()

	p := &Portal{
		vaultURL:    srv.URL,
		vaultClient: srv.Client(),
		probeClient: srv.Client(),
	}

	// Local write before initial Vault load must NOT be clobbered by stale Vault entry for vf:0,
	// while vf:1 is still merged from Vault.
	p.recordVFPendingSSID(0, "DOCARA2", "DOCARA")
	p.ensureVFSSIDCacheLoaded()
	snap := p.snapshotSSIDCache()
	if snap["vf:0"].ESSID != "DOCARA2" || snap["vf:0"].LiveAtApply != "DOCARA" {
		t.Fatalf("vf:0 mismatch after merge: %+v", snap["vf:0"])
	}
	if snap["vf:1"].ESSID != "FROM_VAULT_5G" {
		t.Fatalf("vf:1 missing after merge: %+v", snap["vf:1"])
	}

	// Reverting back to live ESSID clears both local map and Vault store.
	p.recordVFPendingSSID(0, "DOCARA", "DOCARA")
	if _, ok := p.snapshotSSIDCache()["vf:0"]; ok {
		t.Fatalf("expected vf:0 cleared locally on revert to live")
	}
	if _, ok := store["vf:0"]; ok {
		t.Fatalf("expected vf:0 cleared on Vault on revert to live")
	}

	// Explicit delete removes vf:1 from both local map and Vault store.
	p.clearVFPendingSSID(1)
	if len(p.snapshotSSIDCache()) != 0 || len(store) != 0 {
		t.Fatalf("expected caches empty after clear, local=%+v vault=%+v", p.snapshotSSIDCache(), store)
	}
}
