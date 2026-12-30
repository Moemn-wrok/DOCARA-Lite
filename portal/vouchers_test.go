package main

import (
	"fmt"
	"testing"
)

func TestVouchers_Generate1000UniqueNoCollision(t *testing.T) {
	existing := map[string]bool{"ahmed": true, "v-123456": true}
	autoDel := true
	startFirst := true
	spec := VoucherGenerateSpec{
		Count:             1000,
		Batch:             "1GB-Day",
		Prefix:            "V-",
		CodeLen:           6,
		Charset:           "alnum_upper",
		PassMode:          "none",
		QuotaValue:        500,
		QuotaUnit:         "mb",
		DurationDays:      1,
		DurationHours:     2,
		DurationMinutes:   30,
		StartOnFirstLogin: &startFirst,
		DownMbps:          5,
		UpMbps:            2,
		SharedUsers:       1,
		AutoDelete:        &autoDel,
	}
	list, err := buildVoucherBatch(spec, existing, 1760000000)
	if err != nil {
		t.Fatalf("buildVoucherBatch failed: %v", err)
	}
	if len(list) != 1000 {
		t.Fatalf("expected 1000 vouchers, got %d", len(list))
	}
	seen := make(map[string]bool, 1000)
	wantQuota := uint64(500 * 1000 * 1000)
	wantDur := int64(86400 + 2*3600 + 30*60)
	for _, v := range list {
		if seen[v.Code] {
			t.Fatalf("duplicate code generated: %s", v.Code)
		}
		seen[v.Code] = true
		if v.QuotaBytes != wantQuota {
			t.Fatalf("quota mismatch: got %d want %d", v.QuotaBytes, wantQuota)
		}
		if v.DurationSec != wantDur {
			t.Fatalf("duration mismatch: got %d want %d", v.DurationSec, wantDur)
		}
		if v.ExpiresAt != 0 || !v.StartOnFirstLogin {
			t.Fatalf("start_on_first_login voucher must not pre-activate: %+v", v)
		}
		if !voucherPasswordMatches(v, "") || !voucherPasswordMatches(v, v.Code) {
			t.Fatalf("code-only voucher should accept empty or matching code")
		}
	}
}

func TestVouchers_TimeOnlyAndPasswordModes(t *testing.T) {
	startFirst := false
	spec := VoucherGenerateSpec{
		Count:             5,
		Batch:             "30Min-Open",
		CodeLen:           6,
		Charset:           "digits",
		PassMode:          "random",
		PassLen:           4,
		QuotaUnit:         "unlimited",
		DurationMinutes:   30,
		StartOnFirstLogin: &startFirst,
	}
	now := int64(1760000000)
	list, err := buildVoucherBatch(spec, nil, now)
	if err != nil {
		t.Fatalf("time-only buildVoucherBatch failed: %v", err)
	}
	for _, v := range list {
		if v.QuotaBytes != 0 {
			t.Fatalf("expected unlimited quota (0), got %d", v.QuotaBytes)
		}
		if isVoucherQuotaFinished(v) {
			t.Fatalf("unlimited-data voucher must not be quota-finished")
		}
		if v.ExpiresAt != now+1800 {
			t.Fatalf("immediate expiry mismatch: got %d want %d", v.ExpiresAt, now+1800)
		}
		if isVoucherExpiredAt(v, now+1799, true) || !isVoucherExpiredAt(v, now+1800, true) {
			t.Fatalf("expiry boundary check failed")
		}
		if len(v.Password) != 4 || !voucherPasswordMatches(v, v.Password) || voucherPasswordMatches(v, "wrong") {
			t.Fatalf("random password validation failed: %+v", v)
		}
	}
}

func TestEventLog_ClampAndCompactRAM(t *testing.T) {
	if clampEventLogMaxRAM(0) != 400 || clampEventLogMaxRAM(5) != 10 || clampEventLogMaxRAM(9999) != 2000 || clampEventLogMaxRAM(150) != 150 {
		t.Fatalf("clampEventLogMaxRAM bounds failed")
	}
	evs := make([]EventEntry, 350)
	for i := range evs {
		evs[i] = EventEntry{ID: int64(i + 1), Message: fmt.Sprintf("ev-%d", i+1)}
	}
	trimmed := trimEventEntriesCompact(evs, 100)
	if len(trimmed) != 100 || cap(trimmed) != 100 {
		t.Fatalf("expected len=100 cap=100, got len=%d cap=%d", len(trimmed), cap(trimmed))
	}
	if trimmed[0].ID != 251 || trimmed[99].ID != 350 {
		t.Fatalf("expected newest 100 events (251..350), got %d..%d", trimmed[0].ID, trimmed[99].ID)
	}
}

func TestWiFi5G_ReconcileESSIDWebUISync(t *testing.T) {
	now := int64(1760000100)

	// 1. WebUI changed 5G SSID externally while DB still has old value (no pending reboot entry) -> live wins!
	e, live, pend, clr := reconcileESSIDPure("Portal5G", "WebUI5G", "", "", 0, false, now)
	if e != "WebUI5G" || live != "WebUI5G" || pend || clr {
		t.Fatalf("case1 failed: got (%q,%q,%v,%v)", e, live, pend, clr)
	}

	// 2. Genuine pending-reboot from Portal (hasEntry && entry.ESSID == DB) -> DB wins + pending=true
	e, live, pend, clr = reconcileESSIDPure("Portal5G", "Old5G", "Portal5G", "Old5G", now-5, true, now)
	if e != "Portal5G" || live != "Old5G" || !pend || clr {
		t.Fatalf("case2 failed: got (%q,%q,%v,%v)", e, live, pend, clr)
	}

	// 3. DB masked, Portal had stale pending entry with empty LiveAtApply, 20s passed -> live wins & clears cache
	e, live, pend, clr = reconcileESSIDPure("****", "WebUI5G", "Portal5G", "", now-20, true, now)
	if e != "WebUI5G" || live != "WebUI5G" || pend || !clr {
		t.Fatalf("case3 failed: got (%q,%q,%v,%v)", e, live, pend, clr)
	}

	// 4. DB masked, Portal changed Old5G->Portal5G then WebUI changed to Other5G -> live wins & clears cache
	e, live, pend, clr = reconcileESSIDPure("****", "Other5G", "Portal5G", "Old5G", now-5, true, now)
	if e != "Other5G" || live != "Other5G" || pend || !clr {
		t.Fatalf("case4 failed: got (%q,%q,%v,%v)", e, live, pend, clr)
	}

	// 5. MT7916 .dat parser extracts 5G SSID1 cleanly
	m := parseMT7916DatSSIDs("Channel=36\nSSID1=DOCARA_5G_LIVE\nSSID2=Guest5G\n", true)
	if m["wlan5g0"] != "DOCARA_5G_LIVE" || m["wlan5g1"] != "Guest5G" {
		t.Fatalf("parseMT7916DatSSIDs failed: %+v", m)
	}
}
func TestVouchers_NoFalseVPNOnTrailing2(t *testing.T) {
	normalVoucher := UserConfig{Username: "685012", VPNLock: false}
	if isAccountPS("685012", normalVoucher, true) {
		t.Fatalf("normal voucher ending in '2' must NOT be marked as PS/VPN")
	}
	vpnVoucher := UserConfig{Username: "685012", VPNLock: true}
	if !isAccountPS("685012", vpnVoucher, true) {
		t.Fatalf("VPN-locked voucher must be marked as PS/VPN")
	}
	userWith2NoVPN := UserConfig{Username: "ahmed2", VPNLock: false}
	if isAccountPS("ahmed2", userWith2NoVPN, false) || isPSUser("ahmed2", userWith2NoVPN) {
		t.Fatalf("regular user ending in '2' without VPNLock must NOT be marked as PS/VPN")
	}
	userNo2WithVPN := UserConfig{Username: "ahmed", VPNLock: true}
	if !isAccountPS("ahmed", userNo2WithVPN, false) || !isPSUser("ahmed", userNo2WithVPN) {
		t.Fatalf("regular user with VPNLock enabled must ALWAYS be marked as PS/VPN regardless of username")
	}
	if q, err := computeVoucherQuotaBytes(100, "mb"); err != nil || q != 100000000 {
		t.Fatalf("100 MB must equal 100,000,000 B (WE decimal standard), got (%d, %v)", q, err)
	}
	if q, err := computeVoucherQuotaBytes(1, "gb"); err != nil || q != 1000000000 {
		t.Fatalf("1 GB must equal 1,000,000,000 B (WE decimal standard), got (%d, %v)", q, err)
	}
}

func TestBlockedMACs_Helpers(t *testing.T) {
	list := []string{"AA:BB:CC:DD:EE:01", "11:22:33:44:55:66"}
	if !containsMACInList(list, "aa:bb:cc:dd:ee:01") {
		t.Fatalf("case-insensitive MAC match failed")
	}
	after := removeMACFromList(list, "aa:bb:cc:dd:ee:01")
	if len(after) != 1 || containsMACInList(after, "AA:BB:CC:DD:EE:01") {
		t.Fatalf("removeMACFromList failed: %+v", after)
	}
}
