// DOCARA-Lite — Adaptive Multi-Router Engine Unit Tests
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)

package main

import (
	"strings"
	"testing"
)

func TestAdaptive_ParseProcNetRouteDefault(t *testing.T) {
	// Broadcom H188A with ppp0.1 default route (explicit \t escapes, immune to paste stripping)
	rawH188A := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"br0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"ppp0.1\t00000000\t01020304\t0003\t0\t0\t10\t00000000\t0\t0\t0\n" +
		"eth0.2\t00000000\t05060708\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"
	if got := parseProcNetRouteDefault(rawH188A); got != "ppp0.1" {
		t.Fatalf("expected ppp0.1 (lowest metric), got %q", got)
	}

	// Vodafone H1601P V9 with ppp0 default route (no gateway flag on point-to-point)
	rawVF := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"br0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	if got := parseProcNetRouteDefault(rawVF); got != "ppp0" {
		t.Fatalf("expected ppp0, got %q", got)
	}

	// Fallback from /proc/net/dev when PPPoE reconnecting
	procDev := "Inter-|   Receive\n" +
		"  lo: 100 1\n" +
		"  br0: 200 2\n" +
		"  wlan0: 300 3\n" +
		"  wl0: 400 4\n" +
		"  ptm0.1: 500 5\n" +
		"  ppp0.1: 600 6\n"
	if got := parseProcNetDevWANFallback(procDev, "br0"); got != "ppp0.1" {
		t.Fatalf("expected ppp0.1 fallback, got %q", got)
	}
}
func TestAdaptive_VendorAndOffloadPlans(t *testing.T) {
	// 1. Vodafone H1601P V9 (ZXIC) -> MUST only touch /proc/zte/sys/ffe/*
	zxicPaths := map[string]bool{
		"/proc/zte/sys/ffe/ffeinfo": true,
		"/proc/zte/sys/ffe/cmd":     true,
	}
	zxicBins := map[string]bool{"sendcmd": true, "wlandiagcli": true}
	if v := detectSoCVendorPure("Hardware : ZX279128S", zxicPaths, zxicBins); v != "ZXIC" {
		t.Fatalf("expected ZXIC, got %s", v)
	}
	zSteps, zHandlers := buildOffloadPlan(zxicPaths, zxicBins)
	if len(zHandlers) != 1 || zHandlers[0] != "zte_ffe" || len(zSteps) != 13 {
		t.Fatalf("unexpected ZXIC offload plan: handlers=%v steps=%d", zHandlers, len(zSteps))
	}
	if zSteps[1].Content != "ffe 0\n" || zSteps[12].Content != "del all\n" || !zSteps[12].BootOnly {
		t.Fatalf("unexpected ZXIC FFE steps: [1]=%+v [12]=%+v", zSteps[1], zSteps[12])
	}

	// 2. ZTE H188A (Broadcom BCM63138) -> fcctl disable + boot-only flush
	bcmBins := map[string]bool{"fcctl": true, "fc": true, "wl": true, "ethswctl": true}
	if v := detectSoCVendorPure("Hardware : BCM63138", map[string]bool{}, bcmBins); v != "Broadcom" {
		t.Fatalf("expected Broadcom, got %s", v)
	}
	bSteps, bHandlers := buildOffloadPlan(map[string]bool{}, bcmBins)
	if len(bHandlers) != 1 || bHandlers[0] != "broadcom_fc" {
		t.Fatalf("unexpected Broadcom handlers: %v", bHandlers)
	}
	if len(bSteps) != 2 || bSteps[0].BootOnly || !bSteps[1].BootOnly || bSteps[1].Args[0] != "flush" {
		t.Fatalf("Broadcom flush must be BootOnly so 20s watchdog never resets flows: %+v", bSteps)
	}

	// 3. ZTE H168N V3.5 / H3600 (MediaTek/EcoNet)
	mtkPaths := map[string]bool{
		"/proc/tc3162/hwnat_off":                       true,
		"/proc/sys/net/netfilter/nf_conntrack_fastnat": true,
	}
	if v := detectSoCVendorPure("system type : EcoNet EN7516", mtkPaths, map[string]bool{}); v != "MediaTek/EcoNet" {
		t.Fatalf("expected MediaTek/EcoNet, got %s", v)
	}
	_, mHandlers := buildOffloadPlan(mtkPaths, map[string]bool{})
	if len(mHandlers) != 2 || mHandlers[0] != "econet_hwnat" || mHandlers[1] != "fast_nat" {
		t.Fatalf("unexpected MTK handlers: %v", mHandlers)
	}
}

func TestAdaptive_HashlimitAndIPv6AndThermal(t *testing.T) {
	rb, bb := computeHashlimitRate(4.0, "bytes")
	if rb != "500kb/sec" || bb != "250kb" {
		t.Fatalf("unexpected byte-mode hashlimit for 4Mbps: rate=%s burst=%s", rb, bb)
	}
	rp, bp := computeHashlimitRate(2.0, "packets")
	if rp != "200/sec" || bp != "100" {
		t.Fatalf("unexpected packet-mode hashlimit for 2Mbps: rate=%s burst=%s", rp, bp)
	}
	name := makeHashlimitName("dl", "10.0.0.55")
	if name != "dl_0a000037" || len(name) > 15 {
		t.Fatalf("unexpected hashlimit name: %q", name)
	}

	// IPv6 detection: link-local only -> false; global unicast -> true
	v6LocalOnly := `00000000000000000000000000000001 01 80 10 80       lo
fe8000000000000076866ffffe5a95e3 0a 40 20 80      br0`
	if hasGlobalIPv6FromProc(v6LocalOnly) {
		t.Fatalf("link-local IPv6 must not trigger IPv6 guard")
	}
	v6Global := v6LocalOnly + "\n20010db8000000000000000000000001 0b 40 00 80   ppp0.1\n"
	if !hasGlobalIPv6FromProc(v6Global) {
		t.Fatalf("global IPv6 on ppp0.1 must trigger IPv6 guard")
	}

	// Generic thermal sensor parsing
	cases := []struct {
		raw  string
		want int
		ok   bool
	}{
		{"54200\n", 54, true},
		{"61\n", 61, true},
		{"CPU Temperature : 58.6 C\n", 59, true},
		{"Temper Value: 49\n", 49, true},
		{"0\n", 0, false},
		{"999999\n", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseGenericTempValue(tc.raw)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("parseGenericTempValue(%q) = (%d,%v), want (%d,%v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}

	// QoS label formatting
	bcmCaps := PlatformCaps{Vendor: "Broadcom", QoSMode: "go-shaper+udp-hashlimit", OffloadHandlers: []string{"broadcom_fc"}}
	lbl := formatAdaptiveQoSLabel(bcmCaps, 8443)
	if !strings.Contains(lbl, "Go-Shaper+UDP") || !strings.Contains(lbl, "Broadcom") || !strings.Contains(lbl, "broadcom_fc") {
		t.Fatalf("unexpected Broadcom QoS label: %s", lbl)
	}
}

func TestAdaptive_SysfsLinkSpeed(t *testing.T) {
	cases := []struct {
		sp, dp, want string
	}{
		{"1000\n", "full\n", "1000 Mbps Full"},
		{"100", "half", "100 Mbps Half"},
		{"2500", "full", "2.5 Gbps Full"},
		{"10000", "full", "10 Gbps Full"},
		{"-1", "unknown", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		if got := formatSysfsLinkSpeed(tc.sp, tc.dp); got != tc.want {
			t.Fatalf("formatSysfsLinkSpeed(%q,%q) = %q, want %q", tc.sp, tc.dp, got, tc.want)
		}
	}
}
