package main

import "testing"

func TestVFWAN_ServListBitmask(t *testing.T) {
	// 11 = INTERNET(1) + TR069(2) + IPTV(8)
	f := decodeVFServList(11)
	if !f.Internet || !f.TR069 || f.VoIP || !f.IPTV {
		t.Fatalf("decode(11) mismatch: %+v", f)
	}
	// Disabling TR069 on Ahmed (11 -> 9 = INTERNET + IPTV)
	f.TR069 = false
	if got := encodeVFServList(f); got != 9 {
		t.Fatalf("encode without TR069 = %d, want 9", got)
	}
	// INTERNET only = 1
	if got := encodeVFServList(vfServListFlags{Internet: true}); got != 1 {
		t.Fatalf("encode INTERNET only = %d, want 1", got)
	}
}

func TestVFWAN_ParsePPPMgrShowAll(t *testing.T) {
	sample := `ppp list count = 1.
********************************
ifId                = DEV.PPP.IF1
ipIfId              = DEV.IP.IF3
LinkType            = LT_EoA
IPv4ConnStatus      = Connected
PPPIF   Status           = IF_UP
        RealIFName       = ppp0
LCP     Status           = STATUS_UP
        AuthType         = AUTO
        ConsultMTU       = 1492
IPCP    Status           = STATUS_UP
        LocalIPAddr      = 100.72.9.79
        RemoteIPAddr     = 100.71.0.1
        DNS1             = 163.121.128.134
        DNS2             = 163.121.128.135
IPv6CP  Status           = STATUS_DOWN
        LLAAddr          = ::
        RemoteIPAddr     = ::
********************************`
	m := parseVFPPPMgrShowAll(sample)
	info, ok := m["DEV.PPP.IF1"]
	if !ok {
		t.Fatalf("DEV.PPP.IF1 missing from parsed map: %+v", m)
	}
	if info.V4Status != "Connected" || info.LocalIP != "100.72.9.79" || info.RemoteIP != "100.71.0.1" || info.RealIFName != "ppp0" || info.DNS1 != "163.121.128.134" {
		t.Fatalf("unexpected parsed ppp_mgr info: %+v", info)
	}
}

func TestVFWAN_ValidationAcceptsAnyISPUsername(t *testing.T) {
	if err := validateVFWANUpdate("Ahmed", "ipv4", 1492, 9, false, 0, 0, "78269344@tedata.net.eg", "MyPass#1"); err != nil {
		t.Fatalf("valid WE/TEData username should pass without Vodafone restriction: %v", err)
	}
	if err := validateVFWANUpdate("Ahmed", "ipv4", 1492, 0, false, 0, 0, "", ""); err == nil {
		t.Fatalf("expected error for empty Service List (0)")
	}
	if err := validateVFWANUpdate("Ahmed", "ipv4", 1492, 1, true, 5000, 0, "", ""); err == nil {
		t.Fatalf("expected error for out-of-range VLAN ID 5000")
	}
	if vpi, vci, ok := parseVPIVCISafe("0/35"); !ok || vpi != 0 || vci != 35 {
		t.Fatalf("expected 0/35 valid, got %d/%d ok=%v", vpi, vci, ok)
	}
	if _, _, ok := parseVPIVCISafe("0/10"); ok {
		t.Fatalf("expected VCI 10 rejected")
	}
}
