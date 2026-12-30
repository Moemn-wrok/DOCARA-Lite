package main

import "testing"

func TestVaultHW_SwitchBlockAndTempAndMAC(t *testing.T) {
	swRaw := "PORT=0\nport State is:1 !!!\nport Speed is:3 !!!\nport Duplex is:2 !!!\nPORT=2\nport State is:0 !!!\nport Speed is:1 !!!\nport Duplex is:1 !!!\n"
	m := parseVaultSwitchBlock(swRaw)
	if !m[0].LinkUp || m[0].SpeedLabel != "1000 Mbps" || m[0].DuplexLabel != "Full" {
		t.Fatalf("port 0 mismatch: %+v", m[0])
	}
	if m[2].LinkUp || m[2].SpeedLabel != "-" {
		t.Fatalf("port 2 down should clear stale labels: %+v", m[2])
	}
	tc, ok := parseVaultTempSensor("power:on\ntemper value:55\n")
	if !ok || tc != 55 {
		t.Fatalf("WE temp mismatch: %d %v", tc, ok)
	}
	if _, err := validateVaultMAC("B4:72:D4:00:10:CE"); err != nil {
		t.Fatalf("valid WE MAC failed: %v", err)
	}
	if _, err := validateVaultMAC("03:72:D4:00:10:CE"); err == nil {
		t.Fatalf("multicast MAC must be rejected")
	}
}

func TestVaultHW_SequentialPortMACsWE(t *testing.T) {
	m1 := parseVaultSetmacMAC1("      MAC1[ID:   256] is set to b4 72 d4 00 10 ce\n")
	if m1 != "B4:72:D4:00:10:CE" {
		t.Fatalf("parseVaultSetmacMAC1 failed: %q", m1)
	}
	weRes := map[string]bool{"B4:72:D4:00:10:CE": true, "B4:72:D4:00:10:CF": true, "B4:72:D4:00:10:D0": true}
	plan := computeVaultSequentialPortMACs(m1, []string{"eth0", "eth1", "eth2", "eth3"}, weRes, nil)
	if plan["eth0"] != "B4:72:D4:00:10:CE" || plan["eth1"] != "B4:72:D4:00:10:D1" ||
		plan["eth2"] != "B4:72:D4:00:10:D2" || plan["eth3"] != "B4:72:D4:00:10:D3" {
		t.Fatalf("WE sequential plan mismatch: %+v", plan)
	}
}

func TestVaultHW_GenericThermalFallbacks(t *testing.T) {
	cases := []struct {
		raw  string
		want int
		ok   bool
	}{
		{"SRC=/proc/tempsensor\nTemper Value: 53\n", 53, true},
		{"SRC=/sys/class/thermal/thermal_zone0/temp\n57600\n", 58, true},
		{"SRC=/proc/dmu/temperature\nCPU Temp: 62.4 C\n", 62, true},
		{"0\n", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseVaultTempSensor(tc.raw)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("parseVaultTempSensor(%q) = (%d,%v), want (%d,%v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestVaultHW_DeepTelemetryParsers(t *testing.T) {
	cores := parseVaultCPUUsage("[0]Usage: 3.52%\n[1]Usage: 2.19%\n")
	if len(cores) != 2 || cores[0] != 4 || cores[1] != 2 {
		t.Fatalf("unexpected vault cpuusage: %v", cores)
	}
	if r := parseVaultBootRecord("Mode:2(1:power down 2:reset)\n"); r != "reset" {
		t.Fatalf("expected reset, got %q", r)
	}
	if tc, ok := parseVaultIwprivStatTemp("wlan5 stat:\nCurrentTemperature              = 56\n"); !ok || tc != 56 {
		t.Fatalf("expected 56/true, got %d/%v", tc, ok)
	}
	if mhz := parseVaultCPUFreqMHz("cpu_freq    :    1000\n\n"); mhz != 1000 {
		t.Fatalf("expected 1000 MHz, got %d", mhz)
	}
}

func TestVaultHW_PPPOEAndServiceToggle(t *testing.T) {
	if id, ok := validateVaultPPPIfID("DEV.PPP.IF2"); !ok || id != "DEV.PPP.IF2" {
		t.Fatalf("expected DEV.PPP.IF2, got %q/%v", id, ok)
	}
	if _, ok := validateVaultPPPIfID("DEV.PPP.IF1 && id"); ok {
		t.Fatalf("expected injection PPP IF_ID to be rejected")
	}
	tbl, key, val, ok := resolveVaultServiceToggle("ftp", false)
	if !ok || tbl != "FTPServerCfg" || key != "FtpEnable" || val != "0" {
		t.Fatalf("unexpected ftp false: %s.%s=%s ok=%v", tbl, key, val, ok)
	}
	if _, _, _, ok := resolveVaultServiceToggle("omcicfg", false); ok {
		t.Fatalf("expected non-whitelisted service to be rejected")
	}
}

func TestVaultHW_ParseServicesSection(t *testing.T) {
	sample := "@@SVC:FTPServerCfg@@\n<DM name=\"FtpEnable\" val=\"0\"/>\n<DM name=\"FtpAnon\" val=\"1\"/>\n@@SVC:UPnPCfg@@\n<DM name=\"EnableUPnPIGD\" val=\"1\"/>\n"
	svcs := parseVaultServicesSection(sample)
	if svcs["ftp"] || !svcs["ftp_anon"] || !svcs["upnp"] {
		t.Fatalf("unexpected vault parsed services: %+v", svcs)
	}
	if _, exists := svcs["nat_fullcone"]; exists {
		t.Fatalf("expected absent nat_fullcone to be omitted, got %+v", svcs)
	}
}
