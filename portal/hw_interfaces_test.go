package main

import "testing"

func TestHW_ParseCPUInfoZX279128S(t *testing.T) {
	sample := `processor       : 0
model name      : ARMv7 Processor rev 1 (v7l)
BogoMIPS        : 1987.37
CPU part        : 0xc09
processor       : 1
model name      : ARMv7 Processor rev 1 (v7l)
BogoMIPS        : 1993.93
CPU part        : 0xc09
Hardware        : ZTE ZX279128S (Device Tree)`
	soc, _, arch, cores, bogo, est := parseCPUInfo(sample)
	if soc != "ZTE ZX279128S" || cores != 2 || arch != "ARM Cortex-A9 (ARMv7)" {
		t.Fatalf("unexpected CPU info: soc=%q cores=%d arch=%q", soc, cores, arch)
	}
	if bogo < 1985 || bogo > 1995 || est < 990 || est > 1000 {
		t.Fatalf("unexpected bogo/estMHz: bogo=%v est=%d", bogo, est)
	}
}

func TestHW_ParseMemAndTempAndSwitch(t *testing.T) {
	mem := "MemTotal:         225280 kB\nMemFree:           81920 kB\nMemAvailable:     125952 kB\n"
	tot, av, used, pct := parseMemInfoMB(mem)
	if tot != 220 || av != 123 || used != 97 || pct != 44 {
		t.Fatalf("mem parse mismatch: tot=%d av=%d used=%d pct=%d", tot, av, used, pct)
	}
	tempRaw := "power:on\nrunning:on\ndout_latch:0x306\ntemper value:58\n"
	tc, ok := parseTempSensor(tempRaw)
	if !ok || tc != 58 {
		t.Fatalf("temp parse failed: tc=%d ok=%v", tc, ok)
	}
	w, c := parsePowerCtlLimits("wifitemp:125, lvl1:95,lvl2:110,lvl3:125\nstate:0\n")
	if w != 95 || c != 110 {
		t.Fatalf("limits mismatch: warn=%d crit=%d", w, c)
	}

	upRaw := "switchGetPortStatusTest success!\nport State is:1 !!!\nport Speed is:3 !!!\nport Duplex is:2 !!!\n"
	stUp := parseSwitchMgrPortStatus(2, upRaw)
	if !stUp.Valid || !stUp.LinkUp || stUp.SpeedLabel != "1000 Mbps" || stUp.DuplexLabel != "Full" {
		t.Fatalf("up port mismatch: %+v", stUp)
	}

	dnRaw := "switchGetPortStatusTest success!\nport State is:0 !!!\nport Speed is:1 !!!\nport Duplex is:1 !!!\n"
	stDn := parseSwitchMgrPortStatus(0, dnRaw)
	if !stDn.Valid || stDn.LinkUp || stDn.SpeedLabel != "-" || stDn.DuplexLabel != "-" {
		t.Fatalf("down port should mask stale speed/duplex: %+v", stDn)
	}
}

func TestHW_MACValidationAndRateBps(t *testing.T) {
	m, err := validateCustomMAC("74-86-6f-5a-95-e3")
	if err != nil || m != "74:86:6F:5A:95:E3" {
		t.Fatalf("valid unicast MAC failed: %q err=%v", m, err)
	}
	for _, bad := range []string{"01:11:22:33:44:55", "FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00", "74:86:6F:5A:95", "GG:00:11:22:33:44"} {
		if _, err := validateCustomMAC(bad); err == nil {
			t.Fatalf("expected invalid MAC rejected: %s", bad)
		}
	}
	if bps := computeRateBps(1000, 11000, 2.0); bps != 40000 {
		t.Fatalf("expected 40000 bps, got %d", bps)
	}
	if bps := computeRateBps(50000, 1000, 2.0); bps != 0 {
		t.Fatalf("expected 0 on counter wrap, got %d", bps)
	}
}

func TestHW_SequentialPortMACsVFAndWE(t *testing.T) {
	// Vodafone H1601P: base E3, wlan5g0 occupies E4 -> eth0=E3, eth1=E5, eth2=E6, eth3=E7
	vfRes := map[string]bool{"74:86:6F:5A:95:E3": true, "74:86:6F:5A:95:E4": true, "76:86:6F:5A:95:E3": true}
	vfPlan := computeSequentialPortMACs("74:86:6F:5A:95:E3", []string{"eth0", "eth1", "eth2", "eth3"}, vfRes, nil)
	if vfPlan["eth0"] != "74:86:6F:5A:95:E3" || vfPlan["eth1"] != "74:86:6F:5A:95:E5" ||
		vfPlan["eth2"] != "74:86:6F:5A:95:E6" || vfPlan["eth3"] != "74:86:6F:5A:95:E7" {
		t.Fatalf("VF sequential MAC plan mismatch: %+v", vfPlan)
	}
	// Manual user override on eth2 must be respected and skipped by eth3
	vfOv := computeSequentialPortMACs("74:86:6F:5A:95:E3", []string{"eth0", "eth1", "eth2", "eth3"}, vfRes, map[string]string{"eth2": "74:86:6F:5A:95:E6"})
	if vfOv["eth2"] != "74:86:6F:5A:95:E6" || vfOv["eth3"] != "74:86:6F:5A:95:E7" {
		t.Fatalf("VF override mismatch: %+v", vfOv)
	}
	// WE F670L setmac parse + CF (nbif0) & D0 (wlan5) reserved -> eth0=CE, eth1=D1, eth2=D2, eth3=D3
	m1 := parseSetmacMAC1("MAC1[ID:   256] is set to b4 72 d4 00 10 ce\nMAC2[ID: 257] is set to b4 72 d4 00 10 cf\n")
	if m1 != "B4:72:D4:00:10:CE" {
		t.Fatalf("parseSetmacMAC1 failed: %q", m1)
	}
	weRes := map[string]bool{"B4:72:D4:00:10:CE": true, "B4:72:D4:00:10:CF": true, "B4:72:D4:00:10:D0": true}
	wePlan := computeSequentialPortMACs(m1, []string{"eth0", "eth1", "eth2", "eth3"}, weRes, nil)
	if wePlan["eth0"] != "B4:72:D4:00:10:CE" || wePlan["eth1"] != "B4:72:D4:00:10:D1" ||
		wePlan["eth2"] != "B4:72:D4:00:10:D2" || wePlan["eth3"] != "B4:72:D4:00:10:D3" {
		t.Fatalf("WE sequential MAC plan mismatch: %+v", wePlan)
	}
}

func TestHW_DeepTelemetryParsers(t *testing.T) {
	cores := parseProcCPUUsage("[0]Usage: 3.52%\n[1]Usage: 0.1%\n")
	if len(cores) != 2 || cores[0] != 4 || cores[1] != 0 {
		t.Fatalf("unexpected cpuusage: %v", cores)
	}
	if r := parseBootRecord("Mode:2(1:power down 2:reset)\n"); r != "reset" {
		t.Fatalf("expected reset, got %q", r)
	}
	if r := parseBootRecord("Mode:1(1:power down 2:reset)\n"); r != "power_down" {
		t.Fatalf("expected power_down, got %q", r)
	}
	if tc, ok := parseIwprivStatTemp("wlan0 stat:\nCurrentTemperature              = 48\nTxPower = 100\n"); !ok || tc != 48 {
		t.Fatalf("expected 48/true, got %d/%v", tc, ok)
	}
	if mhz := parseProcCPUFreqMHz("cpu_freq    :    1000\n\n\n"); mhz != 1000 {
		t.Fatalf("expected 1000 MHz, got %d", mhz)
	}
}

func TestHW_NormalizeKickMAC(t *testing.T) {
	if m, ok := normalizeKickMAC("  AA:BB:CC:DD:EE:FF "); !ok || m != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected aa:bb:cc:dd:ee:ff/true, got %q/%v", m, ok)
	}
	if _, ok := normalizeKickMAC("AA:BB:CC;rm -rf /"); ok {
		t.Fatalf("expected invalid MAC with shell chars to be rejected")
	}
	if _, ok := normalizeKickMAC(""); ok {
		t.Fatalf("expected empty MAC to be rejected")
	}
}

func TestHW_PPPOEAndServiceToggle(t *testing.T) {
	if id, ok := validatePPPIfID(""); !ok || id != "DEV.PPP.IF1" {
		t.Fatalf("expected default DEV.PPP.IF1, got %q/%v", id, ok)
	}
	if _, ok := validatePPPIfID("DEV.PPP.IF1;reboot"); ok {
		t.Fatalf("expected injection PPP IF_ID to be rejected")
	}
	tbl, key, val, ok := resolveServiceToggle("nat_fullcone", true)
	if !ok || tbl != "NatMode" || key != "Mode" || val != "2" {
		t.Fatalf("unexpected nat_fullcone true: %s.%s=%s ok=%v", tbl, key, val, ok)
	}
	tbl, key, val, ok = resolveServiceToggle("ftp_anon", false)
	if !ok || tbl != "FTPServerCfg" || key != "FtpAnon" || val != "0" {
		t.Fatalf("unexpected ftp_anon false: %s.%s=%s ok=%v", tbl, key, val, ok)
	}
	if _, _, _, ok := resolveServiceToggle("gponcfg", false); ok {
		t.Fatalf("expected non-whitelisted service to be rejected")
	}
}

func TestHW_ParseServicesSection(t *testing.T) {
	sample := "@@SVC:FTPServerCfg@@\n<DM name=\"FtpEnable\" val=\"1\"/>\n<DM name=\"FtpAnon\" val=\"0\"/>\n@@SVC:NatMode@@\n<DM name=\"Mode\" val=\"2\"/>\n@@SVC:SambaCfg@@\nError\n"
	svcs := parseServicesSection(sample)
	if !svcs["ftp"] || svcs["ftp_anon"] || !svcs["nat_fullcone"] {
		t.Fatalf("unexpected parsed services: %+v", svcs)
	}
	if _, exists := svcs["samba"]; exists {
		t.Fatalf("expected missing/error table samba to be omitted, got %+v", svcs)
	}
}
