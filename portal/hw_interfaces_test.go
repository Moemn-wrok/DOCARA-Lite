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
