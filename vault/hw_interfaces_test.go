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
