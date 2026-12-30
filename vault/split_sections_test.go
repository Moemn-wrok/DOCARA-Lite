package main

import (
	"strings"
	"testing"
)

func TestVaultHW_SplitSectionsStripsProcfsNulPadding(t *testing.T) {
	// Exact byte layout observed on WE ZTE F670L: /proc/cpufreq emits 234 NUL bytes (0x00)
	// with no trailing newline immediately before @@SEC:CPUUSAGE@@.
	raw := "@@SEC:CPUFREQ@@\n" +
		"cpu_freq    :    1000\n" +
		strings.Repeat("\x00", 234) +
		"@@SEC:CPUUSAGE@@\n" +
		"[0]Usage: 6.85%\n" +
		"[1]Usage: 4.19%\n" +
		"@@SEC:BOOTREC@@\n" +
		"Mode:2(1:power down 2:reset)\n"

	sec := splitSections(raw)
	if mhz := parseVaultCPUFreqMHz(sec["CPUFREQ"]); mhz != 1000 {
		t.Fatalf("CPUFREQ parse failed: got %d, want 1000 (raw=%q)", mhz, sec["CPUFREQ"])
	}
	cores := parseVaultCPUUsage(sec["CPUUSAGE"])
	if len(cores) != 2 || cores[0] != 7 || cores[1] != 4 {
		t.Fatalf("CPUUSAGE must survive NUL-padded preceding section: got %+v (raw=%q)", cores, sec["CPUUSAGE"])
	}
	if br := parseVaultBootRecord(sec["BOOTREC"]); br != "reset" {
		t.Fatalf("BOOTREC parse failed: got %q, want reset", br)
	}
}
