package main

import "testing"

func TestParseOnlineCPUCount(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"0\n", 1},
		{"0-1\n", 2},
		{"0-3", 4},
		{"0,2-3", 3},
		{"", 0},
		{"invalid", 0},
		{"3-1", 0},
	}
	for _, tc := range cases {
		if got := parseOnlineCPUCount(tc.in); got != tc.want {
			t.Fatalf("parseOnlineCPUCount(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestParseProcCPUInfoCores(t *testing.T) {
	raw := "processor\t: 0\nmodel name\t: ARMv7\n\nprocessor\t: 1\nmodel name\t: ARMv7\nHardware\t: ZTE ZX279128S\n"
	if got := parseProcCPUInfoCores(raw); got != 2 {
		t.Fatalf("parseProcCPUInfoCores = %d, want 2", got)
	}
}

func TestPlanPCIIRQBalance(t *testing.T) {
	// ZTE H1601P V9 dual-PCIe MT7916 on 2 cores
	entries := []pciIRQEntry{
		{Slot: "0000:01:00.0", IRQ: 38},
		{Slot: "0000:00:00.0", IRQ: 37},
	}
	plans := planPCIIRQBalance(entries, 2)
	if len(plans) != 1 {
		t.Fatalf("expected 1 balance plan, got %+v", plans)
	}
	if plans[0].IRQ != 38 || plans[0].Slot != "0000:01:00.0" || plans[0].TargetCPU != 1 || plans[0].HexMask != "2" {
		t.Fatalf("unexpected plan: %+v", plans[0])
	}

	// Single core or single device must produce no plans
	if p := planPCIIRQBalance(entries, 1); len(p) != 0 {
		t.Fatalf("single core must not balance IRQs: %+v", p)
	}
	if p := planPCIIRQBalance([]pciIRQEntry{{Slot: "0000:00:00.0", IRQ: 37}}, 2); len(p) != 0 {
		t.Fatalf("single PCIe device must not balance IRQs: %+v", p)
	}

	// Duplicate IRQ must be deduplicated
	dup := []pciIRQEntry{
		{Slot: "0000:00:00.0", IRQ: 37},
		{Slot: "0000:01:00.0", IRQ: 37},
	}
	if p := planPCIIRQBalance(dup, 2); len(p) != 0 {
		t.Fatalf("duplicate IRQ must not produce plan: %+v", p)
	}

	// 4 cores with 3 PCIe devices -> CPU1 (mask 2) and CPU2 (mask 4)
	quad := []pciIRQEntry{
		{Slot: "0000:00:00.0", IRQ: 37},
		{Slot: "0000:01:00.0", IRQ: 38},
		{Slot: "0000:02:00.0", IRQ: 39},
	}
	qp := planPCIIRQBalance(quad, 4)
	if len(qp) != 2 || qp[0].HexMask != "2" || qp[1].HexMask != "4" {
		t.Fatalf("unexpected 4-core plan: %+v", qp)
	}

	if normalizeIRQMask("00000002\n") != "2" || normalizeIRQMask("0\n") != "0" {
		t.Fatalf("normalizeIRQMask failed")
	}
}
