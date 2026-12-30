// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type pciIRQEntry struct {
	Slot string
	IRQ  int
}

type irqAffinityPlan struct {
	Slot      string
	IRQ       int
	TargetCPU int
	HexMask   string
}

// parseOnlineCPUCount parses Linux /sys/devices/system/cpu/online ranges (e.g. "0-1", "0,2-3").
func parseOnlineCPUCount(spec string) int {
	s := strings.TrimSpace(spec)
	if s == "" {
		return 0
	}
	seen := make(map[int]bool)
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if dash := strings.IndexByte(p, '-'); dash >= 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(p[:dash]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(p[dash+1:]))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi > 1024 {
				return 0
			}
			for c := lo; c <= hi; c++ {
				seen[c] = true
			}
		} else {
			c, err := strconv.Atoi(p)
			if err != nil || c < 0 || c > 1024 {
				return 0
			}
			seen[c] = true
		}
	}
	return len(seen)
}

// parseProcCPUInfoCores counts distinct "processor" entries in /proc/cpuinfo.
func parseProcCPUInfoCores(raw string) int {
	count := 0
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "processor") {
			rest := strings.TrimSpace(strings.TrimPrefix(s, "processor"))
			if strings.HasPrefix(rest, ":") {
				count++
			}
		}
	}
	return count
}

// normalizeIRQMask strips whitespace and leading zeros from /proc/irq/<n>/smp_affinity values.
func normalizeIRQMask(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// planPCIIRQBalance deterministically assigns secondary PCIe IRQs to non-zero CPU cores
// while leaving the primary PCIe IRQ (idx 0) untouched on CPU0 for minimal kernel intrusion.
func planPCIIRQBalance(entries []pciIRQEntry, onlineCPUs int) []irqAffinityPlan {
	if onlineCPUs < 2 || len(entries) < 2 {
		return nil
	}
	sorted := make([]pciIRQEntry, 0, len(entries))
	for _, e := range entries {
		if e.IRQ > 0 && strings.TrimSpace(e.Slot) != "" {
			sorted = append(sorted, pciIRQEntry{Slot: strings.TrimSpace(e.Slot), IRQ: e.IRQ})
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Slot != sorted[j].Slot {
			return sorted[i].Slot < sorted[j].Slot
		}
		return sorted[i].IRQ < sorted[j].IRQ
	})
	seenIRQ := make(map[int]bool, len(sorted))
	unique := make([]pciIRQEntry, 0, len(sorted))
	for _, e := range sorted {
		if seenIRQ[e.IRQ] {
			continue
		}
		seenIRQ[e.IRQ] = true
		unique = append(unique, e)
	}
	if len(unique) < 2 {
		return nil
	}
	var plans []irqAffinityPlan
	for idx := 1; idx < len(unique); idx++ {
		targetCPU := idx % onlineCPUs
		if targetCPU == 0 || targetCPU >= 63 {
			continue
		}
		plans = append(plans, irqAffinityPlan{
			Slot:      unique[idx].Slot,
			IRQ:       unique[idx].IRQ,
			TargetCPU: targetCPU,
			HexMask:   fmt.Sprintf("%x", uint64(1)<<uint(targetCPU)),
		})
	}
	return plans
}
