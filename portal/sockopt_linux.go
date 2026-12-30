// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	tcpKeepIdle    = 0x4  // TCP_KEEPIDLE (seconds)
	tcpKeepIntvl   = 0x5  // TCP_KEEPINTVL (seconds)
	tcpKeepCnt     = 0x6  // TCP_KEEPCNT (probes)
	tcpUserTimeout = 0x12 // TCP_USER_TIMEOUT (milliseconds)
)

// applyFastTCPDeadPeerOpts configures fast TCP keepalive probes (20s + 5s*3 = ~35s)
// and TCP_USER_TIMEOUT so silently dropped CGNAT/upstream tunnels fail fast.
// Best-effort: ignores errors on older embedded kernels.
func applyFastTCPDeadPeerOpts(tc *net.TCPConn, userTimeoutMs int) {
	if tc == nil {
		return
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepIdle, 20)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepIntvl, 5)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepCnt, 3)
		if userTimeoutMs > 0 {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, userTimeoutMs)
		}
	})
}

// raiseNofileLimit performs a best-effort raise of RLIMIT_NOFILE soft limit up to target
// (clamped by rlim.Max) and returns the active soft limit.
func raiseNofileLimit(target uint64) uint64 {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return 1024
	}
	if rlim.Cur < target {
		newCur := target
		if rlim.Max > 0 && newCur > rlim.Max {
			newCur = rlim.Max
		}
		if newCur > rlim.Cur {
			orig := rlim.Cur
			rlim.Cur = newCur
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
				return orig
			}
		}
	}
	return rlim.Cur
}

// readSelfCPUAllowedList returns the Cpus_allowed_list value from /proc/self/status.
func readSelfCPUAllowedList() string {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Cpus_allowed_list:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Cpus_allowed_list:"))
		}
	}
	return ""
}

// detectOnlineCPUs returns the real count of online CPU cores even if the process
// started pinned to a single core (where runtime.NumCPU() stays stuck at 1).
func detectOnlineCPUs() int {
	if b, err := os.ReadFile("/sys/devices/system/cpu/online"); err == nil {
		if n := parseOnlineCPUCount(string(b)); n > 0 {
			if n > 64 {
				n = 64
			}
			return n
		}
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		if n := parseProcCPUInfoCores(string(b)); n > 0 {
			if n > 64 {
				n = 64
			}
			return n
		}
	}
	n := runtime.NumCPU()
	if n < 1 {
		return 1
	}
	return n
}

func setThreadCPUAffinity(tid int, mask uintptr) bool {
	m := mask
	_, _, errno := syscall.Syscall(
		syscall.SYS_SCHED_SETAFFINITY,
		uintptr(tid),
		unsafe.Sizeof(m),
		uintptr(unsafe.Pointer(&m)),
	)
	return errno == 0
}

func unlockAllTaskAffinities(mask uintptr) {
	_ = setThreadCPUAffinity(0, mask)
	entries, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return
	}
	for _, ent := range entries {
		if tid, err := strconv.Atoi(ent.Name()); err == nil && tid > 0 {
			_ = setThreadCPUAffinity(tid, mask)
		}
	}
}

// unlockCPUAffinity unlocks ALL existing OS threads of the portal across all online CPU cores
// and raises runtime.GOMAXPROCS to match the real online core count (fixing single-core lock
// when uid=500 inherits a CPU0-only mask on ZTE H1601P V9).
func unlockCPUAffinity() (before, after string, prevProcs, newProcs int, changed bool) {
	before = readSelfCPUAllowedList()
	online := detectOnlineCPUs()
	var mask uintptr = 0xFF
	if online > 0 && online < int(unsafe.Sizeof(mask)*8) {
		mask = (uintptr(1) << uint(online)) - 1
	}

	// Pass 1: unlock main thread + every existing Go runtime thread so newly spawned Ms inherit 0-1.
	unlockAllTaskAffinities(mask)

	prevProcs = runtime.GOMAXPROCS(0)
	newProcs = prevProcs
	if online > prevProcs {
		runtime.GOMAXPROCS(online)
		newProcs = runtime.GOMAXPROCS(0)
	}

	// Pass 2: yield and re-sweep /proc/self/task to catch any runtime thread created during resize.
	runtime.Gosched()
	unlockAllTaskAffinities(mask)

	after = readSelfCPUAllowedList()
	changed = (after != "" && after != before) || (newProcs != prevProcs)
	return before, after, prevProcs, newProcs, changed
}

// balancePCIeIRQs distributes secondary PCIe/Wi-Fi hardware interrupts across online CPU cores
// when /proc/irq/<n>/smp_affinity is writable, with read-back verification. Best-effort & safe.
func balancePCIeIRQs() []string {
	online := detectOnlineCPUs()
	if online < 2 {
		return nil
	}
	dirs, err := os.ReadDir("/sys/bus/pci/devices")
	if err != nil {
		return nil
	}
	var entries []pciIRQEntry
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join("/sys/bus/pci/devices", d.Name(), "irq"))
		if err != nil {
			continue
		}
		if irq, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && irq > 0 {
			entries = append(entries, pciIRQEntry{Slot: d.Name(), IRQ: irq})
		}
	}
	plans := planPCIIRQBalance(entries, online)
	var applied []string
	for _, pl := range plans {
		affPath := fmt.Sprintf("/proc/irq/%d/smp_affinity", pl.IRQ)
		if cur, err := os.ReadFile(affPath); err == nil && normalizeIRQMask(string(cur)) == pl.HexMask {
			applied = append(applied, fmt.Sprintf("IRQ %d (%s) already on CPU%d (mask %s)", pl.IRQ, pl.Slot, pl.TargetCPU, pl.HexMask))
			continue
		}
		if err := os.WriteFile(affPath, []byte(pl.HexMask+"\n"), 0644); err != nil {
			continue
		}
		if verify, err := os.ReadFile(affPath); err == nil && normalizeIRQMask(string(verify)) == pl.HexMask {
			applied = append(applied, fmt.Sprintf("IRQ %d (%s) -> CPU%d (mask %s)", pl.IRQ, pl.Slot, pl.TargetCPU, pl.HexMask))
		}
	}
	return applied
}
