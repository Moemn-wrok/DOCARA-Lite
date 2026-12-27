// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

//go:build linux

package main

import (
	"net"
	"syscall"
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
