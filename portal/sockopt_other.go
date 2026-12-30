// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

//go:build !linux

package main

import "net"

func applyFastTCPDeadPeerOpts(_ *net.TCPConn, _ int) {}

func raiseNofileLimit(_ uint64) uint64 {
	return 1024
}

func unlockCPUAffinity() (before, after string, prevProcs, newProcs int, changed bool) {
	return "", "", 0, 0, false
}

func balancePCIeIRQs() []string {
	return nil
}
