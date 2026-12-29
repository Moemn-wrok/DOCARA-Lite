// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	maxTunnelsPerIP       = 256
	maxTotalTunnels       = 1024
	proxyIdleTimeout      = 10 * time.Minute
	relayWriteTimeout     = 20 * time.Second
	relayHalfCloseTTL     = 10 * time.Second
	clientUserTimeoutMs   = 20000 // slightly gentler for Wi-Fi jitter
	upstreamUserTimeoutMs = 15000 // fail dead CGNAT/upstream writes in 15s
	probeMaxBytes         = 24 * 1024
	probeConnDeadline     = 6 * time.Second
	probeMaxPerMinute     = 10
)

type relayResult int

const (
	relayEOF relayResult = iota
	relayNetErr
	relayExhausted
)

func tuneTunnelTCPConn(conn net.Conn, userTimeoutMs int) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetNoDelay(true)
		applyFastTCPDeadPeerOpts(tc, userTimeoutMs)
	}
}

var proxyBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Dedicated OS Wi-Fi connectivity validation domains (Android/ColorOS/RealmeUI/iOS/Windows).
// Used solely to prevent "Connected, no internet" (!) on older Android phones under vpn_lock.
var connectivityProbeHosts = map[string]bool{
	"connectivitycheck.gstatic.com":          true,
	"connectivitycheck.android.com":          true,
	"clients3.google.com":                    true,
	"clients1.google.com":                    true,
	"conn1.coloros.com":                      true,
	"conn2.coloros.com":                      true,
	"conn3.coloros.com":                      true,
	"conn4.coloros.com":                      true,
	"conn1.oppomobile.com":                   true,
	"conn2.oppomobile.com":                   true,
	"connectivitycheck.oplus.com":            true,
	"conn1.oplus.com":                        true,
	"conn2.oplus.com":                        true,
	"captive.apple.com":                      true,
	"www.msftconnecttest.com":                true,
	"www.msftncsi.com":                       true,
	"detectportal.firefox.com":               true,
	"connect.rom.miui.com":                   true,
	"connectivitycheck.platform.hicloud.com": true,
}

func isConnectivityProbeHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	return connectivityProbeHosts[h]
}

// Per-IP sliding-window rate limiter for capped HTTPS OS connectivity probes
type probeRateLimiter struct {
	mu      sync.Mutex
	history map[string][]time.Time
}

var osProbeLimiter = &probeRateLimiter{
	history: make(map[string][]time.Time),
}

var effectiveMaxTotalTunnels int32 = maxTotalTunnels

func computeEffectiveMaxTunnels(softLimit uint64) int32 {
	if softLimit <= 128 {
		return 64
	}
	avail := (softLimit - 128) / 2
	if avail < 64 {
		return 64
	}
	if avail > uint64(maxTotalTunnels) {
		return maxTotalTunnels
	}
	return int32(avail)
}

func (rl *probeRateLimiter) prune(now time.Time) {
	cutoff := now.Add(-time.Minute)
	rl.mu.Lock()
	for k, list := range rl.history {
		if len(list) == 0 || list[len(list)-1].Before(cutoff) {
			delete(rl.history, k)
		}
	}
	rl.mu.Unlock()
}

func (rl *probeRateLimiter) allow(ip string) bool {
	now := time.Now()
	cutoff := now.Add(-time.Minute)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	ts := rl.history[ip]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= probeMaxPerMinute {
		rl.history[ip] = kept
		return false
	}
	kept = append(kept, now)
	rl.history[ip] = kept

	// Occasional cleanup of stale IPs
	if len(rl.history) > 128 {
		for k, list := range rl.history {
			if len(list) == 0 || list[len(list)-1].Before(cutoff) {
				delete(rl.history, k)
			}
		}
	}
	return true
}

// --- Atomic Per-User Live Quota Budget (Zero-Overshoot Gate for :8443 & :8444) ---

type userQuotaBudget struct {
	rem      atomic.Int64
	inFlight atomic.Int64
}

func (p *Portal) getUserBudgetLocked(uname string) *userQuotaBudget {
	if p.userBudgets == nil {
		p.userBudgets = make(map[string]*userQuotaBudget)
	}
	b, ok := p.userBudgets[uname]
	if !ok {
		b = &userQuotaBudget{}
		p.userBudgets[uname] = b
	}
	return b
}

func (p *Portal) syncUserBudgetLocked(uname string) {
	b := p.getUserBudgetLocked(uname)
	_, usedB, quotaB, isVouch, okAcc := p.lookupAccountLocked(uname)

	var unaccounted uint64
	for _, s := range p.sessions {
		if s.Username != uname {
			continue
		}
		if curUp := s.ProxyUp.Load(); curUp > s.LastProxyUp {
			unaccounted += curUp - s.LastProxyUp
		}
		if curDn := s.ProxyDn.Load(); curDn > s.LastProxyDn {
			unaccounted += curDn - s.LastProxyDn
		}
	}

	var rem int64
	if okAcc {
		if isVouch && quotaB == 0 {
			rem = math.MaxInt64
		} else {
			effUsed := usedB + unaccounted
			if quotaB > effUsed {
				diff := quotaB - effUsed
				if diff > math.MaxInt64 {
					rem = math.MaxInt64
				} else {
					rem = int64(diff)
				}
			}
		}
	}

	inFl := b.inFlight.Load()
	if inFl > 0 {
		if rem > inFl {
			rem -= inFl
		} else {
			rem = 0
		}
	}
	b.rem.Store(rem)
}

func (p *Portal) triggerQuotaCheck() {
	if p.quotaCheckCh == nil {
		return
	}
	select {
	case p.quotaCheckCh <- struct{}{}:
	default:
	}
}

// --- Smooth Token-Bucket Rate Limiter (Shared Per User Across All Connections) ---

type tokenBucket struct {
	mu      sync.Mutex
	rateBps float64 // bytes per second; 0 = unlimited
	burst   float64
	tokens  float64
	last    time.Time
}

func (tb *tokenBucket) setRateMbps(mbps float64) {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if mbps <= 0 {
		tb.rateBps = 0
		tb.burst = 0
		tb.tokens = 0
		return
	}
	bps := (mbps * 1000000.0) / 8.0
	burst := bps * 0.15
	if burst < 16384 {
		burst = 16384
	}
	if burst > 256*1024 {
		burst = 256 * 1024
	}
	tb.rateBps = bps
	tb.burst = burst
	if tb.last.IsZero() || tb.tokens > burst {
		tb.tokens = burst
	}
	tb.last = time.Now()
}

func (tb *tokenBucket) chunkSize() int {
	tb.mu.Lock()
	r := tb.rateBps
	tb.mu.Unlock()
	if r <= 0 {
		return 32 * 1024
	}
	if r < 256*1024 {
		return 4 * 1024
	}
	if r < 1024*1024 {
		return 8 * 1024
	}
	return 16 * 1024
}

func (tb *tokenBucket) wait(n int) {
	if n <= 0 {
		return
	}
	tb.mu.Lock()
	if tb.rateBps <= 0 {
		tb.mu.Unlock()
		return
	}
	now := time.Now()
	if tb.last.IsZero() {
		tb.last = now
		tb.tokens = tb.burst
	} else {
		dt := now.Sub(tb.last).Seconds()
		if dt > 0 {
			tb.tokens += dt * tb.rateBps
			if tb.tokens > tb.burst {
				tb.tokens = tb.burst
			}
			tb.last = now
		}
	}

	tb.tokens -= float64(n)
	var sleepDur time.Duration
	if tb.tokens < 0 {
		sleepDur = time.Duration((-tb.tokens / tb.rateBps) * float64(time.Second))
		if sleepDur > 2*time.Second {
			sleepDur = 2 * time.Second
		}
	}
	tb.mu.Unlock()

	if sleepDur > 0 {
		time.Sleep(sleepDur)
	}
}

type userRateLimiter struct {
	dl tokenBucket
	ul tokenBucket
}

func (p *Portal) getVPNLimiterLocked(uname string) *userRateLimiter {
	lim, ok := p.vpnLimiters[uname]
	if !ok {
		lim = &userRateLimiter{}
		if ucfg, _, _, _, exists := p.lookupAccountLocked(uname); exists {
			lim.dl.setRateMbps(ucfg.DownMbps)
			lim.ul.setRateMbps(ucfg.UpMbps)
		}
		p.vpnLimiters[uname] = lim
	}
	return lim
}

func (p *Portal) updateVPNLimiterLocked(uname string, downMbps, upMbps float64) {
	lim := p.getVPNLimiterLocked(uname)
	lim.dl.setRateMbps(downMbps)
	lim.ul.setRateMbps(upMbps)
}

// --- Transparent SNI Gatekeeper (:8443) & Speed Shaper (:8444) ---

func (p *Portal) serveSNIGatekeeper(ln net.Listener) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handleSNIConn(c)
		}
	}()
}

func (p *Portal) serveSpeedShaper(ln net.Listener) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handleSpeedConn(c)
		}
	}()
}

func rstClose(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

func getOriginalDst(conn net.Conn) (net.IP, uint16, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, 0, fmt.Errorf("not TCP")
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return nil, 0, err
	}
	var buf [16]byte
	size := uint32(len(buf))
	var sockErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	})
	if ctrlErr != nil {
		return nil, 0, ctrlErr
	}
	if sockErr != nil {
		return nil, 0, sockErr
	}
	if binary.NativeEndian.Uint16(buf[0:2]) != syscall.AF_INET {
		return nil, 0, fmt.Errorf("non-IPv4 dst")
	}
	port := binary.BigEndian.Uint16(buf[2:4])
	ip := net.IPv4(buf[4], buf[5], buf[6], buf[7])
	return ip, port, nil
}

func parseClientHelloSNI(hs []byte) string {
	if len(hs) < 42 || hs[0] != 0x01 {
		return ""
	}
	pos := 4 + 2 + 32
	if pos >= len(hs) {
		return ""
	}
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return ""
	}
	cmLen := int(hs[pos])
	pos += 1 + cmLen
	if pos+2 > len(hs) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(hs) {
		extEnd = len(hs)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name (SNI)
			sniData := hs[pos : pos+extLen]
			if len(sniData) >= 5 {
				listLen := int(binary.BigEndian.Uint16(sniData[0:2]))
				spos := 2
				send := 2 + listLen
				if send > len(sniData) {
					send = len(sniData)
				}
				for spos+3 <= send {
					nameType := sniData[spos]
					nameLen := int(binary.BigEndian.Uint16(sniData[spos+1 : spos+3]))
					spos += 3
					if spos+nameLen > send {
						break
					}
					if nameType == 0x00 {
						return strings.ToLower(strings.TrimSuffix(string(sniData[spos:spos+nameLen]), "."))
					}
					spos += nameLen
				}
			}
			return ""
		}
		pos += extLen
	}
	return ""
}

func isHTTPPrefix(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch string(b[:4]) {
	case "GET ", "POST", "HEAD", "CONN", "PUT ", "OPTI", "PATC", "DELE":
		return true
	}
	return false
}

func cleanHostCandidate(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if comma := strings.IndexByte(val, ','); comma >= 0 {
		val = strings.TrimSpace(val[:comma])
	}
	if idx := strings.IndexAny(val, " \t/"); idx >= 0 {
		val = val[:idx]
	}
	if h, _, err := net.SplitHostPort(val); err == nil {
		val = h
	} else if idx := strings.LastIndexByte(val, ':'); idx > 0 && !strings.Contains(val, "]") {
		if _, perr := strconv.Atoi(val[idx+1:]); perr == nil {
			val = val[:idx]
		}
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(val), "."))
}

func extractHTTPHosts(raw []byte) []string {
	lines := strings.Split(string(raw), "\n")
	if len(lines) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var hosts []string
	addHost := func(h string) {
		h = cleanHostCandidate(h)
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}

	reqFields := strings.Fields(strings.TrimRight(lines[0], "\r"))
	if len(reqFields) >= 2 {
		method := strings.ToUpper(reqFields[0])
		target := reqFields[1]
		if method == "CONNECT" {
			addHost(target)
		} else {
			low := strings.ToLower(target)
			if strings.HasPrefix(low, "http://") {
				addHost(target[7:])
			} else if strings.HasPrefix(low, "https://") {
				addHost(target[8:])
			}
		}
	}

	for _, rawLn := range lines[1:] {
		ln := strings.TrimRight(rawLn, "\r")
		if ln == "" {
			break
		}
		idx := strings.IndexByte(ln, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:idx])
		if strings.EqualFold(k, "Host") ||
			strings.EqualFold(k, "X-Online-Host") ||
			strings.EqualFold(k, "X-Forward-Host") ||
			strings.EqualFold(k, "X-Forwarded-Host") {
			addHost(ln[idx+1:])
		}
	}
	return hosts
}

// Responds locally (0 internet bytes) to HTTP OS Wi-Fi connectivity probes for vpn_lock clients
func tryServeLocalConnectivityProbe(conn net.Conn, raw []byte) bool {
	lines := strings.Split(string(raw), "\n")
	if len(lines) == 0 {
		return false
	}
	reqFields := strings.Fields(strings.TrimRight(lines[0], "\r"))
	if len(reqFields) < 2 {
		return false
	}
	method := strings.ToUpper(reqFields[0])
	if method != "GET" && method != "HEAD" {
		return false
	}

	rawTarget := reqFields[1]
	path := rawTarget
	if low := strings.ToLower(rawTarget); strings.HasPrefix(low, "http://") {
		rest := rawTarget[7:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			path = rest[slash:]
		} else {
			path = "/"
		}
	}
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	pathLow := strings.ToLower(path)

	var host string
	for _, rawLn := range lines[1:] {
		ln := strings.TrimRight(rawLn, "\r")
		if ln == "" {
			break
		}
		idx := strings.IndexByte(ln, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:idx])
		// Never hijack VPN tunnel upgrade/injected payloads
		if strings.EqualFold(k, "Upgrade") || strings.EqualFold(k, "X-Online-Host") {
			return false
		}
		if strings.EqualFold(k, "Host") {
			host = cleanHostCandidate(ln[idx+1:])
		}
	}

	var resp string
	writeOK := func(ctype, body string) string {
		if method == "HEAD" {
			return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nCache-Control: no-store, no-cache\r\nPragma: no-cache\r\nConnection: close\r\n\r\n", ctype, len(body))
		}
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nCache-Control: no-store, no-cache\r\nPragma: no-cache\r\nConnection: close\r\n\r\n%s", ctype, len(body), body)
	}

	switch {
	case pathLow == "/generate_204" || pathLow == "/gen_204" || pathLow == "/generate204" || pathLow == "/check_network_status.txt":
		resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nCache-Control: no-store, no-cache\r\nPragma: no-cache\r\nConnection: close\r\n\r\n"
	case pathLow == "/hotspot-detect.html" || pathLow == "/library/test/success.html" || host == "captive.apple.com":
		resp = writeOK("text/html; charset=utf-8", "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>")
	case pathLow == "/connecttest.txt":
		resp = writeOK("text/plain", "Microsoft Connect Test")
	case pathLow == "/ncsi.txt":
		resp = writeOK("text/plain", "Microsoft NCSI")
	case pathLow == "/canonical.html" || pathLow == "/success.txt":
		resp = writeOK("text/plain", "success\n")
	case isConnectivityProbeHost(host):
		resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nCache-Control: no-store, no-cache\r\nPragma: no-cache\r\nConnection: close\r\n\r\n"
	default:
		return false
	}

	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte(resp))
	// Clean TCP close (FIN, not RST) so older Android NetworkMonitor marks Wi-Fi validated
	_ = conn.Close()
	return true
}

func readHandshakeAndExtractHosts(conn net.Conn) (isHTTP bool, hosts []string, raw []byte, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	hdr := make([]byte, 5)
	if _, err = io.ReadFull(conn, hdr); err != nil {
		return false, nil, nil, err
	}

	// TLS Handshake record (0x16, version 0x03 0x00..0x04)
	if hdr[0] == 0x16 && hdr[1] == 0x03 && hdr[2] <= 0x04 {
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen < 4 || recLen > 16384 {
			return false, nil, nil, fmt.Errorf("invalid TLS length %d", recLen)
		}
		body := make([]byte, recLen)
		if _, err = io.ReadFull(conn, body); err != nil {
			return false, nil, nil, err
		}
		raw = make([]byte, 0, 5+recLen)
		raw = append(raw, hdr...)
		raw = append(raw, body...)

		if body[0] != 0x01 {
			return false, nil, raw, fmt.Errorf("not ClientHello")
		}
		hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
		if hsLen < 38 || hsLen > 16384 {
			return false, nil, raw, fmt.Errorf("invalid ClientHello len %d", hsLen)
		}
		hsBuf := append([]byte(nil), body...)

		for len(hsBuf) < 4+hsLen && len(raw) < 16384 {
			hdr2 := make([]byte, 5)
			if _, err = io.ReadFull(conn, hdr2); err != nil {
				return false, nil, raw, err
			}
			if hdr2[0] != 0x16 || hdr2[1] != 0x03 {
				return false, nil, raw, fmt.Errorf("unexpected fragment")
			}
			l2 := int(binary.BigEndian.Uint16(hdr2[3:5]))
			if l2 <= 0 || len(raw)+5+l2 > 16384 {
				return false, nil, raw, fmt.Errorf("fragment too large")
			}
			b2 := make([]byte, l2)
			if _, err = io.ReadFull(conn, b2); err != nil {
				return false, nil, raw, err
			}
			raw = append(raw, hdr2...)
			raw = append(raw, b2...)
			hsBuf = append(hsBuf, b2...)
		}
		sni := parseClientHelloSNI(hsBuf)
		if sni == "" {
			return false, nil, raw, nil
		}
		return false, []string{sni}, raw, nil
	}

	// Plain HTTP (checked for OS connectivity probes first, then optional VPN HTTP Host payloads)
	if isHTTPPrefix(hdr) {
		raw = append(raw, hdr...)
		tmp := make([]byte, 1024)
		for len(raw) < 4096 {
			n, rerr := conn.Read(tmp)
			if n > 0 {
				raw = append(raw, tmp[:n]...)
				s := string(raw)
				if strings.Contains(s, "\r\n\r\n") || strings.Contains(s, "\n\n") {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		return true, extractHTTPHosts(raw), raw, nil
	}

	return false, nil, nil, fmt.Errorf("non-TLS traffic blocked")
}

func matchSNIDomain(sni string, allowed []string) bool {
	sni = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(sni, ".")))
	if sni == "" || strings.ContainsAny(sni, " \t\r\n/\\:") || net.ParseIP(sni) != nil {
		return false
	}
	for _, d := range allowed {
		if sni == d || strings.HasSuffix(sni, "."+d) {
			return true
		}
	}
	return false
}

func matchAnySNIDomain(hosts, allowed []string) (string, bool) {
	for _, h := range hosts {
		if matchSNIDomain(h, allowed) {
			return h, true
		}
	}
	return "", false
}

func (p *Portal) trackConnLocked(ip string, c net.Conn) {
	m := p.activeConns[ip]
	if m == nil {
		m = make(map[net.Conn]struct{})
		p.activeConns[ip] = m
	}
	m[c] = struct{}{}
}

func (p *Portal) untrackConn(ip string, c net.Conn) {
	p.mu.Lock()
	if m := p.activeConns[ip]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(p.activeConns, ip)
		}
	}
	p.mu.Unlock()
}

func (p *Portal) killClientConnsLocked(ip string) {
	if m := p.activeConns[ip]; m != nil {
		for c := range m {
			rstClose(c)
		}
		delete(p.activeConns, ip)
	}
}

// Tightly capped passthrough for HTTPS OS connectivity checks (24KB / 6s max)
func (p *Portal) handleHTTPSConnectivityProbe(clientConn net.Conn, ip string, origIP net.IP, origPort uint16, initialBytes []byte) {
	if !osProbeLimiter.allow(ip) {
		rstClose(clientConn)
		return
	}
	if p.totalConns.Add(1) > effectiveMaxTotalTunnels {
		p.totalConns.Add(-1)
		rstClose(clientConn)
		return
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	upConn, err := dialer.Dial("tcp4", net.JoinHostPort(origIP.String(), strconv.Itoa(int(origPort))))
	if err != nil {
		p.totalConns.Add(-1)
		rstClose(clientConn)
		return
	}

	defer func() {
		p.totalConns.Add(-1)
		_ = clientConn.Close()
		_ = upConn.Close()
	}()

	deadline := time.Now().Add(probeConnDeadline)
	_ = clientConn.SetDeadline(deadline)
	_ = upConn.SetDeadline(deadline)

	var rem atomic.Int64
	rem.Store(probeMaxBytes)
	if len(initialBytes) > 0 {
		if rem.Add(-int64(len(initialBytes))) < 0 {
			return
		}
		if _, err := upConn.Write(initialBytes); err != nil {
			return
		}
	}

	relayCapped := func(dst, src net.Conn) {
		buf := make([]byte, 4096)
		for {
			left := rem.Load()
			if left <= 0 {
				return
			}
			sz := len(buf)
			if left < int64(sz) {
				sz = int(left)
			}
			n, rerr := src.Read(buf[:sz])
			if n > 0 {
				if rem.Add(-int64(n)) < 0 {
					return
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		relayCapped(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		relayCapped(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func relayCount(dst, src net.Conn, counter *atomic.Uint64, bucket *tokenBucket, budget *userQuotaBudget, halfClosed *atomic.Bool, onExhaust func()) relayResult {
	bp := proxyBufPool.Get().(*[]byte)
	fullBuf := *bp
	defer proxyBufPool.Put(bp)

	for {
		sz := len(fullBuf)
		if bucket != nil {
			if csz := bucket.chunkSize(); csz < sz {
				sz = csz
			}
		}
		if budget != nil {
			rem := budget.rem.Load()
			if rem <= 0 {
				if onExhaust != nil {
					onExhaust()
				}
				return relayExhausted
			}
			if rem < int64(sz) {
				sz = int(rem)
			}
		}

		dl := proxyIdleTimeout
		if halfClosed != nil && halfClosed.Load() {
			dl = relayHalfCloseTTL
		}
		_ = src.SetReadDeadline(time.Now().Add(dl))

		n, rerr := src.Read(fullBuf[:sz])
		if n > 0 {
			allowed := n
			hitLimit := false

			if budget != nil {
				left := budget.rem.Add(-int64(n))
				if left <= 0 {
					hitLimit = true
					if left < 0 {
						allowed = n + int(left)
						if allowed < 0 {
							allowed = 0
						}
						budget.rem.Add(int64(n - allowed))
					}
				}
			}

			if allowed > 0 {
				if bucket != nil {
					bucket.wait(allowed)
				}
				if budget != nil {
					budget.inFlight.Add(int64(allowed))
				}
				_ = dst.SetWriteDeadline(time.Now().Add(relayWriteTimeout))
				wn, werr := dst.Write(fullBuf[:allowed])
				_ = dst.SetWriteDeadline(time.Time{})
				if wn > 0 {
					counter.Add(uint64(wn))
				}
				if budget != nil {
					budget.inFlight.Add(-int64(allowed))
					if wn < allowed {
						budget.rem.Add(int64(allowed - wn))
					}
				}
				if werr != nil {
					if hitLimit && onExhaust != nil {
						onExhaust()
						return relayExhausted
					}
					return relayNetErr
				}
			}

			if hitLimit {
				if onExhaust != nil {
					onExhaust()
				}
				return relayExhausted
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return relayEOF
			}
			return relayNetErr
		}
	}
}

func (p *Portal) handleSNIConn(clientConn net.Conn) {
	ip, _, err := net.SplitHostPort(clientConn.RemoteAddr().String())
	if err != nil {
		rstClose(clientConn)
		return
	}

	origIP, origPort, err := getOriginalDst(clientConn)
	if err != nil {
		p.logOrigDstErrorOnce(err) // speed-origdst
		rstClose(clientConn)
		return
	}
	if origPort == 0 || origIP.IsLoopback() || origIP.String() == p.cfg.RouterIP {
		rstClose(clientConn)
		return
	}

	p.mu.Lock()
	if p.totalConns.Load() >= effectiveMaxTotalTunnels || len(p.activeConns[ip])/2 >= maxTunnelsPerIP {
		p.mu.Unlock()
		rstClose(clientConn)
		return
	}
	sess, ok := p.sessions[ip]
	allowHTTP := p.cfg.VPNAllowHTTPHost
	domains := p.vpnDomains
	p.mu.Unlock()

	if !ok || !sess.VPNLock {
		rstClose(clientConn)
		return
	}

	isHTTP, hosts, initialBytes, err := readHandshakeAndExtractHosts(clientConn)
	if err != nil {
		sess.BlockedCount.Add(1)
		rstClose(clientConn)
		return
	}

	var host string
	var matched bool
	if isHTTP {
		// 1. If HTTP VPN payloads are enabled and host matches allowed SNI domains, treat as VPN tunnel
		if allowHTTP {
			host, matched = matchAnySNIDomain(hosts, domains)
		}
		// 2. Otherwise check if this is an OS Wi-Fi connectivity check (/generate_204, ColorOS, Apple, MS)
		if !matched {
			if tryServeLocalConnectivityProbe(clientConn, initialBytes) {
				return
			}
			sess.BlockedCount.Add(1)
			rstClose(clientConn)
			return
		}
	} else {
		// TLS ClientHello
		host, matched = matchAnySNIDomain(hosts, domains)
		if !matched {
			// Allow tightly capped (24KB / 6s) HTTPS connectivity validation on port 443 only
			// while the user still has remaining quota so older Android Wi-Fi validates cleanly.
			if origPort == 443 && len(hosts) > 0 && isConnectivityProbeHost(hosts[0]) {
				p.mu.Lock()
				curSess, stillOK := p.sessions[ip]
				ust := p.state.Users[sess.Username]
				hasQuota := stillOK && curSess == sess && sess.VPNLock && ust != nil && ust.UsedBytes < ust.QuotaBytes
				p.mu.Unlock()
				if hasQuota {
					p.handleHTTPSConnectivityProbe(clientConn, ip, origIP, origPort, initialBytes)
					return
				}
			}
			sess.BlockedCount.Add(1)
			rstClose(clientConn)
			return
		}
	}

	p.mu.Lock()
	curSess, stillOK := p.sessions[ip]
	if !stillOK || curSess != sess || !sess.VPNLock {
		p.mu.Unlock()
		rstClose(clientConn)
		return
	}
	if ust := p.state.Users[sess.Username]; ust != nil && ust.UsedBytes >= ust.QuotaBytes {
		p.mu.Unlock()
		rstClose(clientConn)
		return
	}
	sess.LastSNI = host
	sess.LastSeen = time.Now()
	lim := p.getVPNLimiterLocked(sess.Username)
	budget := p.getUserBudgetLocked(sess.Username)
	p.mu.Unlock()

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	upConn, err := dialer.Dial("tcp4", net.JoinHostPort(origIP.String(), strconv.Itoa(int(origPort))))
	if err != nil {
		rstClose(clientConn)
		return
	}

	tuneTunnelTCPConn(clientConn, clientUserTimeoutMs)
	tuneTunnelTCPConn(upConn, upstreamUserTimeoutMs)

	p.mu.Lock()
	if curSess, stillOK := p.sessions[ip]; !stillOK || curSess != sess || !sess.VPNLock ||
		len(p.activeConns[ip])/2 >= maxTunnelsPerIP {
		p.mu.Unlock()
		rstClose(clientConn)
		_ = upConn.Close()
		return
	}
	if p.totalConns.Add(1) > effectiveMaxTotalTunnels {
		p.totalConns.Add(-1)
		p.mu.Unlock()
		rstClose(clientConn)
		_ = upConn.Close()
		return
	}
	p.trackConnLocked(ip, clientConn)
	p.trackConnLocked(ip, upConn)
	p.mu.Unlock()

	sess.ActiveTunnels.Add(1)
	defer func() {
		p.totalConns.Add(-1)
		sess.ActiveTunnels.Add(-1)
		p.untrackConn(ip, clientConn)
		p.untrackConn(ip, upConn)
		_ = clientConn.Close()
		_ = upConn.Close()
	}()

	initLen := len(initialBytes)
	if budget != nil && initLen > 0 {
		if budget.rem.Add(-int64(initLen)) < 0 {
			budget.rem.Add(int64(initLen))
			p.triggerQuotaCheck()
			rstClose(clientConn)
			rstClose(upConn)
			return
		}
		budget.inFlight.Add(int64(initLen))
	}
	_ = upConn.SetWriteDeadline(time.Now().Add(relayWriteTimeout))
	wn, err := upConn.Write(initialBytes)
	_ = upConn.SetWriteDeadline(time.Time{})
	if wn > 0 {
		sess.ProxyUp.Add(uint64(wn))
	}
	if budget != nil && initLen > 0 {
		budget.inFlight.Add(-int64(initLen))
		if wn < initLen {
			budget.rem.Add(int64(initLen - wn))
		}
	}
	if err != nil {
		rstClose(clientConn)
		rstClose(upConn)
		return
	}

	onExhaust := func() {
		rstClose(clientConn)
		rstClose(upConn)
		p.triggerQuotaCheck()
	}

	var halfClosed atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		switch relayCount(upConn, clientConn, &sess.ProxyUp, &lim.ul, budget, &halfClosed, onExhaust) {
		case relayEOF:
			halfClosed.Store(true)
			if tc, ok := upConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_ = upConn.SetReadDeadline(time.Now().Add(relayHalfCloseTTL))
		case relayNetErr:
			rstClose(clientConn)
			rstClose(upConn)
		}
	}()
	go func() {
		defer wg.Done()
		switch relayCount(clientConn, upConn, &sess.ProxyDn, &lim.dl, budget, &halfClosed, onExhaust) {
		case relayEOF:
			halfClosed.Store(true)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_ = clientConn.SetReadDeadline(time.Now().Add(relayHalfCloseTTL))
		case relayNetErr:
			rstClose(clientConn)
			rstClose(upConn)
		}
	}()
	wg.Wait()
}

// Transparent Speed Shaper for non-VPN users with down_mbps / up_mbps > 0
func (p *Portal) handleSpeedConn(clientConn net.Conn) {
	ip, _, err := net.SplitHostPort(clientConn.RemoteAddr().String())
	if err != nil {
		rstClose(clientConn)
		return
	}

	origIP, origPort, err := getOriginalDst(clientConn)
	if err != nil {
		p.logOrigDstErrorOnce(err) // speed-shaper-origdst
		rstClose(clientConn)
		return
	}
	if origPort == 0 || origIP.IsLoopback() || origIP.String() == p.cfg.RouterIP {
		rstClose(clientConn)
		return
	}

	p.mu.Lock()
	if p.totalConns.Load() >= effectiveMaxTotalTunnels || len(p.activeConns[ip])/2 >= maxTunnelsPerIP {
		p.mu.Unlock()
		rstClose(clientConn)
		return
	}
	sess, ok := p.sessions[ip]
	if !ok || sess.VPNLock {
		p.mu.Unlock()
		rstClose(clientConn)
		return
	}
	if ust := p.state.Users[sess.Username]; ust != nil && ust.UsedBytes >= ust.QuotaBytes {
		p.mu.Unlock()
		rstClose(clientConn)
		return
	}
	sess.LastSeen = time.Now()
	lim := p.getVPNLimiterLocked(sess.Username)
	budget := p.getUserBudgetLocked(sess.Username)
	p.mu.Unlock()

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	upConn, err := dialer.Dial("tcp4", net.JoinHostPort(origIP.String(), strconv.Itoa(int(origPort))))
	if err != nil {
		rstClose(clientConn)
		return
	}

	tuneTunnelTCPConn(clientConn, clientUserTimeoutMs)
	tuneTunnelTCPConn(upConn, upstreamUserTimeoutMs)

	p.mu.Lock()
	if curSess, stillOK := p.sessions[ip]; !stillOK || curSess != sess || sess.VPNLock ||
		len(p.activeConns[ip])/2 >= maxTunnelsPerIP {
		p.mu.Unlock()
		rstClose(clientConn)
		_ = upConn.Close()
		return
	}
	if p.totalConns.Add(1) > effectiveMaxTotalTunnels {
		p.totalConns.Add(-1)
		p.mu.Unlock()
		rstClose(clientConn)
		_ = upConn.Close()
		return
	}
	p.trackConnLocked(ip, clientConn)
	p.trackConnLocked(ip, upConn)
	p.mu.Unlock()

	defer func() {
		p.totalConns.Add(-1)
		p.untrackConn(ip, clientConn)
		p.untrackConn(ip, upConn)
		_ = clientConn.Close()
		_ = upConn.Close()
	}()

	onExhaust := func() {
		rstClose(clientConn)
		rstClose(upConn)
		p.triggerQuotaCheck()
	}

	var halfClosed atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		switch relayCount(upConn, clientConn, &sess.ProxyUp, &lim.ul, budget, &halfClosed, onExhaust) {
		case relayEOF:
			halfClosed.Store(true)
			if tc, ok := upConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_ = upConn.SetReadDeadline(time.Now().Add(relayHalfCloseTTL))
		case relayNetErr:
			rstClose(clientConn)
			rstClose(upConn)
		}
	}()
	go func() {
		defer wg.Done()
		switch relayCount(clientConn, upConn, &sess.ProxyDn, &lim.dl, budget, &halfClosed, onExhaust) {
		case relayEOF:
			halfClosed.Store(true)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_ = clientConn.SetReadDeadline(time.Now().Add(relayHalfCloseTTL))
		case relayNetErr:
			rstClose(clientConn)
			rstClose(upConn)
		}
	}()
	wg.Wait()
}
