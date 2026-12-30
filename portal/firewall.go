// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Clean public build: no personal MACs or device names hardcoded in binary.
// Device names are loaded exclusively from config.json -> "device_names".
var defaultKnownDevices = map[string]string{}

const (
	dnBlockTTL         = 3 * time.Minute
	maxLogBytes        = 256 * 1024 // 256 KB active + one .1 backup = 512 KB hard cap
	hostLookupCooldown = 2 * time.Minute
)

type fwActionKind int

const (
	fwAuth fwActionKind = iota
	fwRevoke
	fwClearDnBlock
	fwReapply
)

type fwAction struct {
	seq         uint64
	kind        fwActionKind
	ip          string
	mac         string
	vpnLock     bool
	speedShaped bool
	blockDn     bool
}

type fwSessionSnap struct {
	ip          string
	mac         string
	vpnLock     bool
	speedShaped bool
	downMbps    float64 // fwSessionSnap-rates
	upMbps      float64
}

type fwSetupSnap struct {
	lan          string
	routerIP     string
	listenPort   int
	vpnProxyPort int
	bypassMACs   []string
	blockedMACs  []string
	sessions     []fwSessionSnap
}

func runCmdTimeout(timeout time.Duration, bin string, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("command %s timed out after %v", bin, timeout)
	}
	return string(out), err
}

func runCmd(bin string, args ...string) (string, error) {
	return runCmdTimeout(25*time.Second, bin, args...)
}

func runIPT(args ...string) (string, error) {
	return runCmd("iptables", args...)
}

func delIPTAll(args ...string) {
	for i := 0; i < 16; i++ {
		if _, err := runIPT(args...); err != nil {
			break
		}
	}
}

// --- Layer-2 ARP Keepalive Probe (Root WE Vault -> Local Raw ARP -> Ping/TCP) & Kernel ARP Flush ---

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return *(*uint16)(unsafe.Pointer(&b[0]))
}

func probeARPGo(ipStr, expectedMAC, routerIPStr, lanIface string) (bool, error) {
	targetIP := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if targetIP == nil {
		return false, fmt.Errorf("invalid target IP")
	}
	if lanIface == "" {
		lanIface = "br0"
	}
	ifi, err := net.InterfaceByName(lanIface)
	if err != nil {
		return false, err
	}
	if len(ifi.HardwareAddr) != 6 {
		return false, fmt.Errorf("interface %s has invalid MAC", lanIface)
	}

	srcIP := net.ParseIP(strings.TrimSpace(routerIPStr)).To4()
	if srcIP == nil {
		if addrs, aerr := ifi.Addrs(); aerr == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if v4 := ipn.IP.To4(); v4 != nil {
						srcIP = v4
						break
					}
				}
			}
		}
	}
	if srcIP == nil {
		return false, fmt.Errorf("missing source IP on %s", lanIface)
	}

	var expMAC net.HardwareAddr
	if m := strings.TrimSpace(expectedMAC); m != "" {
		if parsed, perr := net.ParseMAC(m); perr == nil && len(parsed) == 6 {
			expMAC = parsed
		}
	}

	proto := htons(syscall.ETH_P_ARP)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(proto))
	if err != nil {
		return false, err
	}
	defer func() { _ = syscall.Close(fd) }()

	bindAddr := &syscall.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  ifi.Index,
	}
	if err := syscall.Bind(fd, bindAddr); err != nil {
		return false, err
	}

	tv := syscall.Timeval{Sec: 0, Usec: 250000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	bcastMAC := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	dstTargets := [][]byte{bcastMAC}
	if len(expMAC) == 6 {
		dstTargets = [][]byte{expMAC, bcastMAC}
	}

	var pkt [42]byte
	copy(pkt[6:12], ifi.HardwareAddr)
	pkt[12], pkt[13] = 0x08, 0x06
	pkt[14], pkt[15] = 0x00, 0x01
	pkt[16], pkt[17] = 0x08, 0x00
	pkt[18] = 6
	pkt[19] = 4
	pkt[20], pkt[21] = 0x00, 0x01
	copy(pkt[22:28], ifi.HardwareAddr)
	copy(pkt[28:32], srcIP)
	copy(pkt[38:42], targetIP)

	buf := make([]byte, 128)
	for _, dstMAC := range dstTargets {
		copy(pkt[0:6], dstMAC)
		dstLL := &syscall.SockaddrLinklayer{
			Protocol: proto,
			Ifindex:  ifi.Index,
			Halen:    6,
		}
		for i := 0; i < 6; i++ {
			dstLL.Addr[i] = dstMAC[i]
		}
		if err := syscall.Sendto(fd, pkt[:], 0, dstLL); err != nil {
			return false, err
		}

		deadline := time.Now().Add(650 * time.Millisecond)
		for time.Now().Before(deadline) {
			n, _, rerr := syscall.Recvfrom(fd, buf, 0)
			if rerr != nil {
				if rerr == syscall.EINTR || rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK {
					continue
				}
				break
			}
			if n >= 42 && buf[12] == 0x08 && buf[13] == 0x06 && buf[20] == 0x00 && buf[21] == 0x02 {
				if bytes.Equal(buf[28:32], targetIP) {
					if len(expMAC) == 6 {
						if bytes.Equal(buf[22:28], expMAC) {
							return true, nil
						}
					} else {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}

// Delegates real root Layer-2 ARP probe to WE Vault (10.0.0.2:9090/probe) since Vodafone runs uid=500
func (p *Portal) probeViaVault(ipStr, expectedMAC string) (alive bool, used bool) {
	if p.vaultURL == "" {
		return false, false
	}
	cli := p.probeClient
	if cli == nil {
		cli = p.vaultClient
	}
	if cli == nil {
		return false, false
	}
	u := fmt.Sprintf("%s/probe?ip=%s&mac=%s", p.vaultURL, url.QueryEscape(ipStr), url.QueryEscape(expectedMAC))
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return false, false
	}
	p.setVaultAuth(req)
	resp, err := cli.Do(req)
	if err != nil {
		return false, false
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if rerr != nil || resp.StatusCode != 200 {
		return false, false
	}
	var res struct {
		OK    bool `json:"ok"`
		Alive bool `json:"alive"`
	}
	if err := json.Unmarshal(body, &res); err != nil || !res.OK {
		return false, false
	}
	return res.Alive, true
}

func (p *Portal) probeHostAlive(ipStr, expectedMAC, routerIPStr, lanIface string) bool {
	if alive, used := p.probeViaVault(ipStr, expectedMAC); used {
		return alive
	}
	if alive, err := probeARPGo(ipStr, expectedMAC, routerIPStr, lanIface); err == nil {
		return alive
	}
	if _, err := runCmd("arping", "-c", "1", "-w", "1", "-I", lanIface, ipStr); err == nil {
		if expectedMAC == "" || strings.EqualFold(lookupMAC(ipStr), expectedMAC) {
			return true
		}
	}
	if _, err := runCmd("ping", "-c", "1", "-W", "1", ipStr); err == nil {
		if expectedMAC == "" || strings.EqualFold(lookupMAC(ipStr), expectedMAC) {
			return true
		}
	}
	if _, err := runCmd("ping", "-c", "1", "-T", "1", ipStr); err == nil {
		if expectedMAC == "" || strings.EqualFold(lookupMAC(ipStr), expectedMAC) {
			return true
		}
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort(ipStr, "62078"), 400*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return expectedMAC == "" || strings.EqualFold(lookupMAC(ipStr), expectedMAC)
	}
	if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return expectedMAC == "" || strings.EqualFold(lookupMAC(ipStr), expectedMAC)
	}
	return false
}

// Kernel struct arpreq (68 bytes on both 32-bit ARM and 64-bit Linux)
type linuxArpReq struct {
	PaFamily uint16
	PaPort   uint16
	PaAddr   [4]byte
	PaZero   [8]byte
	Ha       [16]byte
	Flags    int32
	Netmask  [16]byte
	Dev      [16]byte
}

func flushARPIoctl(ipStr, lanIface string) error {
	ip4 := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip4 == nil {
		return fmt.Errorf("invalid IP")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()

	const siocDARP = 0x8955
	var req linuxArpReq
	req.PaFamily = syscall.AF_INET
	copy(req.PaAddr[:], ip4)
	if lanIface != "" {
		n := len(lanIface)
		if n > 15 {
			n = 15
		}
		copy(req.Dev[:n], lanIface)
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(siocDARP), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return errno
	}
	return nil
}

func flushARP(ipStr, lanIface string) {
	if err := flushARPIoctl(ipStr, lanIface); err == nil || err == syscall.ENXIO || err == syscall.ENOENT {
		return
	}
	if lanIface != "" {
		_, _ = runCmd("ip", "neigh", "del", ipStr, "dev", lanIface)
	}
	_, _ = runCmd("arp", "-d", ipStr)
}

// --- Multi-Vendor Hardware Offload Disabler (ZXIC FFE + Broadcom FC + MTK/EcoNet + FastNAT) ---

func (p *Portal) disableHardwareOffload() {
	p.mu.Lock()
	plan := p.offloadPlan
	p.mu.Unlock()
	if len(plan) > 0 {
		runOffloadSteps(plan, false)
		return
	}
	// Fallback for direct invocation before probe
	_ = os.WriteFile("/proc/zte/sys/ffe/ffeinfo", []byte("0\n"), 0644)
	for _, c := range []string{
		"npu 0", "ipv4_tcp 0", "ipv4_udp 0", "ipv4_mc 0",
		"ipv4_raw 0", "ipv6_tcp 0", "ipv6_udp 0", "local 0",
	} {
		_ = os.WriteFile("/proc/zte/sys/ffe/cmd", []byte(c+"\n"), 0644)
	}
}

func (p *Portal) detectWANIface() string {
	if raw, err := os.ReadFile("/proc/net/route"); err == nil {
		if w := parseProcNetRouteDefault(string(raw)); w != "" {
			return w
		}
	}
	out, err := runCmd("route", "-n")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 8 && f[0] == "0.0.0.0" {
				return f[len(f)-1]
			}
		}
	}
	if data, err := os.ReadFile("/proc/net/dev"); err == nil {
		if w := parseProcNetDevWANFallback(string(data), p.cfg.LanIface); w != "" {
			return w
		}
	}
	return ""
}

func (p *Portal) ensureDefaultRoute() {
	if raw, err := os.ReadFile("/proc/net/route"); err == nil {
		if w := parseProcNetRouteDefault(string(raw)); w != "" {
			p.mu.Lock()
			p.wanIface = w
			p.caps.WANIface = w
			p.mu.Unlock()
			return
		}
	}
	out, err := runCmd("route", "-n")
	if err == nil && strings.Contains(out, "\n0.0.0.0 ") {
		if w := p.detectWANIface(); w != "" {
			p.mu.Lock()
			p.wanIface = w
			p.caps.WANIface = w
			p.mu.Unlock()
		}
		return
	}
	ifOut, err := runCmd("ifconfig")
	if err != nil {
		return
	}
	for _, line := range strings.Split(ifOut, "\n") {
		if strings.HasPrefix(line, "ppp") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				ifn := strings.TrimSuffix(fields[0], ":")
				_, _ = runCmd("route", "add", "default", "dev", ifn)
				p.mu.Lock()
				p.wanIface = ifn
				p.caps.WANIface = ifn
				p.logEventLocked("vf", "firewall", "warn", "استعادة المسار الافتراضي للإنترنت (Default Route)", "Interface: "+ifn)
				p.mu.Unlock()
				log.Printf("Watchdog restored default route via %s", ifn)
				return
			}
		}
	}
}

// --- Device Name Resolution (config.json -> Vault Auto-Static DHCP -> ZTE Hostnames) ---

func (p *Portal) initDeviceNames() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for m, n := range defaultKnownDevices {
		p.devNames[strings.ToUpper(m)] = n
	}
	for m, n := range p.cfg.DeviceNames {
		if strings.TrimSpace(m) != "" && strings.TrimSpace(n) != "" {
			p.devNames[strings.ToUpper(strings.TrimSpace(m))] = cleanName(n)
		}
	}
}

func (p *Portal) syncDHCPHostnamesFromVault() {
	if p.vaultURL == "" {
		return
	}
	data, code, err := p.vaultGet("/dhcp")
	if err != nil || code != 200 {
		return
	}
	var resp struct {
		OK     bool `json:"ok"`
		Leases []struct {
			MAC      string `json:"mac"`
			Hostname string `json:"hostname"`
		} `json:"leases"`
	}
	if err := json.Unmarshal(data, &resp); err != nil || !resp.OK {
		return
	}
	p.mu.Lock()
	if p.dhcpHosts == nil {
		p.dhcpHosts = make(map[string]string)
	}
	for _, l := range resp.Leases {
		m := strings.ToUpper(strings.TrimSpace(l.MAC))
		h := cleanName(l.Hostname)
		if m != "" && h != "" && h != "Unknown" {
			p.dhcpHosts[m] = h
		}
	}
	p.mu.Unlock()
}

func lookupMAC(ip string) string {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return ""
	}
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == ip && f[3] != "00:00:00:00:00:00" {
			return strings.ToUpper(f[3])
		}
	}
	return ""
}

func lookupZTEHostnameByMAC(mac string) string {
	macUp := strings.ToUpper(strings.TrimSpace(mac))
	if raw, err := os.ReadFile("/var/tmp/hostnames"); err == nil {
		for _, ln := range strings.Split(string(raw), "\n") {
			if strings.Contains(strings.ToUpper(ln), macUp) {
				for _, tok := range strings.Fields(ln) {
					u := strings.ToUpper(tok)
					if u != macUp && !strings.Contains(tok, ".") && !strings.Contains(tok, ":") && len(tok) > 1 {
						return cleanName(tok)
					}
				}
			}
		}
	}
	if out, err := runCmd("sendcmd", "1", "DB", "p", "DHCPSHostInfo"); err == nil {
		var curMAC, curHost string
		for _, ln := range strings.Split(out, "\n") {
			if strings.Contains(ln, "<Row ") {
				if strings.EqualFold(curMAC, macUp) && curHost != "" {
					return cleanName(curHost)
				}
				curMAC, curHost = "", ""
			} else if strings.Contains(ln, `name="MACAddr"`) || strings.Contains(ln, `name="MacAddr"`) {
				curMAC = extractXMLVal(ln)
			} else if strings.Contains(ln, `name="HostName"`) {
				curHost = extractXMLVal(ln)
			}
		}
		if strings.EqualFold(curMAC, macUp) && curHost != "" {
			return cleanName(curHost)
		}
	}
	return ""
}

func extractXMLVal(line string) string {
	key := `val="`
	i := strings.Index(line, key)
	if i < 0 {
		return ""
	}
	rest := line[i+len(key):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:j])
}

// lookupAndCacheDeviceName resolves a MAC hostname outside p.mu.Lock() (with negative caching)
// so sendcmd subprocesses never stall HTTP, accounting, or VPN/SNI goroutines.
func (p *Portal) lookupAndCacheDeviceName(mac string) string {
	m := strings.ToUpper(strings.TrimSpace(mac))
	if m == "" || m == "00:00:00:00:00:00" {
		return ""
	}
	now := time.Now()
	p.mu.Lock()
	if n, ok := p.devNames[m]; ok && n != "" {
		p.mu.Unlock()
		return n
	}
	if p.dhcpHosts != nil {
		if n, ok := p.dhcpHosts[m]; ok && n != "" && n != "Unknown" {
			p.devNames[m] = n
			p.mu.Unlock()
			return n
		}
	}
	if p.dryRun {
		p.mu.Unlock()
		return ""
	}
	if p.hostLookupTried == nil {
		p.hostLookupTried = make(map[string]time.Time)
	}
	if last, ok := p.hostLookupTried[m]; ok && now.Sub(last) < hostLookupCooldown {
		p.mu.Unlock()
		return ""
	}
	if len(p.hostLookupTried) > 256 {
		for k, t := range p.hostLookupTried {
			if now.Sub(t) >= hostLookupCooldown {
				delete(p.hostLookupTried, k)
			}
		}
	}
	p.hostLookupTried[m] = now
	p.mu.Unlock()

	n := lookupZTEHostnameByMAC(m)
	if n == "" || n == "Unknown" {
		return ""
	}
	p.mu.Lock()
	if _, exists := p.devNames[m]; !exists {
		p.devNames[m] = n
	}
	for _, s := range p.sessions {
		if strings.EqualFold(s.MAC, m) && (s.DeviceName == "" || s.DeviceName == s.Username || s.DeviceName == "Unknown") {
			s.DeviceName = n
		}
	}
	if ck, ok := p.state.Cookies[m]; ok && ck != nil && (ck.DeviceName == "" || ck.DeviceName == ck.Username || ck.DeviceName == "Unknown") {
		ck.DeviceName = n
		p.stateDirty = true
	}
	p.mu.Unlock()
	return n
}

// Pure in-memory lookup only: never executes sendcmd or disk I/O while p.mu is held.
func (p *Portal) resolveDeviceNameLocked(mac, fallbackUser string) string {
	m := strings.ToUpper(strings.TrimSpace(mac))
	if n, ok := p.devNames[m]; ok && n != "" {
		return n
	}
	if p.dhcpHosts != nil {
		if n, ok := p.dhcpHosts[m]; ok && n != "" && n != "Unknown" {
			p.devNames[m] = n
			return n
		}
	}
	if fallbackUser != "" {
		return fallbackUser
	}
	return "Unknown"
}

// --- iptables Setup & Serialized Out-of-Lock Queue Engine ---

func (p *Portal) readAcctCounters() (upMap, dnMap map[string]uint64) {
	if p.dryRun {
		return nil, nil
	}
	p.mu.Lock()
	hasDirect := false
	for _, s := range p.sessions {
		if !s.VPNLock {
			hasDirect = true
			break
		}
	}
	p.mu.Unlock()
	if !hasDirect {
		return nil, nil
	}
	upMap = readChainBytes("DOCARA_ACCT_UP", false)
	dnMap = readChainBytes("DOCARA_ACCT_DN", true)
	return upMap, dnMap
}

func (p *Portal) snapshotFWConfigLocked(includeSessions bool) fwSetupSnap {
	bypass := make([]string, len(p.cfg.BypassMACs))
	copy(bypass, p.cfg.BypassMACs)
	blocked := make([]string, len(p.cfg.BlockedMACs))
	copy(blocked, p.cfg.BlockedMACs)
	snap := fwSetupSnap{
		lan:          p.cfg.LanIface,
		routerIP:     p.cfg.RouterIP,
		listenPort:   p.cfg.ListenPort,
		vpnProxyPort: p.cfg.VPNProxyPort,
		bypassMACs:   bypass,
		blockedMACs:  blocked,
	}
	if includeSessions {
		snap.sessions = make([]fwSessionSnap, 0, len(p.sessions))
		for _, s := range p.sessions {
			var dnM, upM float64
			if ucfg, _, _, _, ok := p.lookupAccountLocked(s.Username); ok {
				dnM, upM = ucfg.DownMbps, ucfg.UpMbps
			}
			snap.sessions = append(snap.sessions, fwSessionSnap{
				ip:          s.IP,
				mac:         s.MAC,
				vpnLock:     s.VPNLock,
				speedShaped: s.SpeedShaped,
				downMbps:    dnM,
				upMbps:      upM,
			})
		}
	}
	return snap
}

func (p *Portal) enqueueFWAuthLocked(ip, mac string, vpnLock, speedShaped bool) {
	delete(p.blockedDnIPs, ip)
	if p.dryRun {
		return
	}
	p.fwSeq++
	p.fwQueue = append(p.fwQueue, fwAction{
		seq:         p.fwSeq,
		kind:        fwAuth,
		ip:          ip,
		mac:         mac,
		vpnLock:     vpnLock,
		speedShaped: speedShaped,
	})
}

func (p *Portal) enqueueFWRevokeLocked(ip, mac string, blockDownload bool) {
	if blockDownload {
		if p.blockedDnIPs == nil {
			p.blockedDnIPs = make(map[string]time.Time)
		}
		p.blockedDnIPs[ip] = time.Now()
	} else {
		delete(p.blockedDnIPs, ip)
	}
	if p.dryRun {
		return
	}
	p.fwSeq++
	p.fwQueue = append(p.fwQueue, fwAction{
		seq:     p.fwSeq,
		kind:    fwRevoke,
		ip:      ip,
		mac:     mac,
		blockDn: blockDownload,
	})
}

func (p *Portal) enqueueFWClearDnBlockLocked(ip string) {
	delete(p.blockedDnIPs, ip)
	if p.dryRun || ip == "" {
		return
	}
	p.fwSeq++
	p.fwQueue = append(p.fwQueue, fwAction{
		seq:  p.fwSeq,
		kind: fwClearDnBlock,
		ip:   ip,
	})
}

func (p *Portal) enqueueFWReapplyLocked() {
	if p.dryRun {
		return
	}
	p.fwSeq++
	p.fwQueue = append(p.fwQueue, fwAction{
		seq:  p.fwSeq,
		kind: fwReapply,
	})
}

// drainFW executes queued iptables actions strictly in FIFO order under p.fwMu
// while p.mu is unlocked, preventing subprocess stalls across HTTP/VPN goroutines.
func (p *Portal) drainFW() {
	if p.dryRun {
		return
	}
	p.fwMu.Lock()
	defer p.fwMu.Unlock()

	for {
		p.mu.Lock()
		if len(p.fwQueue) == 0 {
			p.mu.Unlock()
			return
		}
		act := p.fwQueue[0]
		p.fwQueue[0] = fwAction{}
		p.fwQueue = p.fwQueue[1:]
		if len(p.fwQueue) == 0 {
			p.fwQueue = nil
		}
		snap := p.snapshotFWConfigLocked(act.kind == fwReapply)
		var actDnMbps, actUpMbps float64
		if act.kind == fwAuth {
			if s := p.sessions[act.ip]; s != nil {
				if ucfg, _, _, _, ok := p.lookupAccountLocked(s.Username); ok {
					actDnMbps, actUpMbps = ucfg.DownMbps, ucfg.UpMbps
					s.AppliedDownMbps = actDnMbps
					s.AppliedUpMbps = actUpMbps
				}
			}
		}
		p.mu.Unlock()

		switch act.kind {
		case fwAuth:
			p.authorizeIPTablesFW(snap, act.ip, act.mac, act.vpnLock, act.speedShaped, actDnMbps, actUpMbps)
		case fwRevoke:
			p.revokeIPTablesFW(snap, act.ip, act.mac, act.blockDn)
		case fwClearDnBlock:
			delIPTAll("-D", "DOCARA_FWD_DN", "-d", act.ip, "-j", "DROP")
		case fwReapply:
			if err := p.setupIptablesFW(snap); err == nil {
				p.mu.Lock()
				p.blockedDnIPs = make(map[string]time.Time)
				for _, ss := range snap.sessions {
					if s := p.sessions[ss.ip]; s != nil && strings.EqualFold(s.MAC, ss.mac) {
						s.LastIPTUp = 0
						s.LastIPTDn = 0
						s.AppliedDownMbps = ss.downMbps
						s.AppliedUpMbps = ss.upMbps
					}
				}
				p.mu.Unlock()
				for _, ss := range snap.sessions {
					p.authorizeIPTablesFW(snap, ss.ip, ss.mac, ss.vpnLock, ss.speedShaped, ss.downMbps, ss.upMbps)
				}
			}
		}
	}
}

func (p *Portal) cleanupIptables() {
	p.mu.Lock()
	lan := p.cfg.LanIface
	p.fwQueue = nil
	p.mu.Unlock()

	p.fwMu.Lock()
	defer p.fwMu.Unlock()
	p.cleanupIptablesFW(lan)
}

func (p *Portal) cleanupIptablesFW(lan string) {
	delIPTAll("-D", "INPUT", "-i", lan, "-j", "DOCARA_IN")
	_, _ = runIPT("-F", "DOCARA_IN")
	_, _ = runIPT("-X", "DOCARA_IN")

	delIPTAll("-t", "nat", "-D", "PREROUTING", "-i", lan, "-j", "DOCARA_NAT")
	_, _ = runIPT("-t", "nat", "-F", "DOCARA_NAT")
	_, _ = runIPT("-t", "nat", "-X", "DOCARA_NAT")

	delIPTAll("-D", "FORWARD", "-i", lan, "!", "-o", lan, "-j", "DOCARA_FWD")
	delIPTAll("-D", "FORWARD", "-o", lan, "!", "-i", lan, "-j", "DOCARA_FWD_DN")
	delIPTAll("-D", "FORWARD", "-i", lan, "!", "-o", lan, "-j", "DOCARA_ACCT_UP")
	delIPTAll("-D", "FORWARD", "-o", lan, "!", "-i", lan, "-j", "DOCARA_ACCT_DN")

	for _, ch := range []string{"DOCARA_FWD", "DOCARA_FWD_DN", "DOCARA_ACCT_UP", "DOCARA_ACCT_DN"} {
		_, _ = runIPT("-F", ch)
	}
	for _, ch := range []string{"DOCARA_FWD", "DOCARA_FWD_DN", "DOCARA_ACCT_UP", "DOCARA_ACCT_DN"} {
		_, _ = runIPT("-X", ch)
	}
	p.fwExtraRules = nil
	p.cleanupIPv6GuardFW(lan)
}

func (p *Portal) setupIptables() error {
	p.mu.Lock()
	snap := p.snapshotFWConfigLocked(false)
	p.blockedDnIPs = make(map[string]time.Time)
	p.mu.Unlock()

	p.fwMu.Lock()
	defer p.fwMu.Unlock()
	return p.setupIptablesFW(snap)
}

func (p *Portal) setupIptablesFW(snap fwSetupSnap) error {
	p.cleanupIptablesFW(snap.lan)

	lan := snap.lan
	port := strconv.Itoa(snap.listenPort)
	vpnPort := strconv.Itoa(snap.vpnProxyPort)
	speedPort := strconv.Itoa(snap.vpnProxyPort + 1)

	_, _ = runIPT("-N", "DOCARA_IN")
	_, _ = runIPT("-A", "DOCARA_IN", "-p", "tcp", "--dport", port, "-j", "ACCEPT")
	_, _ = runIPT("-A", "DOCARA_IN", "-p", "tcp", "--dport", vpnPort, "-j", "ACCEPT")
	_, _ = runIPT("-A", "DOCARA_IN", "-p", "tcp", "--dport", speedPort, "-j", "ACCEPT")
	_, _ = runIPT("-I", "INPUT", "1", "-i", lan, "-j", "DOCARA_IN")

	if out, err := runIPT("-t", "nat", "-N", "DOCARA_NAT"); err != nil {
		return fmt.Errorf("create DOCARA_NAT: %v (%s)", err, out)
	}
	natIdx := 1
	if _, err := runIPT("-t", "nat", "-A", "DOCARA_NAT", "-d", snap.routerIP, "-j", "RETURN"); err == nil {
		natIdx++
	}
	if lanSub := getLANSubnet24(snap.routerIP); lanSub != "" {
		if _, err := runIPT("-t", "nat", "-A", "DOCARA_NAT", "-d", lanSub, "-j", "RETURN"); err == nil {
			natIdx++
		}
	}
	if _, err := runIPT("-t", "nat", "-A", "DOCARA_NAT", "-p", "tcp", "--dport", "53", "-j", "RETURN"); err == nil {
		natIdx++
	}
	seenNatBypass := make(map[string]bool)
	for _, mac := range snap.bypassMACs {
		mac = strings.ToUpper(strings.TrimSpace(mac))
		if mac != "" && !seenNatBypass[mac] {
			seenNatBypass[mac] = true
			if _, err := runIPT("-t", "nat", "-A", "DOCARA_NAT", "-m", "mac", "--mac-source", mac, "-j", "RETURN"); err == nil {
				natIdx++
			}
		}
	}
	p.natInsertIdx = natIdx
	_, _ = runIPT("-t", "nat", "-A", "DOCARA_NAT", "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", port)
	if out, err := runIPT("-t", "nat", "-I", "PREROUTING", "1", "-i", lan, "-j", "DOCARA_NAT"); err != nil {
		return fmt.Errorf("hook PREROUTING: %v (%s)", err, out)
	}

	for _, ch := range []string{"DOCARA_ACCT_UP", "DOCARA_ACCT_DN", "DOCARA_FWD", "DOCARA_FWD_DN"} {
		if out, err := runIPT("-N", ch); err != nil {
			return fmt.Errorf("create %s: %v (%s)", ch, err, out)
		}
	}

	fwdIdx := 1
	seenFwdBlock := make(map[string]bool)
	for _, mac := range snap.blockedMACs {
		mac = strings.ToUpper(strings.TrimSpace(mac))
		if mac != "" && !seenFwdBlock[mac] {
			seenFwdBlock[mac] = true
			if _, err := runIPT("-A", "DOCARA_FWD", "-m", "mac", "--mac-source", mac, "-j", "DROP"); err == nil {
				fwdIdx++
			}
		}
	}
	if _, err := runIPT("-A", "DOCARA_FWD", "-p", "udp", "--dport", "53", "-j", "ACCEPT"); err == nil {
		fwdIdx++
	}
	if _, err := runIPT("-A", "DOCARA_FWD", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"); err == nil {
		fwdIdx++
	}
	seenFwdBypass := make(map[string]bool)
	for _, mac := range snap.bypassMACs {
		mac = strings.ToUpper(strings.TrimSpace(mac))
		if mac != "" && !seenFwdBypass[mac] {
			seenFwdBypass[mac] = true
			if _, err := runIPT("-A", "DOCARA_FWD", "-m", "mac", "--mac-source", mac, "-j", "ACCEPT"); err == nil {
				fwdIdx++
			}
		}
	}
	p.fwdInsertIdx = fwdIdx

	if p.caps.IPTRejectOK {
		if _, err := runIPT("-A", "DOCARA_FWD", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"); err != nil {
			if _, err2 := runIPT("-A", "DOCARA_FWD", "-p", "tcp", "-j", "REJECT"); err2 != nil {
				_, _ = runIPT("-A", "DOCARA_FWD", "-p", "tcp", "-j", "DROP")
			}
		}
		if _, err := runIPT("-A", "DOCARA_FWD", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"); err != nil {
			if _, err2 := runIPT("-A", "DOCARA_FWD", "-j", "REJECT"); err2 != nil {
				_, _ = runIPT("-A", "DOCARA_FWD", "-j", "DROP")
			}
		}
	} else {
		_, _ = runIPT("-A", "DOCARA_FWD", "-j", "DROP")
	}

	fwdDnIdx := 1
	if _, err := runIPT("-A", "DOCARA_FWD_DN", "-p", "udp", "--sport", "53", "-j", "ACCEPT"); err == nil {
		fwdDnIdx++
	}
	if _, err := runIPT("-A", "DOCARA_FWD_DN", "-p", "tcp", "--sport", "53", "-j", "ACCEPT"); err == nil {
		fwdDnIdx++
	}
	p.fwdDnInsertIdx = fwdDnIdx
	_, _ = runIPT("-A", "DOCARA_FWD_DN", "-j", "DOCARA_ACCT_DN")

	_, _ = runIPT("-I", "FORWARD", "1", "-o", lan, "!", "-i", lan, "-j", "DOCARA_FWD_DN")
	_, _ = runIPT("-I", "FORWARD", "1", "-i", lan, "!", "-o", lan, "-j", "DOCARA_FWD")
	p.setupIPv6GuardFW(snap)
	return nil
}

func (p *Portal) cleanupExpiredDownloadBlocksLocked(bypassIPs map[string]bool) {
	if p.dryRun || len(p.blockedDnIPs) == 0 {
		return
	}
	now := time.Now()
	for ip, since := range p.blockedDnIPs {
		if _, active := p.sessions[ip]; active {
			delete(p.blockedDnIPs, ip)
			continue
		}
		if (bypassIPs != nil && bypassIPs[ip]) || now.Sub(since) >= dnBlockTTL {
			p.enqueueFWClearDnBlockLocked(ip)
		}
	}
}

func (p *Portal) trackExtraFWRule(ip string, delArgs []string) {
	if p.fwExtraRules == nil {
		p.fwExtraRules = make(map[string][][]string)
	}
	cp := make([]string, len(delArgs))
	copy(cp, delArgs)
	p.fwExtraRules[ip] = append(p.fwExtraRules[ip], cp)
}

func (p *Portal) insertTrackedIPT(ip, table, chain, pos string, spec ...string) error {
	var ins []string
	var del []string
	if table != "" {
		ins = append(ins, "-t", table)
		del = append(del, "-t", table)
	}
	ins = append(ins, "-I", chain, pos)
	ins = append(ins, spec...)
	del = append(del, "-D", chain)
	del = append(del, spec...)
	if _, err := runIPT(ins...); err != nil {
		return err
	}
	p.trackExtraFWRule(ip, del)
	return nil
}

func (p *Portal) buildSrcMatch(ip, mac string) []string {
	if p.caps.IPTMacMatchOK && mac != "" {
		return []string{"-s", ip, "-m", "mac", "--mac-source", mac}
	}
	return []string{"-s", ip}
}

func (p *Portal) authorizeIPTablesFW(snap fwSetupSnap, ip, mac string, vpnLock, speedShaped bool, downMbps, upMbps float64) {
	if p.dryRun {
		return
	}
	p.revokeIPTablesFW(snap, ip, mac, false)

	vpnPort := strconv.Itoa(snap.vpnProxyPort)
	speedPort := strconv.Itoa(snap.vpnProxyPort + 1)

	natIdx := p.natInsertIdx
	if natIdx < 1 {
		natIdx = 3
	}
	fwdIdx := p.fwdInsertIdx
	if fwdIdx < 1 {
		fwdIdx = 3
	}
	fwdDnIdx := p.fwdDnInsertIdx
	if fwdDnIdx < 1 {
		fwdDnIdx = 3
	}
	natPos := strconv.Itoa(natIdx)
	fwdPos := strconv.Itoa(fwdIdx)
	fwdDnPos := strconv.Itoa(fwdDnIdx)

	srcMatch := p.buildSrcMatch(ip, mac)
	withSrc := func(extra ...string) []string {
		out := make([]string, 0, len(srcMatch)+len(extra))
		out = append(out, srcMatch...)
		out = append(out, extra...)
		return out
	}

	if vpnLock {
		if err := p.insertTrackedIPT(ip, "nat", "DOCARA_NAT", natPos, withSrc("-p", "tcp", "-j", "REDIRECT", "--to-ports", vpnPort)...); err != nil {
			log.Printf("WARNING: VPN REDIRECT rule failed for %s: %v", ip, err)
		}
		_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-p", "udp", "--dport", "123", "-j", "ACCEPT")...)
		_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD_DN", fwdDnPos, "-d", ip, "-j", "DROP")
		_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD_DN", fwdDnPos, "-d", ip, "-p", "udp", "--sport", "123", "-j", "ACCEPT")
	} else if speedShaped {
		_, _ = runIPT("-A", "DOCARA_ACCT_UP", "-s", ip, "-j", "ACCEPT")
		_, _ = runIPT("-A", "DOCARA_ACCT_DN", "-d", ip, "-j", "RETURN")

		useRedirect := p.caps.IPTRedirectOK
		if useRedirect {
			if err := p.insertTrackedIPT(ip, "nat", "DOCARA_NAT", natPos, withSrc("-p", "tcp", "-j", "REDIRECT", "--to-ports", speedPort)...); err != nil {
				log.Printf("WARNING: Speed REDIRECT failed for %s (%v); attempting kernel hashlimit fallback", ip, err)
				useRedirect = false
			}
		}

		if useRedirect {
			// Go-Shaper path: TCP -> :8444 transparent proxy; QUIC UDP 443 blocked (REJECT->DROP);
			// other UDP capped via single --hashlimit-above DROP rule when supported.
			_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-p", "icmp", "-j", "DOCARA_ACCT_UP")...)
			_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-p", "udp", "-j", "DOCARA_ACCT_UP")...)
			if upMbps > 0 && p.caps.IPTHashlimitMode != "" {
				if rate, burst := computeHashlimitRate(upMbps, p.caps.IPTHashlimitMode); rate != "" {
					_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc(
						"-p", "udp", "-m", "hashlimit",
						"--hashlimit-above", rate, "--hashlimit-burst", burst,
						"--hashlimit-mode", "srcip", "--hashlimit-name", makeHashlimitName("ul", ip),
						"-j", "DROP",
					)...)
				}
			}
			// Block QUIC (UDP 443) so HTTP/3 falls back cleanly to TCP Go-Shaper; fail-safe REJECT -> DROP
			if p.caps.IPTRejectOK {
				if err := p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-p", "udp", "--dport", "443", "-j", "REJECT")...); err != nil {
					_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-p", "udp", "--dport", "443", "-j", "DROP")...)
				}
			} else {
				_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-p", "udp", "--dport", "443", "-j", "DROP")...)
			}
			if downMbps > 0 && p.caps.IPTHashlimitMode != "" {
				if rate, burst := computeHashlimitRate(downMbps, p.caps.IPTHashlimitMode); rate != "" {
					_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD_DN", fwdDnPos,
						"-d", ip, "-p", "udp", "-m", "hashlimit",
						"--hashlimit-above", rate, "--hashlimit-burst", burst,
						"--hashlimit-mode", "dstip", "--hashlimit-name", makeHashlimitName("dl", ip),
						"-j", "DROP",
					)
				}
			}
			_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD_DN", fwdDnPos, "-d", ip, "-p", "udp", "--sport", "443", "-j", "DROP")
		} else {
			// Kernel Fallback Shaper path when router lacks nat REDIRECT
			_ = p.insertTrackedIPT(ip, "nat", "DOCARA_NAT", natPos, withSrc("-j", "RETURN")...)
			_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-j", "DOCARA_ACCT_UP")...)
			if upMbps > 0 && p.caps.IPTHashlimitMode != "" {
				if rate, burst := computeHashlimitRate(upMbps, p.caps.IPTHashlimitMode); rate != "" {
					_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc(
						"-m", "hashlimit",
						"--hashlimit-above", rate, "--hashlimit-burst", burst,
						"--hashlimit-mode", "srcip", "--hashlimit-name", makeHashlimitName("ul", ip),
						"-j", "DROP",
					)...)
				}
			}
			if downMbps > 0 && p.caps.IPTHashlimitMode != "" {
				if rate, burst := computeHashlimitRate(downMbps, p.caps.IPTHashlimitMode); rate != "" {
					_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD_DN", fwdDnPos,
						"-d", ip, "-m", "hashlimit",
						"--hashlimit-above", rate, "--hashlimit-burst", burst,
						"--hashlimit-mode", "dstip", "--hashlimit-name", makeHashlimitName("dl", ip),
						"-j", "DROP",
					)
				}
			}
		}
	} else {
		_, _ = runIPT("-A", "DOCARA_ACCT_UP", "-s", ip, "-j", "ACCEPT")
		_, _ = runIPT("-A", "DOCARA_ACCT_DN", "-d", ip, "-j", "RETURN")
		_ = p.insertTrackedIPT(ip, "nat", "DOCARA_NAT", natPos, withSrc("-j", "RETURN")...)
		_ = p.insertTrackedIPT(ip, "", "DOCARA_FWD", fwdPos, withSrc("-j", "DOCARA_ACCT_UP")...)
	}
}

func (p *Portal) revokeIPTablesFW(snap fwSetupSnap, ip, mac string, blockDownload bool) {
	if p.dryRun {
		return
	}
	if p.fwExtraRules != nil {
		if tracked := p.fwExtraRules[ip]; len(tracked) > 0 {
			for i := len(tracked) - 1; i >= 0; i-- {
				delIPTAll(tracked[i]...)
			}
			delete(p.fwExtraRules, ip)
		}
	}

	vpnPort := strconv.Itoa(snap.vpnProxyPort)
	speedPort := strconv.Itoa(snap.vpnProxyPort + 1)

	natRules := [][]string{
		{"-t", "nat", "-D", "DOCARA_NAT", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "RETURN"},
		{"-t", "nat", "-D", "DOCARA_NAT", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "tcp", "-j", "REDIRECT", "--to-ports", vpnPort},
		{"-t", "nat", "-D", "DOCARA_NAT", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "tcp", "-j", "REDIRECT", "--to-ports", speedPort},
	}
	for _, args := range natRules {
		delIPTAll(args...)
	}

	fwdRules := [][]string{
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "DOCARA_ACCT_UP"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "ACCEPT"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "udp", "--dport", "123", "-j", "ACCEPT"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "udp", "--dport", "443", "-j", "REJECT"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "udp", "--dport", "443", "-j", "DROP"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "udp", "-j", "DOCARA_ACCT_UP"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "udp", "-j", "ACCEPT"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "icmp", "-j", "DOCARA_ACCT_UP"},
		{"-D", "DOCARA_FWD", "-s", ip, "-m", "mac", "--mac-source", mac, "-p", "icmp", "-j", "ACCEPT"},
		{"-D", "DOCARA_FWD_DN", "-d", ip, "-p", "udp", "--sport", "123", "-j", "ACCEPT"},
		{"-D", "DOCARA_FWD_DN", "-d", ip, "-p", "udp", "--sport", "443", "-j", "DROP"},
		{"-D", "DOCARA_FWD_DN", "-d", ip, "-j", "DROP"},
	}
	for _, args := range fwdRules {
		delIPTAll(args...)
	}

	if blockDownload {
		fwdDnIdx := p.fwdDnInsertIdx
		if fwdDnIdx < 1 {
			fwdDnIdx = 3
		}
		_, _ = runIPT("-I", "DOCARA_FWD_DN", strconv.Itoa(fwdDnIdx), "-d", ip, "-j", "DROP")
	}

	acctRules := [][]string{
		{"-D", "DOCARA_ACCT_UP", "-s", ip, "-j", "ACCEPT"},
		{"-D", "DOCARA_ACCT_UP", "-s", ip, "-j", "RETURN"},
		{"-D", "DOCARA_ACCT_DN", "-d", ip, "-j", "RETURN"},
	}
	for _, args := range acctRules {
		delIPTAll(args...)
	}
}

// --- Unified Go Token-Bucket QoS & Live Policy Sync Engine ---

func (p *Portal) initQoS() {
	var wan string
	if !p.dryRun {
		wan = p.detectWANIface()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dryRun {
		p.qosEngine = "dry-run"
		return
	}
	p.wanIface = wan
	p.caps.WANIface = wan
	p.qosEngine = formatAdaptiveQoSLabel(p.caps, p.cfg.VPNProxyPort)
	for uname, ucfg := range p.usersCfg {
		p.updateVPNLimiterLocked(uname, ucfg.DownMbps, ucfg.UpMbps)
	}
	for code, v := range p.vouchers {
		if v != nil {
			p.updateVPNLimiterLocked(code, v.DownMbps, v.UpMbps)
		}
	}
}

func (p *Portal) syncUserPolicyLocked(uname string, upMap, dnMap map[string]uint64) {
	ucfg, _, _, _, ok := p.lookupAccountLocked(uname)
	if !ok {
		return
	}
	p.updateVPNLimiterLocked(uname, ucfg.DownMbps, ucfg.UpMbps)
	wantShaped := !ucfg.VPNLock && (ucfg.DownMbps > 0 || ucfg.UpMbps > 0)

	var needSwap []*Session
	hasKernelRateRules := p.caps.IPTHashlimitMode != "" || !p.caps.IPTRedirectOK
	for _, s := range p.sessions {
		if s.Username != uname {
			continue
		}
		rateKernelChanged := hasKernelRateRules && wantShaped && (s.AppliedDownMbps != ucfg.DownMbps || s.AppliedUpMbps != ucfg.UpMbps)
		if s.VPNLock != ucfg.VPNLock || s.SpeedShaped != wantShaped || rateKernelChanged {
			needSwap = append(needSwap, s)
		}
	}
	if len(needSwap) == 0 {
		return
	}

	now := time.Now()
	for _, s := range needSwap {
		if p.sessions[s.IP] != s {
			continue
		}
		if p.applySessionDeltaLocked(s, upMap, dnMap, now, 0) {
			p.endSessionLocked(s.IP, "traffic limit reached", true, nil, nil)
			continue
		}
		needKillTCP := s.VPNLock != ucfg.VPNLock || s.SpeedShaped != wantShaped || !p.caps.IPTRedirectOK
		p.enqueueFWRevokeLocked(s.IP, s.MAC, false)
		if needKillTCP {
			p.killClientConnsLocked(s.IP)
		}
		s.VPNLock = ucfg.VPNLock
		s.SpeedShaped = wantShaped
		s.LastIPTUp = 0
		s.LastIPTDn = 0
		p.enqueueFWAuthLocked(s.IP, s.MAC, s.VPNLock, s.SpeedShaped)
	}
	p.syncUserBudgetLocked(uname)
}

func (p *Portal) syncUserQoSLocked(uname string, upMap, dnMap map[string]uint64) {
	p.syncUserPolicyLocked(uname, upMap, dnMap)
}

// --- Watchdog, Log Rotation & Telemetry ---

func topChainTargets(iptOut string, limit int) []string {
	lines := strings.Split(iptOut, "\n")
	var targets []string
	for i := 2; i < len(lines) && len(targets) < limit; i++ {
		f := strings.Fields(lines[i])
		if len(f) > 0 {
			targets = append(targets, f[0])
		}
	}
	return targets
}

func sliceHas(list []string, val string) bool {
	for _, item := range list {
		if item == val {
			return true
		}
	}
	return false
}

// pruneStaleMaps runs periodically (every 10 minutes) to prevent RAM drift on long uptimes.
func (p *Portal) pruneStaleMaps(now time.Time) {
	p.mu.Lock()
	for k, t := range p.hostLookupTried {
		if now.Sub(t) >= hostLookupCooldown {
			delete(p.hostLookupTried, k)
		}
	}
	for k, exp := range p.adminTokens {
		if now.After(exp) {
			delete(p.adminTokens, k)
		}
	}
	activeUsers := make(map[string]bool, len(p.sessions))
	for _, s := range p.sessions {
		activeUsers[s.Username] = true
	}
	for u := range p.vpnLimiters {
		if !p.hasAccountLocked(u) && !activeUsers[u] {
			delete(p.vpnLimiters, u)
		}
	}
	for u := range p.userBudgets {
		if !p.hasAccountLocked(u) && !activeUsers[u] {
			delete(p.userBudgets, u)
		}
	}
	p.mu.Unlock()

	loginRateLimiter.prune(now)
	osProbeLimiter.prune(now)
}

func (p *Portal) watchdogLoop() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	ticks := 0
	for range t.C {
		ticks++
		if ticks%3 == 0 {
			p.syncDHCPHostnamesFromVault()
		}
		if ticks%30 == 0 {
			p.pruneStaleMaps(time.Now())
		}
		if p.dryRun {
			continue
		}
		p.disableHardwareOffload()
		p.ensureDefaultRoute()

		inOut, _ := runIPT("-L", "INPUT", "-n")
		fwdOut, _ := runIPT("-L", "FORWARD", "-n")
		natOut, _ := runIPT("-t", "nat", "-L", "PREROUTING", "-n")

		inTop := topChainTargets(inOut, 1)
		fwdTop := topChainTargets(fwdOut, 2)
		natTop := topChainTargets(natOut, 1)

		if !sliceHas(inTop, "DOCARA_IN") ||
			!sliceHas(fwdTop, "DOCARA_FWD") ||
			!sliceHas(fwdTop, "DOCARA_FWD_DN") ||
			!sliceHas(natTop, "DOCARA_NAT") ||
			!p.checkIPv6GuardHook() {
			log.Println("Watchdog: iptables top hooks missing or displaced, restoring chains and active sessions...")
			p.mu.Lock()
			p.enqueueFWReapplyLocked()
			p.logEventLocked("vf", "firewall", "warn", "إعادة ترتيب قواعد الفايروول تلقائياً", "تم اكتشاف إزاحة سلاسل DOCARA واستعادتها للأولوية الأولى")
			p.mu.Unlock()
			p.drainFW()
			continue
		}

		bypassIPs := p.findBypassIPsFromARP()
		p.mu.Lock()
		p.cleanupExpiredDownloadBlocksLocked(bypassIPs)
		p.mu.Unlock()
		p.drainFW()
	}
}

func (p *Portal) findBypassIPsFromARP() map[string]bool {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	p.mu.Lock()
	lanIface := p.cfg.LanIface
	bmacs := make(map[string]bool, len(p.cfg.BypassMACs))
	for _, m := range p.cfg.BypassMACs {
		mu := strings.ToUpper(strings.TrimSpace(m))
		if mu != "" {
			bmacs[mu] = true
		}
	}
	p.mu.Unlock()
	if len(bmacs) == 0 {
		return nil
	}
	res := make(map[string]bool)
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		if lanIface != "" && f[5] != lanIface {
			continue
		}
		if bmacs[strings.ToUpper(f[3])] {
			res[f[0]] = true
		}
	}
	return res
}

func readChainBytes(chain string, useDest bool) map[string]uint64 {
	res := make(map[string]uint64)
	out, err := runIPT("-L", chain, "-v", "-n", "-x")
	if err != nil {
		return res
	}
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i < 2 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 9 {
			continue
		}
		b, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		ip := f[7]
		if useDest {
			ip = f[8]
		}
		if ip != "0.0.0.0/0" {
			res[ip] += b
		}
	}
	return res
}

func (p *Portal) sampleWANAndCPU(elapsed float64) {
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		first := strings.SplitN(string(raw), "\n", 2)[0]
		f := strings.Fields(first)
		if len(f) >= 5 && f[0] == "cpu" {
			var total, idle uint64
			for i := 1; i < len(f); i++ {
				v, _ := strconv.ParseUint(f[i], 10, 64)
				total += v
				if i == 4 || i == 5 {
					idle += v
				}
			}
			p.mu.Lock()
			if p.prevCPUTotal > 0 && total > p.prevCPUTotal {
				dt := total - p.prevCPUTotal
				di := idle - p.prevCPUIdle
				if dt > 0 && dt >= di {
					p.cpuPercent = int(((dt - di) * 100) / dt)
				}
			}
			p.prevCPUTotal = total
			p.prevCPUIdle = idle
			p.mu.Unlock()
		}
	}

	p.mu.Lock()
	wan := p.wanIface
	p.mu.Unlock()
	if wan == "" {
		wan = p.detectWANIface()
		if wan != "" {
			p.mu.Lock()
			p.wanIface = wan
			p.caps.WANIface = wan // sample-wan-sync
			p.mu.Unlock()
		}
	}
	if wan != "" {
		if raw, err := os.ReadFile("/proc/net/dev"); err == nil {
			prefix := wan + ":"
			for _, ln := range strings.Split(string(raw), "\n") {
				t := strings.TrimSpace(ln)
				if strings.HasPrefix(t, prefix) {
					rest := strings.TrimSpace(strings.TrimPrefix(t, prefix))
					f := strings.Fields(rest)
					if len(f) >= 9 {
						rx, _ := strconv.ParseUint(f[0], 10, 64)
						tx, _ := strconv.ParseUint(f[8], 10, 64)
						now := time.Now()
						p.mu.Lock()
						if !p.wanLastTime.IsZero() && rx >= p.wanRxBytes && tx >= p.wanTxBytes {
							dSec := now.Sub(p.wanLastTime).Seconds()
							if dSec >= 0.5 {
								p.wanRxBps = (float64(rx-p.wanRxBytes) * 8.0) / dSec
								p.wanTxBps = (float64(tx-p.wanTxBytes) * 8.0) / dSec
							}
						}
						p.wanRxBytes = rx
						p.wanTxBytes = tx
						p.wanLastTime = now
						p.mu.Unlock()
					}
					break
				}
			}
		}
	}
}

func getSystemMemFreeMB() uint64 {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var availKB, freeKB, cachedKB uint64
	for _, ln := range strings.Split(string(raw), "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemAvailable:":
			availKB = v
		case "MemFree:":
			freeKB = v
		case "Cached:":
			cachedKB = v
		}
	}
	if availKB > 0 {
		return availKB / 1024
	}
	return (freeKB + cachedKB) / 1024
}

func getSystemUptime() string {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "00:00:00"
	}
	f := strings.Fields(string(raw))
	if len(f) == 0 {
		return "00:00:00"
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return "00:00:00"
	}
	return formatUptime(time.Duration(sec) * time.Second)
}

func formatPingIcon(msInt int) string {
	icon := "🟢"
	if msInt >= 150 {
		icon = "🔴"
	} else if msInt >= 80 {
		icon = "🟡"
	}
	return fmt.Sprintf("%dms %s", msInt, icon)
}

// High-precision ping: 1) 4-sample median Root ICMP via WE Vault /ping -> 2) 3-sample median TCP RTT (uid=500 safe)
func (p *Portal) probeRealPing() string {
	if p.vaultURL != "" && p.probeClient != nil {
		if req, rerr := http.NewRequest(http.MethodGet, p.vaultURL+"/ping?host=8.8.8.8&samples=4", nil); rerr == nil {
			p.setVaultAuth(req)
			resp, err := p.probeClient.Do(req)
			if err == nil {
				body, berr := io.ReadAll(io.LimitReader(resp.Body, 2048))
				_ = resp.Body.Close()
				if berr == nil && resp.StatusCode == 200 {
					var res struct {
						OK bool `json:"ok"`
						MS int  `json:"ms"`
					}
					if json.Unmarshal(body, &res) == nil && res.OK && res.MS >= 0 {
						return formatPingIcon(res.MS)
					}
				}
			}
		}
	}
	return probePing8888()
}

func probePing8888() string {
	for _, addr := range []string{"1.1.1.1:443", "8.8.8.8:53"} {
		var vals []float64
		for i := 0; i < 3; i++ {
			if i > 0 {
				time.Sleep(60 * time.Millisecond)
			}
			start := time.Now()
			conn, err := net.DialTimeout("tcp4", addr, 1500*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				vals = append(vals, float64(time.Since(start).Microseconds())/1000.0)
			}
		}
		if len(vals) > 0 {
			sort.Float64s(vals)
			med := vals[len(vals)/2]
			if len(vals)%2 == 0 {
				med = (vals[len(vals)/2-1] + vals[len(vals)/2]) / 2.0
			}
			ms := int(math.Round(med))
			if ms < 1 {
				ms = 1
			}
			return formatPingIcon(ms)
		}
	}
	out, err := runCmd("ping", "-c", "1", "-W", "1", "8.8.8.8")
	if err != nil {
		out, err = runCmd("ping", "-c", "1", "-T", "1", "8.8.8.8")
		if err != nil {
			return "Timeout 🔴"
		}
	}
	idx := strings.Index(out, "time=")
	if idx < 0 {
		return "OK 🟢"
	}
	rest := out[idx+5:]
	end := strings.IndexAny(rest, " \t\r\n")
	if end > 0 {
		rest = rest[:end]
	}
	rest = strings.TrimSuffix(rest, "ms")
	ms, err := strconv.ParseFloat(rest, 64)
	if err != nil {
		return "OK 🟢"
	}
	return formatPingIcon(int(math.Round(ms)))
}
