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
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dhcpFileName = "dhcp_leases.json"
	maxDHCPDNS   = 4

	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpDecline  = 4
	dhcpAck      = 5
	dhcpNak      = 6
	dhcpRelease  = 7
	dhcpInform   = 8
)

var dhcpMagicCookie = []byte{99, 130, 83, 99}

type DHCPConfig struct {
	Enabled    bool     `json:"enabled"`
	Iface      string   `json:"iface"`
	ServerIP   string   `json:"server_ip"`
	Gateway    string   `json:"gateway"`
	DNS        []string `json:"dns"`
	SubnetMask string   `json:"subnet_mask"`
	PoolStart  string   `json:"pool_start"`
	PoolEnd    string   `json:"pool_end"`
	LeaseSec   int      `json:"lease_sec"`
}

type DHCPLease struct {
	MAC       string `json:"mac"`
	IP        string `json:"ip"`
	Hostname  string `json:"hostname"`
	Pinned    bool   `json:"pinned"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

type dhcpDiskState struct {
	Config DHCPConfig            `json:"config"`
	Leases map[string]*DHCPLease `json:"leases"`
}

type DHCPServer struct {
	vault       *Vault
	mu          sync.Mutex
	cfg         DHCPConfig
	leases      map[string]*DHCPLease // key: UPPERCASE MAC
	declinedIPs map[string]time.Time  // key: IP -> expiry
	forceEnable bool
	conn        net.PacketConn
	running     bool
	dirty       bool
	saveCh      chan struct{}
}

func defaultDHCPConfig(iface string) DHCPConfig {
	if strings.TrimSpace(iface) == "" {
		iface = "br0"
	}
	return DHCPConfig{
		Enabled:    false, // Safe default until Vodafone DHCP is disabled in router UI
		Iface:      iface,
		ServerIP:   "10.0.0.2",
		Gateway:    "10.0.0.1",
		DNS:        []string{"10.0.0.1"},
		SubnetMask: "255.255.255.0",
		PoolStart:  "10.0.0.50",
		PoolEnd:    "10.0.0.220",
		LeaseSec:   86400,
	}
}

func NewDHCPServer(v *Vault, iface string, forceEnable bool) *DHCPServer {
	d := &DHCPServer{
		vault:       v,
		cfg:         defaultDHCPConfig(iface),
		leases:      make(map[string]*DHCPLease),
		declinedIPs: make(map[string]time.Time),
		forceEnable: forceEnable,
		saveCh:      make(chan struct{}, 1),
	}
	go d.saveLoop()
	return d
}

func isSafeIfaceName(s string) bool {
	if len(s) == 0 || len(s) > 15 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '_' && c != '-' && c != '.' && c != ':' {
			return false
		}
	}
	return true
}

func isValidSubnetMask(mask net.IP) bool {
	v4 := mask.To4()
	if v4 == nil {
		return false
	}
	m := binary.BigEndian.Uint32(v4)
	if m == 0 || m == 0xffffffff {
		return false
	}
	inv := ^m
	return (inv & (inv + 1)) == 0
}

func isIPInSubnet(ip, ref, mask net.IP) bool {
	v := ip.To4()
	r := ref.To4()
	m := mask.To4()
	if v == nil || r == nil || m == nil || !isValidSubnetMask(m) {
		return false
	}
	ipU := binary.BigEndian.Uint32(v)
	refU := binary.BigEndian.Uint32(r)
	maskU := binary.BigEndian.Uint32(m)
	netAddr := refU & maskU
	if (ipU & maskU) != netAddr {
		return false
	}
	hostMask := ^maskU
	if hostMask > 1 {
		bcastAddr := netAddr | hostMask
		if ipU == netAddr || ipU == bcastAddr {
			return false
		}
	}
	return true
}

func normalizeDHCPConfig(c *DHCPConfig, fallbackIface string) {
	def := defaultDHCPConfig(fallbackIface)
	if !isSafeIfaceName(def.Iface) {
		def.Iface = "br0"
	}
	c.Iface = strings.TrimSpace(c.Iface)
	if !isSafeIfaceName(c.Iface) {
		c.Iface = def.Iface
	}
	c.ServerIP = strings.TrimSpace(c.ServerIP)
	if net.ParseIP(c.ServerIP).To4() == nil {
		c.ServerIP = def.ServerIP
	}
	c.Gateway = strings.TrimSpace(c.Gateway)
	if net.ParseIP(c.Gateway).To4() == nil {
		c.Gateway = def.Gateway
	}
	c.SubnetMask = strings.TrimSpace(c.SubnetMask)
	if !isValidSubnetMask(net.ParseIP(c.SubnetMask)) {
		c.SubnetMask = def.SubnetMask
	}
	c.PoolStart = strings.TrimSpace(c.PoolStart)
	if net.ParseIP(c.PoolStart).To4() == nil {
		c.PoolStart = def.PoolStart
	}
	c.PoolEnd = strings.TrimSpace(c.PoolEnd)
	if net.ParseIP(c.PoolEnd).To4() == nil {
		c.PoolEnd = def.PoolEnd
	}
	gwIP := net.ParseIP(c.Gateway)
	maskIP := net.ParseIP(c.SubnetMask)
	psIP := net.ParseIP(c.PoolStart)
	peIP := net.ParseIP(c.PoolEnd)
	if (!isIPInSubnet(psIP, gwIP, maskIP) || !isIPInSubnet(peIP, gwIP, maskIP) || ipToUint32(psIP) > ipToUint32(peIP)) &&
		isIPInSubnet(net.ParseIP(def.PoolStart), gwIP, maskIP) &&
		isIPInSubnet(net.ParseIP(def.PoolEnd), gwIP, maskIP) {
		c.PoolStart = def.PoolStart
		c.PoolEnd = def.PoolEnd
	}
	if c.LeaseSec < 300 {
		c.LeaseSec = def.LeaseSec
	}
	var validDNS []string
	for _, s := range c.DNS {
		if ip := net.ParseIP(strings.TrimSpace(s)).To4(); ip != nil {
			validDNS = append(validDNS, ip.String())
			if len(validDNS) >= maxDHCPDNS {
				break
			}
		}
	}
	if len(validDNS) == 0 {
		validDNS = []string{c.Gateway}
	}
	c.DNS = validDNS
}

func ipToUint32(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v4)
}

func uint32ToIP(v uint32) net.IP {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return net.IP(b)
}

func normalizeMACStr(m string) (string, bool) {
	parsed, err := net.ParseMAC(strings.TrimSpace(m))
	if err != nil || len(parsed) != 6 {
		return "", false
	}
	return strings.ToUpper(parsed.String()), true
}

func cleanHostname(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ' ' {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

func (d *DHCPServer) LoadAndMaybeStart() {
	raw, err := d.vault.readFileRaw(dhcpFileName)
	d.mu.Lock()
	if err == nil && len(raw) > 0 {
		var disk dhcpDiskState
		if jerr := json.Unmarshal(raw, &disk); jerr == nil {
			normalizeDHCPConfig(&disk.Config, d.cfg.Iface)
			d.cfg = disk.Config
			if disk.Leases != nil {
				for k, v := range disk.Leases {
					if v == nil {
						continue
					}
					if mac, ok := normalizeMACStr(k); ok && net.ParseIP(v.IP).To4() != nil {
						v.MAC = mac
						v.Pinned = true
						d.leases[mac] = v
					}
				}
			}
			log.Printf("DHCP loaded %d permanent lease(s) from %s (enabled=%v)", len(d.leases), dhcpFileName, d.cfg.Enabled)
		}
	}
	if d.forceEnable {
		d.cfg.Enabled = true
	}
	shouldStart := d.cfg.Enabled
	d.mu.Unlock()

	if shouldStart {
		if err := d.Start(); err != nil {
			log.Printf("DHCP auto-start failed: %v", err)
		}
	}
}

func (d *DHCPServer) IsRunning() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.running
}

func (d *DHCPServer) triggerSaveLocked() {
	d.dirty = true
	select {
	case d.saveCh <- struct{}{}:
	default:
	}
}

func (d *DHCPServer) saveLoop() {
	for range d.saveCh {
		// Debounce bursty DHCP requests (2s) to protect USB flash writes
		time.Sleep(2 * time.Second)
		d.flushNow()
	}
}

func (d *DHCPServer) flushNow() {
	d.mu.Lock()
	if !d.dirty {
		d.mu.Unlock()
		return
	}
	snap := dhcpDiskState{
		Config: d.cfg,
		Leases: make(map[string]*DHCPLease, len(d.leases)),
	}
	for k, v := range d.leases {
		cp := *v
		snap.Leases[k] = &cp
	}
	d.dirty = false
	d.mu.Unlock()

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	data = append(data, '\n')
	if err := d.vault.writeFileWithHeal(dhcpFileName, data); err != nil {
		log.Printf("DHCP save error: %v", err)
		d.mu.Lock()
		d.dirty = true
		d.mu.Unlock()
	}
}

func (d *DHCPServer) Start() error {
	d.mu.Lock()
	if d.running {
		d.mu.Unlock()
		return nil
	}
	iface := d.cfg.Iface
	d.mu.Unlock()

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if cerr := c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
				if iface != "" {
					if berr := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface); berr != nil {
						log.Printf("DHCP SO_BINDTODEVICE(%s) warning: %v", iface, berr)
					}
				}
			}); cerr != nil {
				return cerr
			}
			return sockErr
		},
	}

	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:67")
	if err != nil {
		return fmt.Errorf("listen UDP :67 failed: %w", err)
	}

	d.mu.Lock()
	d.conn = pc
	d.running = true
	d.mu.Unlock()

	log.Printf("Auto-Static DHCP server listening on %s:67 (pool %s-%s, gw=%s)",
		iface, d.cfg.PoolStart, d.cfg.PoolEnd, d.cfg.Gateway)
	go d.serveLoop(pc)
	return nil
}

func (d *DHCPServer) Stop() {
	d.mu.Lock()
	pc := d.conn
	d.conn = nil
	d.running = false
	d.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
		log.Printf("Auto-Static DHCP server stopped")
	}
}

func (d *DHCPServer) serveLoop(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			d.mu.Lock()
			stillRunning := d.running && d.conn == pc
			d.mu.Unlock()
			if !stillRunning {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if n < 240 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		d.handlePacket(pc, pkt)
	}
}

func parseDHCPOptions(opts []byte) map[byte][]byte {
	res := make(map[byte][]byte)
	i := 0
	for i < len(opts) {
		code := opts[i]
		i++
		if code == 0 { // Pad
			continue
		}
		if code == 255 { // End
			break
		}
		if i >= len(opts) {
			break
		}
		l := int(opts[i])
		i++
		if i+l > len(opts) {
			break
		}
		val := make([]byte, l)
		copy(val, opts[i:i+l])
		res[code] = val
		i += l
	}
	return res
}

func readARPMap(iface string) map[string]string {
	res := make(map[string]string) // IP -> UPPER MAC
	raw, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return res
	}
	for i, ln := range strings.Split(string(raw), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 6 || f[2] != "0x2" || f[3] == "00:00:00:00:00:00" {
			continue
		}
		if iface != "" && f[5] != iface {
			continue
		}
		res[f[0]] = strings.ToUpper(f[3])
	}
	return res
}

func (d *DHCPServer) isIPReservedOrUsedLocked(ipStr, forMAC string, arpMap map[string]string) bool {
	if ipStr == d.cfg.ServerIP || ipStr == d.cfg.Gateway {
		return true
	}
	if exp, declined := d.declinedIPs[ipStr]; declined {
		if time.Now().Before(exp) {
			return true
		}
		delete(d.declinedIPs, ipStr)
	}
	for m, l := range d.leases {
		if l.IP == ipStr && !strings.EqualFold(m, forMAC) {
			return true
		}
	}
	if arpMap != nil {
		if ownerMAC, ok := arpMap[ipStr]; ok && !strings.EqualFold(ownerMAC, forMAC) {
			return true
		}
	}
	return false
}

func (d *DHCPServer) ipInPoolLocked(ip net.IP) bool {
	v := ipToUint32(ip)
	s := ipToUint32(net.ParseIP(d.cfg.PoolStart))
	e := ipToUint32(net.ParseIP(d.cfg.PoolEnd))
	return v != 0 && s != 0 && e != 0 && v >= s && v <= e
}

func (d *DHCPServer) ipInSubnetLocked(ip net.IP) bool {
	v := ip.To4()
	gw := net.ParseIP(d.cfg.Gateway).To4()
	mask := net.ParseIP(d.cfg.SubnetMask).To4()
	if v == nil || gw == nil || mask == nil {
		return false
	}
	for i := 0; i < 4; i++ {
		if (v[i] & mask[i]) != (gw[i] & mask[i]) {
			return false
		}
	}
	return v[3] != 0 && v[3] != 255
}

func (d *DHCPServer) allocateForMACLocked(mac, hostname string, reqIP net.IP, arpMap map[string]string) (*DHCPLease, bool) {
	now := time.Now().Unix()

	// 1. Existing permanent lease: ALWAYS return the exact same IP
	if existing, ok := d.leases[mac]; ok && existing != nil {
		if d.ipInSubnetLocked(net.ParseIP(existing.IP)) {
			if hostname != "" && existing.Hostname != hostname {
				existing.Hostname = hostname
				d.triggerSaveLocked()
			}
			existing.LastSeen = now
			return existing, true
		}
	}

	// 2. New device requesting an IP (e.g., migrating seamlessly from Vodafone DHCP): honor if free in pool
	var chosenIP string
	if reqIP != nil && d.ipInPoolLocked(reqIP) {
		cand := reqIP.String()
		if !d.isIPReservedOrUsedLocked(cand, mac, arpMap) {
			chosenIP = cand
		}
	}

	// 3. Otherwise pick the lowest free IP in pool
	if chosenIP == "" {
		start := ipToUint32(net.ParseIP(d.cfg.PoolStart))
		end := ipToUint32(net.ParseIP(d.cfg.PoolEnd))
		for cur := start; cur <= end; cur++ {
			cand := uint32ToIP(cur).String()
			if !d.isIPReservedOrUsedLocked(cand, mac, arpMap) {
				chosenIP = cand
				break
			}
		}
	}
	// Last resort if ARP map was stale: ignore ARP and check only leases
	if chosenIP == "" {
		start := ipToUint32(net.ParseIP(d.cfg.PoolStart))
		end := ipToUint32(net.ParseIP(d.cfg.PoolEnd))
		for cur := start; cur <= end; cur++ {
			cand := uint32ToIP(cur).String()
			if !d.isIPReservedOrUsedLocked(cand, mac, nil) {
				chosenIP = cand
				break
			}
		}
	}
	if chosenIP == "" {
		return nil, false
	}

	lease := &DHCPLease{
		MAC:       mac,
		IP:        chosenIP,
		Hostname:  hostname,
		Pinned:    true,
		FirstSeen: now,
		LastSeen:  now,
	}
	d.leases[mac] = lease
	d.triggerSaveLocked()
	log.Printf("DHCP Auto-Static assigned: %s -> %s (host=%s)", mac, chosenIP, hostname)
	return lease, true
}

func (d *DHCPServer) handlePacket(pc net.PacketConn, pkt []byte) {
	if pkt[0] != 1 || pkt[1] != 1 || pkt[2] != 6 { // Only Ethernet BOOTREQUEST
		return
	}
	if !bytes.Equal(pkt[236:240], dhcpMagicCookie) {
		return
	}

	opts := parseDHCPOptions(pkt[240:])
	msgTypeRaw, ok := opts[53]
	if !ok || len(msgTypeRaw) != 1 {
		return
	}
	msgType := msgTypeRaw[0]

	mac := strings.ToUpper(net.HardwareAddr(pkt[28:34]).String())
	ciaddr := net.IPv4(pkt[12], pkt[13], pkt[14], pkt[15])
	giaddr := net.IPv4(pkt[24], pkt[25], pkt[26], pkt[27])
	flags := binary.BigEndian.Uint16(pkt[10:12])

	var reqIP net.IP
	if v, ok := opts[50]; ok && len(v) == 4 {
		reqIP = net.IPv4(v[0], v[1], v[2], v[3])
	} else if !ciaddr.Equal(net.IPv4zero) {
		reqIP = ciaddr
	}

	hostname := ""
	if h, ok := opts[12]; ok && len(h) > 0 {
		hostname = cleanHostname(string(h))
	}

	d.mu.Lock()
	cfg := d.cfg
	srvIP := net.ParseIP(cfg.ServerIP).To4()
	d.mu.Unlock()
	if srvIP == nil {
		return
	}

	// If client explicitly selected another DHCP server, stay silent
	if sid, ok := opts[54]; ok && len(sid) == 4 {
		if !net.IP(sid).Equal(srvIP) {
			return
		}
	}

	arpMap := readARPMap(cfg.Iface)

	switch msgType {
	case dhcpDiscover:
		d.mu.Lock()
		lease, ok := d.allocateForMACLocked(mac, hostname, reqIP, arpMap)
		cfg = d.cfg
		d.mu.Unlock()
		if !ok {
			log.Printf("DHCP pool exhausted for %s", mac)
			return
		}
		reply := buildDHCPReply(pkt, dhcpOffer, net.ParseIP(lease.IP).To4(), cfg, true)
		sendDHCPReply(pc, reply, dhcpOffer, ciaddr, giaddr, flags)

	case dhcpRequest:
		d.mu.Lock()
		existing, hasExisting := d.leases[mac]
		if hasExisting && existing != nil && d.ipInSubnetLocked(net.ParseIP(existing.IP)) {
			// If client asked for a different IP than its permanent pinned IP, NAK so it gets the right one
			if reqIP != nil && !reqIP.Equal(net.IPv4zero) && reqIP.String() != existing.IP {
				cfg = d.cfg
				d.mu.Unlock()
				reply := buildDHCPReply(pkt, dhcpNak, net.IPv4zero, cfg, false)
				sendDHCPReply(pc, reply, dhcpNak, ciaddr, giaddr, flags)
				return
			}
			if hostname != "" && existing.Hostname != hostname {
				existing.Hostname = hostname
				d.triggerSaveLocked()
			}
			existing.LastSeen = time.Now().Unix()
			assignedIP := existing.IP
			cfg = d.cfg
			d.mu.Unlock()
			reply := buildDHCPReply(pkt, dhcpAck, net.ParseIP(assignedIP).To4(), cfg, true)
			sendDHCPReply(pc, reply, dhcpAck, ciaddr, giaddr, flags)
			return
		}

		// New client sending REQUEST directly (INIT-REBOOT / RENEWING from old Vodafone DHCP)
		if reqIP != nil && !reqIP.Equal(net.IPv4zero) {
			if !d.ipInSubnetLocked(reqIP) || d.isIPReservedOrUsedLocked(reqIP.String(), mac, arpMap) {
				cfg = d.cfg
				d.mu.Unlock()
				reply := buildDHCPReply(pkt, dhcpNak, net.IPv4zero, cfg, false)
				sendDHCPReply(pc, reply, dhcpNak, ciaddr, giaddr, flags)
				return
			}
		}

		lease, ok := d.allocateForMACLocked(mac, hostname, reqIP, arpMap)
		cfg = d.cfg
		d.mu.Unlock()
		if !ok {
			reply := buildDHCPReply(pkt, dhcpNak, net.IPv4zero, cfg, false)
			sendDHCPReply(pc, reply, dhcpNak, ciaddr, giaddr, flags)
			return
		}
		reply := buildDHCPReply(pkt, dhcpAck, net.ParseIP(lease.IP).To4(), cfg, true)
		sendDHCPReply(pc, reply, dhcpAck, ciaddr, giaddr, flags)

	case dhcpDecline:
		if reqIP != nil && !reqIP.Equal(net.IPv4zero) {
			d.mu.Lock()
			d.declinedIPs[reqIP.String()] = time.Now().Add(10 * time.Minute)
			if l, ok := d.leases[mac]; ok && l.IP == reqIP.String() {
				delete(d.leases, mac)
				d.triggerSaveLocked()
			}
			d.mu.Unlock()
			log.Printf("DHCPDECLINE from %s for %s (quarantined 10m)", mac, reqIP.String())
		}

	case dhcpRelease:
		// Keep permanent MAC->IP binding intact so device gets same IP next time
		d.mu.Lock()
		if l, ok := d.leases[mac]; ok {
			l.LastSeen = time.Now().Unix()
		}
		d.mu.Unlock()

	case dhcpInform:
		reply := buildDHCPReply(pkt, dhcpAck, net.IPv4zero, cfg, false)
		sendDHCPReply(pc, reply, dhcpAck, ciaddr, giaddr, flags)
	}
}

func buildDHCPReply(req []byte, msgType byte, yiaddr net.IP, cfg DHCPConfig, includeLeaseOpts bool) []byte {
	out := make([]byte, 240, 320)
	out[0] = 2 // BOOTREPLY
	out[1] = 1 // Ethernet
	out[2] = 6 // MAC len
	out[3] = 0
	copy(out[4:8], req[4:8])     // xid
	copy(out[10:12], req[10:12]) // flags
	if msgType == dhcpAck && yiaddr.Equal(net.IPv4zero) {
		copy(out[12:16], req[12:16]) // ciaddr for DHCPINFORM
	}
	if v4 := yiaddr.To4(); v4 != nil {
		copy(out[16:20], v4)
	}
	if srv := net.ParseIP(cfg.ServerIP).To4(); srv != nil && msgType != dhcpNak {
		copy(out[20:24], srv) // siaddr
	}
	copy(out[24:28], req[24:28]) // giaddr
	copy(out[28:44], req[28:44]) // chaddr
	copy(out[236:240], dhcpMagicCookie)

	addOpt := func(code byte, val []byte) {
		if len(val) > 255 {
			val = val[:255]
		}
		out = append(out, code, byte(len(val)))
		out = append(out, val...)
	}

	addOpt(53, []byte{msgType})
	if srv := net.ParseIP(cfg.ServerIP).To4(); srv != nil {
		addOpt(54, srv)
	}

	if msgType != dhcpNak {
		if includeLeaseOpts {
			lt := make([]byte, 4)
			binary.BigEndian.PutUint32(lt, uint32(cfg.LeaseSec))
			addOpt(51, lt)

			t1 := make([]byte, 4)
			binary.BigEndian.PutUint32(t1, uint32(cfg.LeaseSec/2))
			addOpt(58, t1)

			t2 := make([]byte, 4)
			binary.BigEndian.PutUint32(t2, uint32((cfg.LeaseSec*7)/8))
			addOpt(59, t2)
		}
		if mask := net.ParseIP(cfg.SubnetMask).To4(); mask != nil {
			addOpt(1, mask)
			if gw := net.ParseIP(cfg.Gateway).To4(); gw != nil {
				bcast := make([]byte, 4)
				for i := 0; i < 4; i++ {
					bcast[i] = gw[i] | ^mask[i]
				}
				addOpt(28, bcast)
			}
		}
		if gw := net.ParseIP(cfg.Gateway).To4(); gw != nil {
			addOpt(3, gw)
		}
		var dnsBytes []byte
		for _, s := range cfg.DNS {
			if ip := net.ParseIP(s).To4(); ip != nil {
				dnsBytes = append(dnsBytes, ip...)
				if len(dnsBytes) >= maxDHCPDNS*4 {
					break
				}
			}
		}
		if len(dnsBytes) > 0 {
			addOpt(6, dnsBytes)
		}
	}

	out = append(out, 255) // End option
	// Pad to RFC 2131 minimum 300 bytes for compatibility with older Android/embedded clients
	for len(out) < 300 {
		out = append(out, 0)
	}
	return out
}

func sendDHCPReply(pc net.PacketConn, pkt []byte, msgType byte, ciaddr, giaddr net.IP, flags uint16) {
	var dst *net.UDPAddr
	if giaddr != nil && !giaddr.Equal(net.IPv4zero) {
		dst = &net.UDPAddr{IP: giaddr, Port: 67}
	} else if msgType == dhcpNak {
		dst = &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
	} else if ciaddr != nil && !ciaddr.Equal(net.IPv4zero) && (flags&0x8000) == 0 {
		dst = &net.UDPAddr{IP: ciaddr, Port: 68}
	} else {
		dst = &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
	}
	_, _ = pc.WriteTo(pkt, dst)
}

// --- Vault HTTP API for DHCP Management (/dhcp, /dhcp/config, /dhcp/lease) ---

func (d *DHCPServer) handleGet(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	cfg := d.cfg
	running := d.running
	list := make([]DHCPLease, 0, len(d.leases))
	for _, l := range d.leases {
		if l != nil {
			list = append(list, *l)
		}
	}
	d.mu.Unlock()

	sort.Slice(list, func(i, j int) bool {
		return ipToUint32(net.ParseIP(list[i].IP)) < ipToUint32(net.ParseIP(list[j].IP))
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"running": running,
		"config":  cfg,
		"leases":  list,
	})
}

func (d *DHCPServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req DHCPConfig
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid json"})
		return
	}

	d.mu.Lock()
	prevIface := d.cfg.Iface
	prevServerIP := d.cfg.ServerIP
	d.mu.Unlock()

	if iface := strings.TrimSpace(req.Iface); iface != "" && !isSafeIfaceName(iface) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid iface"})
		return
	}
	if s := strings.TrimSpace(req.ServerIP); s != "" && net.ParseIP(s).To4() == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid server_ip"})
		return
	}
	if s := strings.TrimSpace(req.Gateway); s != "" && net.ParseIP(s).To4() == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid gateway"})
		return
	}
	if s := strings.TrimSpace(req.SubnetMask); s != "" && !isValidSubnetMask(net.ParseIP(s)) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid subnet_mask"})
		return
	}
	if s := strings.TrimSpace(req.PoolStart); s != "" && net.ParseIP(s).To4() == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid pool_start"})
		return
	}
	if s := strings.TrimSpace(req.PoolEnd); s != "" && net.ParseIP(s).To4() == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid pool_end"})
		return
	}
	if strings.TrimSpace(req.ServerIP) == "" {
		req.ServerIP = prevServerIP
	}

	def := defaultDHCPConfig(prevIface)
	gwCheck := strings.TrimSpace(req.Gateway)
	if gwCheck == "" {
		gwCheck = def.Gateway
	}
	maskCheck := strings.TrimSpace(req.SubnetMask)
	if maskCheck == "" {
		maskCheck = def.SubnetMask
	}
	psCheck := strings.TrimSpace(req.PoolStart)
	if psCheck == "" {
		psCheck = def.PoolStart
	}
	peCheck := strings.TrimSpace(req.PoolEnd)
	if peCheck == "" {
		peCheck = def.PoolEnd
	}
	psIP := net.ParseIP(psCheck)
	peIP := net.ParseIP(peCheck)
	gwIP := net.ParseIP(gwCheck)
	maskIP := net.ParseIP(maskCheck)
	if ipToUint32(psIP) > ipToUint32(peIP) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "pool_start must be <= pool_end"})
		return
	}
	if !isIPInSubnet(psIP, gwIP, maskIP) || !isIPInSubnet(peIP, gwIP, maskIP) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "pool_start and pool_end must be inside subnet"})
		return
	}

	normalizeDHCPConfig(&req, prevIface)

	d.mu.Lock()
	d.cfg = req
	wantRun := req.Enabled
	d.dirty = true
	d.mu.Unlock()

	if wantRun {
		d.Stop()
		if err := d.Start(); err != nil {
			d.mu.Lock()
			d.cfg.Enabled = false
			d.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	} else {
		d.Stop()
	}

	d.flushNow()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"running": d.IsRunning(),
		"config":  req,
	})
}

func (d *DHCPServer) handleLease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action   string `json:"action"` // "set" | "delete" | "import_arp"
		MAC      string `json:"mac"`
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid json"})
		return
	}

	switch req.Action {
	case "delete":
		mac, ok := normalizeMACStr(req.MAC)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid mac"})
			return
		}
		d.mu.Lock()
		delete(d.leases, mac)
		d.dirty = true
		d.mu.Unlock()
		d.flushNow()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case "import_arp":
		// Snapshot all currently active LAN devices from /proc/net/arp into permanent leases
		d.mu.Lock()
		arpMap := readARPMap(d.cfg.Iface)
		added := 0
		now := time.Now().Unix()
		for ipStr, mac := range arpMap {
			if ipStr == d.cfg.ServerIP || ipStr == d.cfg.Gateway {
				continue
			}
			ip := net.ParseIP(ipStr).To4()
			if ip == nil || !d.ipInSubnetLocked(ip) {
				continue
			}
			if _, exists := d.leases[mac]; exists {
				continue
			}
			conflict := false
			for _, l := range d.leases {
				if l.IP == ipStr {
					conflict = true
					break
				}
			}
			if conflict {
				continue
			}
			d.leases[mac] = &DHCPLease{
				MAC:       mac,
				IP:        ipStr,
				Hostname:  "",
				Pinned:    true,
				FirstSeen: now,
				LastSeen:  now,
			}
			added++
		}
		if added > 0 {
			d.dirty = true
		}
		d.mu.Unlock()
		if added > 0 {
			d.flushNow()
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "added": added})

	default: // "set"
		mac, ok := normalizeMACStr(req.MAC)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid mac"})
			return
		}
		ip := net.ParseIP(strings.TrimSpace(req.IP)).To4()
		if ip == nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid ip"})
			return
		}
		ipStr := ip.String()
		host := cleanHostname(req.Hostname)

		d.mu.Lock()
		if ipStr == d.cfg.ServerIP || ipStr == d.cfg.Gateway || !d.ipInSubnetLocked(ip) {
			d.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "ip outside subnet or reserved for routers"})
			return
		}
		for m, l := range d.leases {
			if l.IP == ipStr && !strings.EqualFold(m, mac) {
				d.mu.Unlock()
				writeJSON(w, http.StatusConflict, map[string]interface{}{"ok": false, "error": fmt.Sprintf("IP %s already assigned to %s", ipStr, m)})
				return
			}
		}
		now := time.Now().Unix()
		if cur, exists := d.leases[mac]; exists && cur != nil {
			cur.IP = ipStr
			if host != "" {
				cur.Hostname = host
			}
			cur.Pinned = true
			cur.LastSeen = now
		} else {
			d.leases[mac] = &DHCPLease{
				MAC:       mac,
				IP:        ipStr,
				Hostname:  host,
				Pinned:    true,
				FirstSeen: now,
				LastSeen:  now,
			}
		}
		d.dirty = true
		d.mu.Unlock()
		d.flushNow()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	}
}
