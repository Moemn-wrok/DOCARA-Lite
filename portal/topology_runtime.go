// DOCARA-Lite — Adaptive Topology Runtime (Passive LAN Radar & Lockstep Telnet Orchestrator)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	topoMaxPeersProbe    = 64
	topoMaxProbeWorkers  = 8
	topoPortDialTimeout  = 550 * time.Millisecond
	topoTelnetMaxReadB   = 256 * 1024
	topoTelnetHardBudget = 25 * time.Second
	topoTelnetExecBudget = 42 * time.Second
	topoStepMaxTimeout   = 6 * time.Second
)

func extractVaultHostIP(vaultURL string) string {
	raw := strings.TrimSpace(vaultURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if ip, err := validateTopologyTargetIP(host); err == nil {
		return ip
	}
	return ""
}

func tcpPortOpen(ip string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func peerRoleRank(role string) int {
	switch role {
	case "local_portal":
		return 0
	case "paired_vault":
		return 1
	case "paired_ap", "standby_portal":
		return 2
	case "candidate_router":
		return 3
	default:
		return 4
	}
}

// annotatePeersWithPairedNodes merges saved PairedNodes metadata onto discovered LAN peers.
func annotatePeersWithPairedNodes(peers []TopologyPeer, paired []PairedNode) []TopologyPeer {
	if len(paired) == 0 {
		return peers
	}
	byIP := make(map[string]PairedNode, len(paired))
	for _, n := range paired {
		byIP[n.IP] = n
	}
	for i := range peers {
		n, ok := byIP[peers[i].IP]
		if !ok {
			continue
		}
		if peers[i].Hostname == "" && n.Name != "" {
			peers[i].Hostname = n.Name
		}
		if peers[i].Role == "lan_host" || peers[i].Role == "candidate_router" {
			switch n.Role {
			case "managed_ap":
				peers[i].Role = "paired_ap"
				peers[i].Note = "Access Point مُدار ومربوط بالنظام"
			case "standby_portal":
				peers[i].Role = "standby_portal"
				peers[i].Note = "بورتال احتياطي مربوط بالنظام"
			case "vault":
				peers[i].Role = "paired_vault"
				peers[i].Note = "خزنة Vault مربوطة بالنظام"
			}
		}
	}
	sort.Slice(peers, func(i, j int) bool {
		ri, rj := peerRoleRank(peers[i].Role), peerRoleRank(peers[j].Role)
		if ri != rj {
			return ri < rj
		}
		return compareIPv4(peers[i].IP, peers[j].IP) < 0
	})
	return peers
}

// detectLocalUSBWritable checks /proc/mounts (read-only) for a non-volatile rw USB mount on Linux.
func detectLocalUSBWritable() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		mnt, fsType, opts := f[1], f[2], f[3]
		if isVolatileFSType(fsType) {
			continue
		}
		if !strings.HasPrefix(mnt, "/mnt/") && !strings.HasPrefix(mnt, "/media/") && !strings.HasPrefix(mnt, "/tmp/mnt/") {
			continue
		}
		for _, o := range strings.Split(opts, ",") {
			if o == "rw" {
				return true
			}
		}
	}
	return false
}

// scanLANPeers discovers private LAN neighbors from /proc/net/arp + known local/vault endpoints,
// then probes TCP/23 & TCP/80 with bounded concurrency and short timeouts (100% read-only).
func scanLANPeers(localRouterIP, vaultURL string, devNames, dhcpHosts map[string]string) []TopologyPeer {
	arpRaw, _ := os.ReadFile("/proc/net/arp")
	peers := parseProcARP(string(arpRaw), localRouterIP)

	byIP := make(map[string]int, len(peers)+2)
	for i, pr := range peers {
		byIP[pr.IP] = i
	}

	ensureHost := func(ipRaw, role, note string) {
		ip, err := validateTopologyTargetIP(ipRaw)
		if err != nil {
			return
		}
		if idx, ok := byIP[ip]; ok {
			peers[idx].Role = role
			if note != "" {
				peers[idx].Note = note
			}
			return
		}
		byIP[ip] = len(peers)
		peers = append(peers, TopologyPeer{
			IP:         ip,
			Role:       role,
			SameSubnet: sameSlash24(ip, localRouterIP),
			Note:       note,
		})
	}

	localIP, _ := validateTopologyTargetIP(localRouterIP)
	vaultIP := extractVaultHostIP(vaultURL)
	if localIP != "" {
		ensureHost(localIP, "local_portal", "البورتال الحالي")
	}
	if vaultIP != "" && vaultIP != localIP {
		ensureHost(vaultIP, "paired_vault", "خزنة Vault المربوطة حالياً")
	}

	for i := range peers {
		mac := strings.ToUpper(strings.TrimSpace(peers[i].MAC))
		if mac == "" {
			continue
		}
		if devNames != nil && devNames[mac] != "" {
			peers[i].Hostname = devNames[mac]
		} else if dhcpHosts != nil && dhcpHosts[mac] != "" && dhcpHosts[mac] != "Unknown" {
			peers[i].Hostname = dhcpHosts[mac]
		}
	}

	probeLimit := len(peers)
	if probeLimit > topoMaxPeersProbe {
		probeLimit = topoMaxPeersProbe
	}

	sem := make(chan struct{}, topoMaxProbeWorkers)
	var wg sync.WaitGroup
	for i := 0; i < probeLimit; i++ {
		if peers[i].Role == "local_portal" {
			peers[i].TelnetOpen = tcpPortOpen(peers[i].IP, 23, topoPortDialTimeout)
			peers[i].HTTPOpen = true
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ip := peers[idx].IP
			peers[idx].TelnetOpen = tcpPortOpen(ip, 23, topoPortDialTimeout)
			peers[idx].HTTPOpen = tcpPortOpen(ip, 80, topoPortDialTimeout)
			if peers[idx].Role == "lan_host" && peers[idx].TelnetOpen {
				peers[idx].Role = "candidate_router"
				peers[idx].Note = "منفذ Telnet مفتوح — جاهز للفحص العميق"
			}
		}(i)
	}
	wg.Wait()

	sort.Slice(peers, func(i, j int) bool {
		ri, rj := peerRoleRank(peers[i].Role), peerRoleRank(peers[j].Role)
		if ri != rj {
			return ri < rj
		}
		return compareIPv4(peers[i].IP, peers[j].IP) < 0
	})
	return peers
}

// runLocalReadOnlyProbe executes the exact same read-only steps locally on Linux without Telnet credentials.
func runLocalReadOnlyProbe(localIP, vaultURL string) (NodeProfile, error) {
	if runtime.GOOS != "linux" {
		return NodeProfile{}, fmt.Errorf("الفحص المحلي المباشر متاح على راوترات Linux فقط")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/sh", "-c", buildReadOnlyTelnetProbeScript()).CombinedOutput()
	if err != nil && len(out) == 0 {
		return NodeProfile{}, fmt.Errorf("تعذّر تنفيذ الفحص المحلي: %v", err)
	}
	np := parseTelnetProbeOutputWithVault(localIP, string(out), vaultURL, true)
	if !np.Reachable {
		return np, fmt.Errorf("لم تُستخرج بيانات صالحة من الفحص المحلي")
	}
	return np, nil
}

// runReadOnlyTelnetProbe validates target IP (RFC1918 only) and credentials, then runs the lockstep read-only probe.
func runReadOnlyTelnetProbe(ip string, port int, user, pass string, budget time.Duration) (string, error) {
	return runTelnetSteps(ip, port, user, pass, buildReadOnlyTelnetProbeSteps(), budget)
}

func runReadOnlyTelnetProbeAddr(addr, user, pass string, budget time.Duration) (string, error) {
	return runTelnetStepsAddr(addr, user, pass, buildReadOnlyTelnetProbeSteps(), budget)
}

// runTelnetSteps validates target IP (RFC1918 only) and credentials, then executes lockstep framed steps.
func runTelnetSteps(ip string, port int, user, pass string, steps []TopoProbeStep, budget time.Duration) (string, error) {
	return runTelnetStepsWithStepTimeout(ip, port, user, pass, steps, budget, topoStepMaxTimeout)
}

func runTelnetStepsWithStepTimeout(ip string, port int, user, pass string, steps []TopoProbeStep, budget, stepTimeout time.Duration) (string, error) {
	cleanIP, err := validateTopologyTargetIP(ip)
	if err != nil {
		return "", err
	}
	if port <= 0 {
		port = 23
	}
	if port > 65535 {
		return "", fmt.Errorf("رقم منفذ Telnet غير صالح: %d", port)
	}
	cleanUser, err := sanitizeTelnetCred(user, 64, true)
	if err != nil {
		return "", err
	}
	cleanPass, err := sanitizeTelnetCred(pass, 128, true)
	if err != nil {
		return "", err
	}
	return runTelnetStepsAddrWithStepTimeout(fmt.Sprintf("%s:%d", cleanIP, port), cleanUser, cleanPass, steps, budget, stepTimeout)
}

func runTelnetStepsAddr(addr, user, pass string, steps []TopoProbeStep, budget time.Duration) (string, error) {
	return runTelnetStepsAddrWithStepTimeout(addr, user, pass, steps, budget, topoStepMaxTimeout)
}

// runTelnetStepsAddrWithStepTimeout executes short framed POSIX steps in strict lockstep over RFC 854 Telnet.
// Each step waits for its own split completion sentinel (__DOCARA_SOK_N__) so command echo NEVER leaks
// into any section and BusyBox PTY line limits are never exceeded.
func runTelnetStepsAddrWithStepTimeout(addr, user, pass string, steps []TopoProbeStep, budget, stepTimeout time.Duration) (string, error) {
	if len(steps) == 0 {
		return "", errors.New("قائمة خطوات Telnet فارغة")
	}
	if budget <= 0 || budget > 180*time.Second {
		budget = topoTelnetHardBudget
	}
	if stepTimeout <= 0 || stepTimeout > 60*time.Second {
		stepTimeout = topoStepMaxTimeout
	}
	conn, err := net.DialTimeout("tcp4", addr, 4500*time.Millisecond)
	if err != nil {
		return "", fmt.Errorf("تعذّر الاتصال بمنفذ Telnet (%s): %v", addr, err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(budget)
	tmp := make([]byte, 4096)

	sendLine := func(s string) error {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, werr := conn.Write([]byte(s + "\r\n"))
		return werr
	}

	readChunk := func(maxWait time.Duration) ([]byte, error) {
		lim := time.Now().Add(maxWait)
		if lim.After(deadline) {
			lim = deadline
		}
		_ = conn.SetReadDeadline(lim)
		n, rerr := conn.Read(tmp)
		if n > 0 {
			clean, reply := filterTelnetIAC(tmp[:n])
			if len(reply) > 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
				_, _ = conn.Write(reply)
			}
			return clean, rerr
		}
		return nil, rerr
	}

	// Phase 1: Authenticate & reach POSIX shell (Login+Pass, Pass-only, Passwordless, Huawei WAP>/ATP> -> shell)
	const (
		stWaitLogin = iota
		stWaitPass
		stWaitShell
		stWaitEscalatedShell
	)
	state := stWaitLogin
	stateSince := time.Now()
	nudged := false
	shellReady := false
	var promptBuf bytes.Buffer

	for time.Now().Before(deadline) && !shellReady {
		clean, rerr := readChunk(350 * time.Millisecond)
		if len(clean) > 0 {
			if promptBuf.Len() > 8192 {
				promptBuf.Reset()
			}
			promptBuf.Write(clean)
		}

		norm := strings.ReplaceAll(strings.ReplaceAll(promptBuf.String(), "\r\n", "\n"), "\r", "\n")
		if state != stWaitLogin && isTelnetAuthFailure(norm) {
			return "", errors.New("فشل تسجيل الدخول عبر Telnet — تأكد من اسم المستخدم وكلمة المرور")
		}

		switch state {
		case stWaitLogin:
			if isTelnetLoginPrompt(norm) {
				promptBuf.Reset()
				if err := sendLine(user); err != nil {
					return "", fmt.Errorf("فشل إرسال اسم المستخدم: %v", err)
				}
				state = stWaitPass
				stateSince = time.Now()
			} else if isTelnetPasswordPrompt(norm) {
				promptBuf.Reset()
				if err := sendLine(pass); err != nil {
					return "", fmt.Errorf("فشل إرسال كلمة المرور: %v", err)
				}
				state = stWaitShell
				stateSince = time.Now()
			} else if isTelnetVendorCLIPrompt(norm) {
				promptBuf.Reset()
				_ = sendLine("shell")
				state = stWaitEscalatedShell
				stateSince = time.Now()
			} else if isTelnetShellPrompt(norm) {
				shellReady = true
			} else if !nudged && time.Since(stateSince) > 1800*time.Millisecond {
				nudged = true
				_ = sendLine("")
			}
		case stWaitPass:
			if isTelnetPasswordPrompt(norm) {
				promptBuf.Reset()
				if err := sendLine(pass); err != nil {
					return "", fmt.Errorf("فشل إرسال كلمة المرور: %v", err)
				}
				state = stWaitShell
				stateSince = time.Now()
			} else if isTelnetVendorCLIPrompt(norm) {
				promptBuf.Reset()
				_ = sendLine("shell")
				state = stWaitEscalatedShell
				stateSince = time.Now()
			} else if isTelnetShellPrompt(norm) {
				shellReady = true
			}
		case stWaitShell:
			if isTelnetLoginPrompt(norm) {
				return "", errors.New("فشل تسجيل الدخول عبر Telnet — تأكد من اسم المستخدم وكلمة المرور")
			}
			if isTelnetVendorCLIPrompt(norm) {
				promptBuf.Reset()
				_ = sendLine("shell")
				state = stWaitEscalatedShell
				stateSince = time.Now()
			} else if isTelnetShellPrompt(norm) {
				shellReady = true
			}
		case stWaitEscalatedShell:
			if isTelnetShellPrompt(norm) && !isTelnetVendorCLIPrompt(norm) {
				shellReady = true
			} else if time.Since(stateSince) > 2500*time.Millisecond {
				return "", errors.New("تم الدخول لواجهة المصنع (WAP/ATP) لكنها لا تسمح بفتح شل Linux (shell)")
			}
		}

		if !shellReady && rerr != nil {
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(rerr, io.EOF) {
				return "", errors.New("أغلق الراوتر اتصال Telnet قبل الوصول للشل — تحقق من بيانات الدخول")
			}
			return "", fmt.Errorf("انقطع اتصال Telnet أثناء الدخول: %v", rerr)
		}
	}

	if !shellReady {
		return "", errors.New("انتهت مهلة انتظار موجه الدخول (Telnet Prompt) من الراوتر")
	}

	// Phase 2: Execute each short step in strict lockstep (zero echo leakage, zero truncation)
	var assembled strings.Builder
	assembled.WriteString(topologyProbeBegin + "\n")
	totalRead := 0

	for i, step := range steps {
		if time.Now().After(deadline) {
			break
		}
		secHeader := fmt.Sprintf("===SEC:%s===", step.Section)
		okMark := stepOKMarker(i)
		if err := sendLine(formatStepWireLine(i, step)); err != nil {
			return "", fmt.Errorf("فشل إرسال خطوة %s: %v", step.Section, err)
		}

		stepDeadline := time.Now().Add(stepTimeout)
		if stepDeadline.After(deadline) {
			stepDeadline = deadline
		}
		var stepBuf bytes.Buffer
		done := false

		for time.Now().Before(stepDeadline) && !done {
			clean, rerr := readChunk(300 * time.Millisecond)
			if len(clean) > 0 {
				totalRead += len(clean)
				if totalRead > topoTelnetMaxReadB {
					return "", fmt.Errorf("تجاوزت مخرجات التنفيذ الحد الآمن (%d KB)", topoTelnetMaxReadB/1024)
				}
				stepBuf.Write(clean)
				cur := strings.ReplaceAll(strings.ReplaceAll(stepBuf.String(), "\r\n", "\n"), "\r", "\n")
				if strings.Contains(cur, okMark) {
					done = true
					break
				}
			}
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() {
					continue
				}
				if errors.Is(rerr, io.EOF) {
					break
				}
				return "", fmt.Errorf("انقطع اتصال Telnet أثناء خطوة %s: %v", step.Section, rerr)
			}
		}

		cur := strings.ReplaceAll(strings.ReplaceAll(stepBuf.String(), "\r\n", "\n"), "\r", "\n")
		hIdx := strings.Index(cur, secHeader)
		if hIdx < 0 {
			if i == 0 {
				return "", errors.New("الراوتر استجاب عبر Telnet لكنه لا يوفر شل Linux POSIX (قد يكون CLI مصنع مقفول أو نظام غير Linux مثل MikroTik/VxWorks)")
			}
			continue
		}
		body := cur[hIdx+len(secHeader):]
		if eIdx := strings.Index(body, okMark); eIdx >= 0 {
			body = body[:eIdx]
		}
		body = strings.TrimSpace(body)
		assembled.WriteString(secHeader + "\n")
		if body != "" {
			assembled.WriteString(body + "\n")
		}
	}

	assembled.WriteString(topologyProbeEnd + "\n")
	_ = sendLine("exit")
	return assembled.String(), nil
}
