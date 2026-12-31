// DOCARA-Lite — Adaptive Topology Radar & Profiler HTTP API (Read-Only Stage 1)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
)

func (p *Portal) handleAdminTopologyScan(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	p.topoMu.Lock()
	defer p.topoMu.Unlock()

	p.mu.Lock()
	routerIP := strings.TrimSpace(p.cfg.RouterIP)
	if routerIP == "" {
		routerIP = "10.0.0.1"
	}
	vaultURL := strings.TrimSpace(p.vaultURL)
	vaultOK := p.vaultOK
	devCopy := make(map[string]string, len(p.devNames))
	for k, v := range p.devNames {
		devCopy[k] = v
	}
	dhcpCopy := make(map[string]string, len(p.dhcpHosts))
	for k, v := range p.dhcpHosts {
		dhcpCopy[k] = v
	}
	pairedCopy := append([]PairedNode{}, p.cfg.PairedNodes...)
	p.mu.Unlock()

	peers := annotatePeersWithPairedNodes(scanLANPeers(routerIP, vaultURL, devCopy, dhcpCopy), pairedCopy)
	curMode := "single-router"
	if vaultURL != "" {
		curMode = "dual-router"
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"current_mode": curMode,
		"router_ip":    routerIP,
		"vault_url":    vaultURL,
		"vault_ok":     vaultOK,
		"host_arch":    runtime.GOARCH,
		"peers":        peers,
		"paired_nodes": pairedCopy,
	})
}

func (p *Portal) handleAdminTopologyProbe(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
		Local    bool   `json:"local"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات طلب الفحص غير صالحة"})
		return
	}

	p.topoMu.Lock()
	defer p.topoMu.Unlock()

	p.mu.Lock()
	localIP := strings.TrimSpace(p.cfg.RouterIP)
	if localIP == "" {
		localIP = "10.0.0.1"
	}
	vaultURL := strings.TrimSpace(p.vaultURL)
	p.mu.Unlock()

	// Local router fast path (read-only /bin/sh -c without Telnet credentials)
	if req.Local || (strings.TrimSpace(req.IP) == localIP && strings.TrimSpace(req.Username) == "") {
		np, err := runLocalReadOnlyProbe(localIP, vaultURL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		p.logEvent("vf", "topology", "ok", "فحص الراوتر المحلي (Topology Audit)",
			fmt.Sprintf("ip=%s vendor=%s ram=%dMB tier=%d role=%s", np.IP, np.Vendor, np.RAMTotalMB, np.Persistence.Tier, np.Advice.RecommendedRole))
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"profile": np,
		})
		return
	}

	cleanIP, err := validateTopologyTargetIP(req.IP)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if _, err := sanitizeTelnetCred(req.Username, 64, true); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if _, err := sanitizeTelnetCred(req.Password, 128, true); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	port := req.Port
	if port == 0 {
		port = 23
	}
	if port < 1 || port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رقم المنفذ غير صالح"})
		return
	}

	rawOut, err := runReadOnlyTelnetProbe(cleanIP, port, req.Username, req.Password, topoTelnetHardBudget)
	if err != nil {
		p.logEvent("vf", "topology", "warn", "فشل الفحص العميق عبر Telnet", fmt.Sprintf("ip=%s port=%d err=%s", cleanIP, port, err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	probeVault := ""
	if cleanIP == localIP {
		probeVault = vaultURL
	}
	np := parseTelnetProbeOutputWithVault(cleanIP, rawOut, probeVault, cleanIP == localIP)
	if !np.Reachable {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "تم الاتصال عبر Telnet لكن لم تُستلم مخرجات فحص صالحة من الشل"})
		return
	}

	p.logEvent("vf", "topology", "ok", "فحص راوتر عبر Telnet (قراءة فقط)",
		fmt.Sprintf("ip=%s vendor=%s arch=%s ram=%dMB uid=%d tier=%d rec=%s",
			np.IP, np.Vendor, np.BinaryTarget, np.RAMTotalMB, np.EUID, np.Persistence.Tier, np.Advice.RecommendedRole))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"profile": np,
	})
}
