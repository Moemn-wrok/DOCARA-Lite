// DOCARA-Lite — Stage 2 HTTP API: Smart Node Pairing & Zero-Lockout Pure AP Demotion
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (p *Portal) getPairedNodesCopy() []PairedNode {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.cfg.PairedNodes) == 0 {
		return []PairedNode{}
	}
	out := make([]PairedNode, len(p.cfg.PairedNodes))
	copy(out, p.cfg.PairedNodes)
	return out
}

func (p *Portal) handleAdminTopologyNodes(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"paired_nodes": p.getPairedNodesCopy(),
	})
}

func (p *Portal) handleAdminTopologyPairNode(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		IP           string `json:"ip"`
		MAC          string `json:"mac"`
		Name         string `json:"name"`
		Role         string `json:"role"`
		Vendor       string `json:"vendor"`
		Model        string `json:"model"`
		BinaryTarget string `json:"binary_target"`
		Tier         int    `json:"tier"`
		RAMTotalMB   int    `json:"ram_total_mb"`
		LastStatus   string `json:"last_status"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات ربط العقدة غير صالحة"})
		return
	}

	p.topoMu.Lock()
	defer p.topoMu.Unlock()

	p.mu.Lock()
	localIP := strings.TrimSpace(p.cfg.RouterIP)
	if localIP == "" {
		localIP = "10.0.0.1"
	}
	inNode := PairedNode{
		IP:           req.IP,
		MAC:          req.MAC,
		Name:         req.Name,
		Role:         req.Role,
		Vendor:       req.Vendor,
		Model:        req.Model,
		BinaryTarget: req.BinaryTarget,
		Tier:         req.Tier,
		RAMTotalMB:   req.RAMTotalMB,
		PairedAt:     time.Now().Format("2006-01-02 15:04:05"),
		LastStatus:   req.LastStatus,
	}
	if inNode.LastStatus == "" {
		inNode.LastStatus = "مربوط بالنظام ✓"
	}
	cleanNode, err := validatePairedNodeInput(inNode, localIP)
	if err != nil {
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated, err := upsertPairedNode(p.cfg.PairedNodes, cleanNode)
	if err != nil {
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p.cfg.PairedNodes = updated
	p.markConfigDirtyLocked(true)
	nodesCopy := append([]PairedNode{}, updated...)
	p.mu.Unlock()

	p.flushDirtySync(false)
	p.logEvent("vf", "topology", "ok", "ربط راوتر بالنظام (Smart Pairing)",
		fmt.Sprintf("ip=%s role=%s name=%s vendor=%s tier=%d", cleanNode.IP, cleanNode.Role, cleanNode.Name, cleanNode.Vendor, cleanNode.Tier))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"node":         cleanNode,
		"paired_nodes": nodesCopy,
	})
}

func (p *Portal) handleAdminTopologyUnpairNode(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات طلب فك الربط غير صالحة"})
		return
	}
	cleanIP, err := validateTopologyTargetIP(req.IP)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	p.topoMu.Lock()
	defer p.topoMu.Unlock()

	p.mu.Lock()
	updated, removed := removePairedNode(p.cfg.PairedNodes, cleanIP)
	if !removed {
		p.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("العقدة %s غير موجودة في قائمة العُقد المربوطة", cleanIP)})
		return
	}
	p.cfg.PairedNodes = updated
	p.markConfigDirtyLocked(true)
	nodesCopy := append([]PairedNode{}, updated...)
	p.mu.Unlock()

	p.flushDirtySync(false)
	p.logEvent("vf", "topology", "warn", "فك ربط راوتر من النظام", fmt.Sprintf("ip=%s", cleanIP))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"removed_ip":   cleanIP,
		"paired_nodes": nodesCopy,
	})
}

func boolOrDefault(ptr *bool, def bool) bool {
	if ptr == nil {
		return def
	}
	return *ptr
}

func (p *Portal) handleAdminTopologyDemoteAP(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		IP               string `json:"ip"`
		Port             int    `json:"port"`
		Username         string `json:"username"`
		Password         string `json:"password"`
		Name             string `json:"name"`
		DisableDHCP      *bool  `json:"disable_dhcp"`
		StopPortal       *bool  `json:"stop_portal"`
		StopVault        *bool  `json:"stop_vault"`
		CleanFirewall    *bool  `json:"clean_firewall"`
		RemovePortalBoot *bool  `json:"remove_portal_boot"`
		SaveAsManagedAP  *bool  `json:"save_as_managed_ap"`
		DryRun           bool   `json:"dry_run"`
		Confirm          bool   `json:"confirm"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات طلب التحويل إلى Access Point غير صالحة"})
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رقم منفذ Telnet غير صالح"})
		return
	}
	if !req.DryRun && !req.Confirm {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "يجب تفعيل التأكيد الصريح لتنفيذ التحويل، أو استخدام المعاينة المسبقة أولاً"})
		return
	}

	opts := APDemotionOptions{
		DisableDHCP:       boolOrDefault(req.DisableDHCP, true),
		StopPortal:        boolOrDefault(req.StopPortal, true),
		StopVault:         boolOrDefault(req.StopVault, false),
		CleanFirewall:     boolOrDefault(req.CleanFirewall, true),
		RemovePortalBoot:  boolOrDefault(req.RemovePortalBoot, false),
		SaveAsManagedAP:   boolOrDefault(req.SaveAsManagedAP, true),
		ConfirmZeroLockin: req.Confirm,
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

	p.persistMu.Lock()
	localTier := p.persist.Tier
	p.persistMu.Unlock()
	if localTier == 0 {
		localTier = 4
	}
	localUSB := detectLocalUSBWritable()

	// Fast Zero-Lockout guard: block local active Portal before opening any Telnet session
	if cleanIP == localIP {
		localStub := &NodeProfile{IP: cleanIP, IsLocal: true, Reachable: true}
		plan := evaluatePureAPDemotionPreFlight(localStub, localIP, vaultURL, localTier, localUSB, opts)
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"ok":      false,
			"error":   plan.Blockers[0],
			"dry_run": req.DryRun,
			"plan":    plan,
		})
		return
	}

	// Zero-Trust Step 1: Always run live read-only Telnet probe of the target before deciding or writing
	rawProbe, err := runReadOnlyTelnetProbe(cleanIP, port, req.Username, req.Password, topoTelnetHardBudget)
	if err != nil {
		p.logEvent("vf", "topology", "warn", "فشل الفحص المسبق قبل تحويل AP", fmt.Sprintf("ip=%s err=%s", cleanIP, err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	np := parseTelnetProbeOutput(cleanIP, rawProbe, false)
	if !np.Reachable {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "تم الاتصال عبر Telnet لكن لم تُستلم بيانات فحص صالحة من الهدف"})
		return
	}

	// Zero-Lockout Step 2: Evaluate server-side pre-flight plan from real probed facts
	plan := evaluatePureAPDemotionPreFlight(&np, localIP, vaultURL, localTier, localUSB, opts)
	if req.DryRun {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"dry_run": true,
			"profile": np,
			"plan":    plan,
		})
		return
	}
	if !plan.Allowed {
		errMsg := "رفض حارس Zero-Lockout تنفيذ التحويل"
		if len(plan.Blockers) > 0 {
			errMsg = plan.Blockers[0]
		}
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"ok":      false,
			"error":   errMsg,
			"dry_run": false,
			"profile": np,
			"plan":    plan,
		})
		return
	}

	// Flush Portal state before touching any peer router
	p.flushDirtySync(false)

	// Step 3: Execute short, lockstep, zero-/dev/null Pure AP Demotion + live VERIFY steps
	steps := buildPureAPDemotionSteps(&np, opts)
	execOut, err := runTelnetSteps(cleanIP, port, req.Username, req.Password, steps, topoTelnetExecBudget)
	if err != nil {
		p.logEvent("vf", "topology", "error", "فشل تنفيذ التحويل إلى Access Point نقي", fmt.Sprintf("ip=%s err=%s", cleanIP, err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	verify := parseAPDemotionVerifyResult(execOut, &np, opts)

	// Step 4: Optionally save/update node as managed_ap in config.json once verified clean
	if opts.SaveAsManagedAP && verify.VerifiedClean {
		nodeName := sanitizeNodeLabel(req.Name, 48)
		if nodeName == "" {
			if np.Model != "" {
				nodeName = np.Model + " (AP)"
			} else {
				nodeName = "AP-" + cleanIP
			}
		}
		if cleanNode, verr := validatePairedNodeInput(PairedNode{
			IP:           cleanIP,
			Name:         nodeName,
			Role:         "managed_ap",
			Vendor:       np.Vendor,
			Model:        np.Model,
			BinaryTarget: np.BinaryTarget,
			Tier:         np.Persistence.Tier,
			RAMTotalMB:   np.RAMTotalMB,
			PairedAt:     time.Now().Format("2006-01-02 15:04:05"),
			LastStatus:   "Access Point نقي (مُتحقق ✓)",
		}, localIP); verr == nil {
			p.mu.Lock()
			if updated, uerr := upsertPairedNode(p.cfg.PairedNodes, cleanNode); uerr == nil {
				p.cfg.PairedNodes = updated
				p.markConfigDirtyLocked(true)
			}
			p.mu.Unlock()
			p.flushDirtySync(false)
		}
	}

	evLevel := "ok"
	if !verify.VerifiedClean {
		evLevel = "warn"
	}
	p.logEvent("vf", "topology", evLevel, "تحويل راوتر إلى Access Point نقي",
		fmt.Sprintf("ip=%s adapter=%s verified=%v portal_off=%v fw_clean=%v dhcp_off=%v",
			cleanIP, verify.AdapterUsed, verify.VerifiedClean, verify.PortalStopped, verify.FirewallClean, verify.DHCPDisabled))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"dry_run":      false,
		"profile":      np,
		"plan":         plan,
		"verify":       verify,
		"paired_nodes": p.getPairedNodesCopy(),
	})
}
