// DOCARA-Lite — Stage 2 Pure Logic: Smart Node Pairing & Universal Pure AP Demotion
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

const maxPairedNodes = 16

// PairedNode is persisted in AppConfig.PairedNodes (ZERO credentials stored).
type PairedNode struct {
	ID           string `json:"id"`
	IP           string `json:"ip"`
	MAC          string `json:"mac,omitempty"`
	Name         string `json:"name,omitempty"`
	Role         string `json:"role"` // "vault" | "managed_ap" | "standby_portal"
	Vendor       string `json:"vendor,omitempty"`
	Model        string `json:"model,omitempty"`
	BinaryTarget string `json:"binary_target,omitempty"`
	Tier         int    `json:"tier,omitempty"`
	RAMTotalMB   int    `json:"ram_total_mb,omitempty"`
	PairedAt     string `json:"paired_at,omitempty"`
	LastStatus   string `json:"last_status,omitempty"`
}

// APDemotionOptions controls safe Pure AP Demotion behavior on a remote router.
type APDemotionOptions struct {
	DisableDHCP       bool `json:"disable_dhcp"`
	StopPortal        bool `json:"stop_portal"`
	StopVault         bool `json:"stop_vault"`
	CleanFirewall     bool `json:"clean_firewall"`
	RemovePortalBoot  bool `json:"remove_portal_boot"`
	SaveAsManagedAP   bool `json:"save_as_managed_ap"`
	ConfirmZeroLockin bool `json:"confirm"`
}

// APDemotionPlan is the pre-flight safety audit before touching a target router.
type APDemotionPlan struct {
	Allowed        bool     `json:"allowed"`
	TargetIP       string   `json:"target_ip"`
	Adapter        string   `json:"adapter"` // "zte-sendcmd" | "openwrt-uci" | "generic-linux"
	ActionsSummary []string `json:"actions_summary"`
	Blockers       []string `json:"blockers,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// APDemotionVerify captures live post-demotion proof collected over Telnet.
type APDemotionVerify struct {
	VerifiedClean   bool     `json:"verified_clean"`
	PortalStopped   bool     `json:"portal_stopped"`
	VaultStopped    bool     `json:"vault_stopped"`
	FirewallClean   bool     `json:"firewall_clean"`
	DHCPDisabled    bool     `json:"dhcp_disabled"`
	RemainingChains []string `json:"remaining_chains,omitempty"`
	AdapterUsed     string   `json:"adapter_used"`
	Summary         string   `json:"summary"`
	StepDetails     []string `json:"step_details,omitempty"`
}

// extractZTEAttr extracts an exact XML attribute value (e.g. "val" without matching "defval").
func extractZTEAttr(line, attr string) (string, bool) {
	needle := attr + `="`
	search := line
	offset := 0
	for {
		idx := strings.Index(search, needle)
		if idx < 0 {
			return "", false
		}
		absIdx := offset + idx
		// Require whitespace or '<' immediately before attribute name to prevent defval/val collisions
		if absIdx == 0 || line[absIdx-1] == ' ' || line[absIdx-1] == '\t' || line[absIdx-1] == '<' {
			rest := line[absIdx+len(needle):]
			if end := strings.IndexByte(rest, '"'); end >= 0 {
				return rest[:end], true
			}
			return "", false
		}
		advance := idx + len(needle)
		search = search[advance:]
		offset += advance
	}
}

// detectActualDHCPState distinguishes real DHCP servers from DNS-only dnsmasq on ZTE routers.
func detectActualDHCPState(dhcpCfg, psLow string, hasSendcmd, hasUCI bool) (active bool, backend string) {
	// 1. Authoritative ZTE CSPD DHCP4sServer check (works across F670L, H1601P, H188A, H168N, F660, etc.)
	for _, ln := range strings.Split(dhcpCfg, "\n") {
		trim := strings.TrimSpace(ln)
		if !strings.HasPrefix(trim, "ZTE_D4:") {
			continue
		}
		name, okN := extractZTEAttr(trim, "name")
		val, okV := extractZTEAttr(trim, "val")
		if okN && okV && name == "Enable" {
			if val == "1" {
				return true, "zte-sendcmd"
			}
			if val == "0" {
				return false, "zte-sendcmd"
			}
		}
	}

	// 2. Authoritative OpenWrt UCI dhcp.lan.ignore check
	if hasUCI {
		hasIgnore1 := false
		for _, ln := range strings.Split(dhcpCfg, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "UCI_D:") {
				low := strings.ToLower(ln)
				if strings.Contains(low, "'1'") || strings.Contains(low, `"1"`) || strings.HasSuffix(strings.TrimSpace(low), " 1") {
					hasIgnore1 = true
				}
			}
		}
		if hasIgnore1 {
			return false, "openwrt-uci"
		}
		if strings.Contains(psLow, "dnsmasq") || strings.Contains(psLow, "odhcpd") {
			return true, "openwrt-uci"
		}
	}

	// 3. Generic Linux fallback
	if strings.Contains(psLow, "udhcpd") {
		return true, "udhcpd"
	}
	if !hasSendcmd && strings.Contains(psLow, "dnsmasq") {
		return true, "dnsmasq"
	}
	if hasSendcmd {
		return false, "zte-sendcmd"
	}
	return false, ""
}

func isValidPairedRole(role string) bool {
	switch role {
	case "vault", "managed_ap", "standby_portal":
		return true
	default:
		return false
	}
}

func sanitizeNodeLabel(raw string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) || r == '<' || r == '>' || r == '"' || r == '\'' || r == '`' {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func normalizeOptionalMAC(raw string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return "", fmt.Errorf("صيغة عنوان MAC غير صالحة: %q", raw)
	}
	for _, p := range parts {
		if len(p) != 2 {
			return "", fmt.Errorf("صيغة عنوان MAC غير صالحة: %q", raw)
		}
		for _, c := range p {
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
				return "", fmt.Errorf("صيغة عنوان MAC غير صالحة: %q", raw)
			}
		}
	}
	return s, nil
}

// validatePairedNodeInput enforces strict validation before saving a paired node into config.json.
func validatePairedNodeInput(in PairedNode, localRouterIP string) (PairedNode, error) {
	ip, err := validateTopologyTargetIP(in.IP)
	if err != nil {
		return PairedNode{}, err
	}
	localIP, _ := validateTopologyTargetIP(localRouterIP)
	if localIP != "" && ip == localIP {
		return PairedNode{}, fmt.Errorf("لا يمكن ربط عنوان البورتال المحلي (%s) كعقدة خارجية", ip)
	}
	role := strings.ToLower(strings.TrimSpace(in.Role))
	if !isValidPairedRole(role) {
		return PairedNode{}, fmt.Errorf("دور العقدة غير صالح (%q) — المسموح: vault أو managed_ap أو standby_portal", in.Role)
	}
	mac, err := normalizeOptionalMAC(in.MAC)
	if err != nil {
		return PairedNode{}, err
	}
	name := sanitizeNodeLabel(in.Name, 48)
	if name == "" {
		switch role {
		case "vault":
			name = "Vault-" + ip
		case "managed_ap":
			name = "AP-" + ip
		default:
			name = "Node-" + ip
		}
	}
	tier := in.Tier
	if tier < 0 || tier > 4 {
		tier = 0
	}
	ram := in.RAMTotalMB
	if ram < 0 || ram > 65536 {
		ram = 0
	}
	return PairedNode{
		ID:           "node-" + strings.ReplaceAll(ip, ".", "-"),
		IP:           ip,
		MAC:          mac,
		Name:         name,
		Role:         role,
		Vendor:       sanitizeNodeLabel(in.Vendor, 40),
		Model:        sanitizeNodeLabel(in.Model, 48),
		BinaryTarget: sanitizeNodeLabel(in.BinaryTarget, 16),
		Tier:         tier,
		RAMTotalMB:   ram,
		PairedAt:     sanitizeNodeLabel(in.PairedAt, 32),
		LastStatus:   sanitizeNodeLabel(in.LastStatus, 64),
	}, nil
}

// upsertPairedNode inserts or updates a node keyed by IP, keeping list sorted and capped.
func upsertPairedNode(list []PairedNode, node PairedNode) ([]PairedNode, error) {
	out := make([]PairedNode, 0, len(list)+1)
	updated := false
	for _, cur := range list {
		if cur.IP == node.IP {
			if node.PairedAt == "" {
				node.PairedAt = cur.PairedAt
			}
			out = append(out, node)
			updated = true
		} else {
			out = append(out, cur)
		}
	}
	if !updated {
		if len(out) >= maxPairedNodes {
			return nil, fmt.Errorf("تم الوصول للحد الأقصى للعُقد المربوطة (%d)", maxPairedNodes)
		}
		out = append(out, node)
	}
	sort.Slice(out, func(i, j int) bool { return compareIPv4(out[i].IP, out[j].IP) < 0 })
	return out, nil
}

// removePairedNode removes a node by IP and returns (newList, removedBool).
func removePairedNode(list []PairedNode, ip string) ([]PairedNode, bool) {
	cleanIP := strings.TrimSpace(ip)
	out := make([]PairedNode, 0, len(list))
	removed := false
	for _, cur := range list {
		if cur.IP == cleanIP {
			removed = true
			continue
		}
		out = append(out, cur)
	}
	return out, removed
}

func detectAPDemotionAdapter(np *NodeProfile) string {
	switch {
	case np.HasSendcmd:
		return "zte-sendcmd"
	case np.HasUCI:
		return "openwrt-uci"
	default:
		return "generic-linux"
	}
}

// evaluatePureAPDemotionPreFlight applies Zero-Lockout guards before executing Pure AP Demotion.
func evaluatePureAPDemotionPreFlight(target *NodeProfile, localRouterIP, activeVaultURL string, localPersistTier int, localUSBWritable bool, opts APDemotionOptions) APDemotionPlan {
	plan := APDemotionPlan{
		Allowed:  true,
		TargetIP: target.IP,
		Adapter:  detectAPDemotionAdapter(target),
	}

	localIP, _ := validateTopologyTargetIP(localRouterIP)
	vaultIP := extractVaultHostIP(activeVaultURL)

	// Guard 1: Zero-Lockout — never demote the active local Portal router via Stage-2 AP Demotion
	if target.IsLocal || (localIP != "" && target.IP == localIP) {
		plan.Allowed = false
		plan.Blockers = append(plan.Blockers,
			"حارس Zero-Lockout: لا يمكن تحويل راوتر البورتال النشط حالياً إلى Access Point نقي مباشرةً بدون نقل البورتال أولاً (استخدم مبدّل الأوضاع في المرحلة 3 لضمان المزامنة والتحقق قبل النقل).")
	}

	// Guard 2: Target must be reachable Linux POSIX router
	if !target.Reachable {
		plan.Allowed = false
		plan.Blockers = append(plan.Blockers, "الراوتر المستهدف غير مستجيب للفحص عبر Telnet.")
	}

	// Guard 3: Protect active Vault dependency if local Portal is Tier 4 with no local USB
	isActiveVault := vaultIP != "" && target.IP == vaultIP
	if isActiveVault && opts.StopVault {
		if localPersistTier == 4 && !localUSBWritable {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers,
				fmt.Sprintf("حارس Zero-Lockout: الراوتر %s هو خزنة Vault النشطة حالياً والبورتال المحلي في المستوى Tier 4 بدون فلاشة USB محلية — إيقاف Vault سيفقد حفظ الأرصدة والإيقاظ التلقائي.", target.IP))
		} else {
			plan.Warnings = append(plan.Warnings,
				fmt.Sprintf("تنبيه: %s يعمل حالياً كخزنة Vault مرتبطة بالبورتال — إيقاف docara_vault سيفصل المزامنة عن هذا الراوتر.", target.IP))
		}
	} else if isActiveVault {
		plan.Warnings = append(plan.Warnings,
			fmt.Sprintf("الراوتر %s هو خزنة Vault النشطة — سيتم تنظيف أي بورتال/جدار ناري/DHCP مصنعي عليه مع إبقاء docara_vault آمناً.", target.IP))
	}

	// Guard 4: Warn when uid!=0 on non-ZTE routers if disabling DHCP or boot hooks
	if target.EUID != 0 {
		if opts.RemovePortalBoot {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("الصلاحية على الهدف uid=%d — لن يتم تعديل ملفات الإقلاع المحمية تلقائياً.", target.EUID))
		}
		if !target.HasSendcmd && opts.DisableDHCP {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("الصلاحية على الهدف uid=%d وقد يتطلب إيقاف DHCP يدوياً من صفحة الراوتر.", target.EUID))
		}
	}

	// Guard 5: Warn if target currently carries a WAN default route
	if target.HasWANDefault {
		plan.Warnings = append(plan.Warnings,
			fmt.Sprintf("هذا الراوتر يمتلك مسار WAN افتراضي (%s) — بعد تحويله إلى Access Point نقي، وصّله عبر منفذ LAN-to-LAN فقط مع راوتر البورتال.", target.WANIface))
	}

	// Build deterministic action summary
	if opts.StopPortal {
		plan.ActionsSummary = append(plan.ActionsSummary, "إيقاف أي عملية docara_portal تعمل على الراوتر المستهدف.")
	}
	if opts.StopVault {
		plan.ActionsSummary = append(plan.ActionsSummary, "إيقاف عملية docara_vault على الراوتر المستهدف.")
	}
	if opts.CleanFirewall {
		plan.ActionsSummary = append(plan.ActionsSummary, "تنظيف كامل لجميع سلاسل وقفزات DOCARA_* من iptables (filter/nat/mangle) وip6tables.")
	}
	if opts.DisableDHCP {
		switch plan.Adapter {
		case "zte-sendcmd":
			plan.ActionsSummary = append(plan.ActionsSummary, "تعطيل سيرفر DHCP المصنعي على ZTE عبر sendcmd (DHCP4sServer 0 Enable 0 + DHCP6S 0 Enable 0 + DB save).")
		case "openwrt-uci":
			plan.ActionsSummary = append(plan.ActionsSummary, "تعطيل سيرفر DHCP على OpenWrt عبر uci (dhcp.lan.ignore=1 + uci commit + إعادة تشغيل dnsmasq).")
		default:
			plan.ActionsSummary = append(plan.ActionsSummary, "إيقاف خدمة udhcpd إن كانت تعمل على الراوتر.")
		}
	}
	if opts.RemovePortalBoot && target.EUID == 0 {
		plan.ActionsSummary = append(plan.ActionsSummary, "إزالة خطاف التشغيل التلقائي الخاص بـ docara_portal (إن وُجد في المسارات المُدارة).")
	}
	plan.ActionsSummary = append(plan.ActionsSummary, "تنفيذ فحص تحقق حي (VERIFY) بعد التعديل لإثبات إيقاف البورتال وDHCP وخلو الجدار الناري من DOCARA_*.")

	if len(plan.ActionsSummary) == 1 {
		plan.Allowed = false
		plan.Blockers = append(plan.Blockers, "لم يتم تحديد أي إجراء تنفيذي للتحويل.")
	}
	return plan
}

// buildPureAPDemotionSteps generates short (<= 215 bytes), echo-immune, zero-/dev/null POSIX steps
// for converting a remote router into a Pure Access Point and verifying the end state.
func buildPureAPDemotionSteps(target *NodeProfile, opts APDemotionOptions) []TopoProbeStep {
	adapter := detectAPDemotionAdapter(target)
	var steps []TopoProbeStep

	if opts.StopPortal {
		steps = append(steps,
			TopoProbeStep{"STOP_PORTAL", `for p in $(ps 2>&1 | awk '!/awk/ && /docara_portal/{print $1}'); do kill "$p" 2>&1; done; sleep 1; echo "STOP_P_DONE"`},
		)
	}
	if opts.StopVault {
		steps = append(steps,
			TopoProbeStep{"STOP_WD", `for p in $(ps 2>&1 | awk '!/awk/ && /watchdog\.sh/{print $1}'); do kill "$p" 2>&1; done; echo "WD_STOP"`},
			TopoProbeStep{"STOP_VAULT", `for p in $(ps 2>&1 | awk '!/awk/ && /docara_vault/{print $1}'); do kill "$p" 2>&1; done; sleep 1; echo "STOP_V_DONE"`},
		)
	}

	if opts.CleanFirewall {
		// Remove all jump rules pointing to any DOCARA_* chain in filter, nat, and ip6tables, then flush & delete (each <= 215B)
		steps = append(steps,
			TopoProbeStep{"FW_IN", `for n in $(iptables -L INPUT --line-numbers -n 2>&1 | awk '/DOCARA_/{print $1}' | sort -rn); do iptables -D INPUT "$n" 2>&1; done`},
			TopoProbeStep{"FW_FWD", `for n in $(iptables -L FORWARD --line-numbers -n 2>&1 | awk '/DOCARA_/{print $1}' | sort -rn); do iptables -D FORWARD "$n" 2>&1; done`},
			TopoProbeStep{"FW_FLT_X", `for ch in DOCARA_IN DOCARA_FWD DOCARA_FWD_DN DOCARA_ACCT_UP DOCARA_ACCT_DN; do iptables -F "$ch" 2>&1; iptables -X "$ch" 2>&1; done`},
			TopoProbeStep{"FW_NAT", `for n in $(iptables -t nat -L PREROUTING --line-numbers -n 2>&1 | awk '/DOCARA_/{print $1}' | sort -rn); do iptables -t nat -D PREROUTING "$n" 2>&1; done`},
			TopoProbeStep{"FW_NAT_X", `iptables -t nat -F DOCARA_NAT 2>&1; iptables -t nat -X DOCARA_NAT 2>&1`},
			TopoProbeStep{"FW_IP6", `for n in $(ip6tables -L FORWARD --line-numbers -n 2>&1 | awk '/DOCARA_/{print $1}' | sort -rn); do ip6tables -D FORWARD "$n" 2>&1; done`},
			TopoProbeStep{"FW_IP6_X", `ip6tables -F DOCARA_FWD6 2>&1; ip6tables -X DOCARA_FWD6 2>&1`},
		)
	}

	if opts.DisableDHCP {
		switch adapter {
		case "zte-sendcmd":
			steps = append(steps,
				TopoProbeStep{"DHCP_ZTE4", `sendcmd 1 DB set DHCP4sServer 0 Enable 0 2>&1; echo "ZTE_D4_SET"`},
				TopoProbeStep{"DHCP_ZTE6", `sendcmd 1 DB set DHCP6S 0 Enable 0 2>&1; sendcmd 1 DB save 2>&1; echo "ZTE_DB_SAVED"`},
			)
		case "openwrt-uci":
			steps = append(steps,
				TopoProbeStep{"DHCP_UCI", `uci set dhcp.lan.ignore=1 2>&1; uci commit dhcp 2>&1; /etc/init.d/dnsmasq restart 2>&1; echo "UCI_DHCP_OFF"`},
			)
		default:
			steps = append(steps,
				TopoProbeStep{"DHCP_GEN", `for p in $(ps 2>&1 | awk '!/awk/ && /udhcpd/{print $1}'); do kill "$p" 2>&1; done; echo "GEN_DHCP_OFF"`},
			)
		}
	}

	if opts.RemovePortalBoot && target.EUID == 0 {
		steps = append(steps,
			TopoProbeStep{"BOOT_CLEAN", `[ -f /etc/init.d/docara_lite ] && /etc/init.d/docara_lite disable 2>&1; rm -f /etc/init.d/docara_lite 2>&1; echo "BOOT_CLEAN_DONE"`},
		)
	}

	// Authoritative post-action verification steps (read-only proof, each <= 215B!)
	steps = append(steps,
		TopoProbeStep{"V_PS", `ps 2>&1 | awk '!/awk/ && /docara_portal|docara_vault|udhcpd/{print}'`},
		TopoProbeStep{"V_IPT", `iptables -L -n 2>&1 | awk '/^Chain DOCARA_/{print $2}'; iptables -t nat -L -n 2>&1 | awk '/^Chain DOCARA_/{print $2}'`},
		TopoProbeStep{"V_IPT", `ip6tables -L -n 2>&1 | awk '/^Chain DOCARA_/{print $2}'`},
		TopoProbeStep{"V_DHCP", `sendcmd 1 DB p DHCP4sServer 2>&1 | awk '/Enable/{print "ZTE_D4:"$0}'; [ -r /etc/config/dhcp ] && awk '/ignore/{print "UCI_D:"$0}' /etc/config/dhcp`},
	)
	return steps
}

// parseAPDemotionVerifyResult inspects the post-action VERIFY output and produces an exact verdict.
func parseAPDemotionVerifyResult(raw string, target *NodeProfile, opts APDemotionOptions) APDemotionVerify {
	sec := splitProbeSections(raw)
	adapter := detectAPDemotionAdapter(target)
	res := APDemotionVerify{
		AdapterUsed: adapter,
	}

	psLow := strings.ToLower(sec["V_PS"])
	res.PortalStopped = !strings.Contains(psLow, "docara_portal")
	res.VaultStopped = !strings.Contains(psLow, "docara_vault")

	chainSeen := make(map[string]bool)
	for _, ln := range strings.Split(sec["V_IPT"], "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "DOCARA_") && !chainSeen[t] {
			chainSeen[t] = true
			res.RemainingChains = append(res.RemainingChains, t)
		}
	}
	sort.Strings(res.RemainingChains)
	res.FirewallClean = len(res.RemainingChains) == 0

	dhcpActive, _ := detectActualDHCPState(sec["V_DHCP"], psLow, target.HasSendcmd, target.HasUCI)
	res.DHCPDisabled = !dhcpActive

	okPortal := !opts.StopPortal || res.PortalStopped
	okVault := !opts.StopVault || res.VaultStopped
	okFW := !opts.CleanFirewall || res.FirewallClean
	okDHCP := !opts.DisableDHCP || res.DHCPDisabled
	res.VerifiedClean = okPortal && okVault && okFW && okDHCP

	if opts.StopPortal {
		if res.PortalStopped {
			res.StepDetails = append(res.StepDetails, "إيقاف docara_portal: تم التحقق (متوقف 100%) ✓")
		} else {
			res.StepDetails = append(res.StepDetails, "إيقاف docara_portal: لا تزال العملية تعمل ✕")
		}
	}
	if opts.StopVault {
		if res.VaultStopped {
			res.StepDetails = append(res.StepDetails, "إيقاف docara_vault: تم التحقق (متوقف 100%) ✓")
		} else {
			res.StepDetails = append(res.StepDetails, "إيقاف docara_vault: لا تزال العملية تعمل ✕")
		}
	}
	if opts.CleanFirewall {
		if res.FirewallClean {
			res.StepDetails = append(res.StepDetails, "تنظيف سلاسل DOCARA_* من الجدار الناري: نظيف 100% ✓")
		} else {
			res.StepDetails = append(res.StepDetails, fmt.Sprintf("تنظيف الجدار الناري: سلاسل متبقية (%s) ✕", strings.Join(res.RemainingChains, ", ")))
		}
	}
	if opts.DisableDHCP {
		if res.DHCPDisabled {
			res.StepDetails = append(res.StepDetails, fmt.Sprintf("تعطيل DHCP (%s): معطّل 100%% ✓", adapter))
		} else {
			res.StepDetails = append(res.StepDetails, fmt.Sprintf("تعطيل DHCP (%s): لا يزال نشطاً ✕", adapter))
		}
	}

	if res.VerifiedClean {
		res.Summary = fmt.Sprintf("تم تحويل %s إلى Access Point نقي بنجاح وتم التحقق من كل الشروط ✓ — يمكنك توصيله بسلك LAN-to-LAN مع البورتال.", target.IP)
	} else {
		res.Summary = fmt.Sprintf("اكتمل التنفيذ على %s مع وجود بنود لم تتحقق بالكامل — راجع تفاصيل التحقق أدناه.", target.IP)
	}
	return res
}
