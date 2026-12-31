// DOCARA-Lite — Stage 3 Pure Logic: Adaptive Memory Profile, SHA-256 Verifier & Topology Mode Switcher
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
)

const (
	minMigrationUSBFreeKB = 24 * 1024 // >= 24 MB free on target USB for portal binary + DB + backups
	compact96MTunnelsCap  = 256
	compact96MEventLogCap = 150
)

// RuntimeMemoryLimits holds the active Go GC & tunnel limits resolved for this router.
type RuntimeMemoryLimits struct {
	Name            string `json:"name"` // "standard" | "compact-96m"
	DetectedRAMMB   int    `json:"detected_ram_mb"`
	GoMemLimitMB    int    `json:"go_mem_limit_mb"`
	GCPercent       int    `json:"gc_percent"`
	MaxTotalTunnels int    `json:"max_total_tunnels"`
	EventLogMaxRAM  int    `json:"event_log_max_ram"`
}

// TopologySwitchRequest describes a requested topology transition (Dual <-> Single Direct <-> Downstream Router).
type TopologySwitchRequest struct {
	TargetMode       string `json:"target_mode"`      // "dual-router" | "single-direct" | "downstream-router"
	ExecutionScope   string `json:"execution_scope"`  // "local" | "remote_migrate"
	TargetIP         string `json:"target_ip"`        // target router IP (remote portal or Vault IP in dual-router)
	TargetPort       int    `json:"target_port"`      // Telnet port (default 23) or Vault port in dual-router (default 9090)
	NewRouterIP      string `json:"new_router_ip"`    // desired LAN IP of the active Portal after switch
	UpstreamWANIP    string `json:"upstream_wan_ip"`  // upstream ISP router IP (checked for subnet collision in downstream-router)
	VaultURL         string `json:"vault_url"`        // required when target_mode == "dual-router"
	TargetUSBMount   string `json:"target_usb_mount"` // e.g. /mnt/usb1_1
	MemoryProfile    string `json:"memory_profile"`   // "auto" | "standard" | "compact-96m"
	DemoteOldPortal  bool   `json:"demote_old_portal"`
	DisableOldDHCP   bool   `json:"disable_old_dhcp"`
	StopTargetVault  bool   `json:"stop_target_vault"`
	ApplyWANHandover bool   `json:"apply_wan_handover"`
	SwapLANIP        bool   `json:"swap_lan_ip"`
	DryRun           bool   `json:"dry_run"`
	Confirm          bool   `json:"confirm"`
}

// TopologySwitchPlan is the deterministic pre-flight safety audit before any topology switch.
type TopologySwitchPlan struct {
	Allowed            bool     `json:"allowed"`
	TargetMode         string   `json:"target_mode"`
	ExecutionScope     string   `json:"execution_scope"`
	TargetIP           string   `json:"target_ip"`
	NewRouterIP        string   `json:"new_router_ip"`
	TargetUSBMount     string   `json:"target_usb_mount,omitempty"`
	ExecRunDir         string   `json:"exec_run_dir,omitempty"`
	USBNoExec          bool     `json:"usb_noexec"`
	PreStopVaultForVar bool     `json:"pre_stop_vault_for_var"`
	ResolvedVaultURL   string   `json:"resolved_vault_url,omitempty"`
	ResolvedMemProfile string   `json:"resolved_mem_profile"`
	StopTargetVault    bool     `json:"stop_target_vault"`
	TransferTool       string   `json:"transfer_tool,omitempty"` // "wget" | "curl" | "local"
	HealthzGateURL     string   `json:"healthz_gate_url,omitempty"`
	SwapLANIP          bool     `json:"swap_lan_ip,omitempty"`
	OldRouterNewIP     string   `json:"old_router_new_ip,omitempty"`
	ActionsSummary     []string `json:"actions_summary"`
	Blockers           []string `json:"blockers,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
	PostSwitchWiring   []string `json:"post_switch_wiring,omitempty"`
}

// MigrationFileCheck records source vs target cryptographic SHA-256 verification for one artifact.
type MigrationFileCheck struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	SourceSHA string `json:"source_sha256"`
	TargetSHA string `json:"target_sha256"`
	Matched   bool   `json:"matched"`
}

// TopologySwitchVerify is the authoritative post-switch cryptographic & /healthz proof.
type TopologySwitchVerify struct {
	Succeeded       bool                 `json:"succeeded"`
	TargetMode      string               `json:"target_mode"`
	ActivePortalURL string               `json:"active_portal_url"`
	SHAVerified     bool                 `json:"sha_verified"`
	HealthzPassed   bool                 `json:"healthz_passed"`
	OldRouterClean  bool                 `json:"old_router_clean"`
	FileChecks      []MigrationFileCheck `json:"file_checks,omitempty"`
	StepDetails     []string             `json:"step_details,omitempty"`
	Summary         string               `json:"summary"`
}

// computeFileSHA256 streams a file and returns its lowercase hex SHA-256 and byte length.
func computeFileSHA256(filePath string) (string, int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// runSHA256CLI implements `docara_portal -sha256 <file1> [file2...]` for stripped BusyBox routers without sha256sum.
func runSHA256CLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: docara_portal -sha256 <file> [file...]")
		return 2
	}
	exitCode := 0
	for _, fp := range args {
		sum, _, err := computeFileSHA256(fp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sha256 error %s: %v\n", fp, err)
			exitCode = 1
			continue
		}
		fmt.Printf("%s  %s\n", sum, fp)
	}
	return exitCode
}

func detectSystemTotalRAMMB() int {
	if runtime.GOOS != "linux" {
		return 0
	}
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	totalMB, _ := parseTopoMemInfoMB(string(raw))
	return totalMB
}

func normalizeMemoryProfilePref(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "compact", "compact-96m", "96m":
		return "compact-96m"
	case "standard", "full":
		return "standard"
	default:
		return "auto"
	}
}

func normalizeTopologyMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dual", "dual-router", "dual_router":
		return "dual-router"
	case "single", "single-direct", "single_direct", "single-router":
		return "single-direct"
	case "downstream", "downstream-router", "downstream_router":
		return "downstream-router"
	default:
		return ""
	}
}

// resolveRuntimeMemoryProfile deterministically chooses safe Go GC, GOMEMLIMIT, tunnel & log caps.
func resolveRuntimeMemoryProfile(totalRAMMB int, pref string, currentMaxTunnels, currentEventLogMax int) RuntimeMemoryLimits {
	norm := normalizeMemoryProfilePref(pref)
	compact := norm == "compact-96m" || (norm == "auto" && totalRAMMB > 0 && totalRAMMB <= compactPortalRAMMB)
	if compact {
		tunnels := currentMaxTunnels
		if tunnels <= 0 || tunnels > compact96MTunnelsCap {
			tunnels = compact96MTunnelsCap
		}
		evMax := currentEventLogMax
		if evMax <= 0 || evMax > compact96MEventLogCap {
			evMax = compact96MEventLogCap
		}
		return RuntimeMemoryLimits{
			Name:            "compact-96m",
			DetectedRAMMB:   totalRAMMB,
			GoMemLimitMB:    24,
			GCPercent:       15,
			MaxTotalTunnels: tunnels,
			EventLogMaxRAM:  evMax,
		}
	}
	tunnels := currentMaxTunnels
	if tunnels <= 0 {
		tunnels = 1024
	}
	evMax := currentEventLogMax
	if evMax <= 0 {
		evMax = 400
	}
	return RuntimeMemoryLimits{
		Name:            "standard",
		DetectedRAMMB:   totalRAMMB,
		GoMemLimitMB:    48,
		GCPercent:       25,
		MaxTotalTunnels: tunnels,
		EventLogMaxRAM:  evMax,
	}
}

// applyAdaptiveMemoryLimits enforces resolved runtime memory & concurrency limits on the live Portal process.
func applyAdaptiveMemoryLimits(pref string, currentMaxTunnels, currentEventLogMax int) RuntimeMemoryLimits {
	lim := resolveRuntimeMemoryProfile(detectSystemTotalRAMMB(), pref, currentMaxTunnels, currentEventLogMax)
	debug.SetGCPercent(lim.GCPercent)
	debug.SetMemoryLimit(int64(lim.GoMemLimitMB) << 20)
	return lim
}

func validatePrivateVaultURL(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return "", fmt.Errorf("عنوان خزنة Vault مطلوب للوضع المزدوج (مثال: http://10.0.0.2:9090)")
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("صيغة عنوان خزنة Vault غير صالحة: %q", raw)
	}
	if _, err := validateTopologyTargetIP(u.Hostname()); err != nil {
		return "", fmt.Errorf("عنوان IP الخاص بخزنة Vault غير مسموح: %v", err)
	}
	return u.Scheme + "://" + u.Host, nil
}

func validateSafeUSBMountPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("مسار فلاشة USB مطلوب")
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '/' || r == '_' || r == '-' || r == '.') {
			return "", fmt.Errorf("مسار فلاشة USB يحتوي على أحرف غير آمنة: %q", raw)
		}
	}
	clean := path.Clean(s)
	if strings.Contains(clean, "..") || (!strings.HasPrefix(clean, "/mnt/") && !strings.HasPrefix(clean, "/media/") && !strings.HasPrefix(clean, "/tmp/mnt/")) {
		return "", fmt.Errorf("مسار فلاشة USB يجب أن يكون تحت /mnt/ أو /media/: %q", clean)
	}
	return clean, nil
}

func validateUpstreamSubnetNoCollision(upstreamIP, newLANIP string) error {
	if strings.TrimSpace(upstreamIP) == "" {
		return nil
	}
	up, err := validateTopologyTargetIP(upstreamIP)
	if err != nil {
		return fmt.Errorf("عنوان راوتر الإنترنت العلوي (Upstream) غير صالح: %v", err)
	}
	lan, err := validateTopologyTargetIP(newLANIP)
	if err != nil {
		return fmt.Errorf("عنوان LAN الجديد للبورتال غير صالح: %v", err)
	}
	if sameSlash24(up, lan) {
		return fmt.Errorf("تعارض نطاقات الشبكة في وضع Downstream Router: راوتر الإنترنت العلوي (%s) وبوابة DOCARA (%s) على نفس الرينج /24 — غيّر أحدهما (مثلاً العلوي 192.168.1.1 والبورتال 10.0.0.1) لمنع انقطاع التوجيه.", up, lan)
	}
	return nil
}

// evaluateTopologySwitchPreFlight performs a deterministic, zero-lockout, zero-data-loss pre-flight check.
func evaluateTopologySwitchPreFlight(
	req TopologySwitchRequest,
	localProfile *NodeProfile,
	targetProfile *NodeProfile,
	listenPort int,
	currentVaultURL string,
) TopologySwitchPlan {
	mode := normalizeTopologyMode(req.TargetMode)
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 8080
	}
	scope := strings.ToLower(strings.TrimSpace(req.ExecutionScope))
	if scope != "remote_migrate" {
		scope = "local"
	}

	plan := TopologySwitchPlan{
		Allowed:        true,
		TargetMode:     mode,
		ExecutionScope: scope,
	}

	if mode == "" {
		plan.Allowed = false
		plan.Blockers = append(plan.Blockers, "وضع الطوبولوجيا المطلوب غير صالح — المسموح: dual-router أو single-direct أو downstream-router.")
		return plan
	}
	if mode == "dual-router" && scope == "remote_migrate" {
		scope = "local"
		plan.ExecutionScope = "local"
	}

	activeNode := localProfile
	if scope == "remote_migrate" {
		activeNode = targetProfile
	}
	if activeNode == nil || !activeNode.Reachable {
		plan.Allowed = false
		plan.Blockers = append(plan.Blockers, "تعذّر الحصول على تقرير فحص حي للراوتر المستهدف.")
		return plan
	}

	plan.TargetIP = activeNode.IP
	newRouterIP := strings.TrimSpace(req.NewRouterIP)
	if newRouterIP == "" {
		newRouterIP = activeNode.IP
	}
	cleanNewIP, err := validateTopologyTargetIP(newRouterIP)
	if err != nil {
		plan.Allowed = false
		plan.Blockers = append(plan.Blockers, fmt.Sprintf("عنوان البورتال الجديد غير صالح: %v", err))
		return plan
	}
	plan.NewRouterIP = cleanNewIP
	if scope == "remote_migrate" && localProfile != nil && (req.SwapLANIP || (cleanNewIP == localProfile.IP && cleanNewIP != activeNode.IP)) && cleanNewIP != activeNode.IP {
		plan.SwapLANIP = true
		plan.OldRouterNewIP = activeNode.IP
		if !activeNode.HasSendcmd || !localProfile.HasSendcmd {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers, "التبادل التلقائي لعناوين LAN IP مدعوم حالياً بين راوترات ZTE (sendcmd) فقط.")
		}
		if !req.DemoteOldPortal {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers, "حارس منع تصادم IP: يجب تفعيل «إيقاف وتنظيف البورتال القديم» عند تفعيل التبادل التلقائي لعناوين IP.")
		}
	}

	memPref := normalizeMemoryProfilePref(req.MemoryProfile)
	memLim := resolveRuntimeMemoryProfile(activeNode.RAMTotalMB, memPref, 1024, 400)
	plan.ResolvedMemProfile = memLim.Name
	plan.StopTargetVault = req.StopTargetVault || (scope == "remote_migrate" && memLim.Name == "compact-96m")

	if mode == "downstream-router" {
		if err := validateUpstreamSubnetNoCollision(req.UpstreamWANIP, cleanNewIP); err != nil {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers, err.Error())
		}
		if strings.TrimSpace(req.UpstreamWANIP) == "" {
			plan.Warnings = append(plan.Warnings, "تأكد أن نطاق راوتر الإنترنت العلوي (مثلاً 192.168.1.0/24) مختلف تماماً عن نطاق LAN لهذا الراوتر ("+cleanNewIP+"/24).")
		}
	}

	switch mode {
	case "dual-router":
		vURLRaw := strings.TrimSpace(req.VaultURL)
		if vURLRaw == "" && strings.TrimSpace(req.TargetIP) != "" {
			pPort := req.TargetPort
			if pPort <= 0 || pPort == 23 {
				pPort = 9090
			}
			vURLRaw = fmt.Sprintf("http://%s:%d", strings.TrimSpace(req.TargetIP), pPort)
		}
		if vURLRaw == "" {
			vURLRaw = strings.TrimSpace(currentVaultURL)
		}
		cleanVURL, verr := validatePrivateVaultURL(vURLRaw)
		if verr != nil {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers, verr.Error())
		} else {
			plan.ResolvedVaultURL = cleanVURL
			vIP := extractVaultHostIP(cleanVURL)
			if vIP != "" && vIP == cleanNewIP {
				plan.Allowed = false
				plan.Blockers = append(plan.Blockers, "عنوان خزنة Vault لا يمكن أن يكون نفس عنوان راوتر البورتال في الوضع المزدوج.")
			}
		}
		plan.TransferTool = "local"
		plan.HealthzGateURL = fmt.Sprintf("http://%s:%d/healthz", cleanNewIP, listenPort)
		plan.ActionsSummary = append(plan.ActionsSummary,
			fmt.Sprintf("ضبط وضع الطوبولوجيا على dual-router وربط البورتال بالخزنة %s.", plan.ResolvedVaultURL),
			"مزامنة جميع الأرصدة والإعدادات والملفات مع الخزنة قبل التفعيل.",
			"التحقق من استجابة الخزنة (/health) ثم إعادة تشغيل البورتال المحلي بسلاسة.",
		)
		plan.PostSwitchWiring = append(plan.PostSwitchWiring,
			fmt.Sprintf("تأكد من اتصال راوتر البورتال (%s) براوتر الخزنة (%s) عبر كابل Ethernet (LAN-to-LAN) داخل نفس النطاق.", cleanNewIP, extractVaultHostIP(plan.ResolvedVaultURL)),
		)

	case "single-direct", "downstream-router":
		if !activeNode.Advice.CanBePortal {
			plan.Allowed = false
			if len(activeNode.Advice.Blockers) > 0 {
				plan.Blockers = append(plan.Blockers, activeNode.Advice.Blockers...)
			} else {
				plan.Blockers = append(plan.Blockers, "الراوتر المستهدف غير مؤهل لتشغيل بوابة DOCARA-Lite.")
			}
		}

		usbMount := strings.TrimSpace(req.TargetUSBMount)
		if usbMount == "" && len(activeNode.USBMounts) > 0 {
			usbMount = activeNode.USBMounts[0]
		}
		if !activeNode.USBWritable || usbMount == "" {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers,
				fmt.Sprintf("حارس حفظ البيانات: تشغيل %s بدون خزنة Vault يتطلب فلاشة USB قابلة للكتابة لحفظ config.json والأرصدة والكروت.", activeNode.IP))
		} else if cleanUSB, uerr := validateSafeUSBMountPath(usbMount); uerr != nil {
			plan.Allowed = false
			plan.Blockers = append(plan.Blockers, uerr.Error())
		} else {
			plan.TargetUSBMount = cleanUSB
			plan.USBNoExec = activeNode.USBNoExec
			if activeNode.USBFreeKB > 0 && activeNode.USBFreeKB < minMigrationUSBFreeKB {
				plan.Allowed = false
				plan.Blockers = append(plan.Blockers,
					fmt.Sprintf("مساحة فلاشة USB المتاحة على %s غير كافية (%d MB — المطلوب على الأقل %d MB).", activeNode.IP, activeNode.USBFreeKB/1024, minMigrationUSBFreeKB/1024))
			}
			if activeNode.USBNoExec {
				if activeNode.TmpFreeKB > activeNode.VarFreeKB && activeNode.TmpFreeKB >= 15360 {
					plan.ExecRunDir = "/tmp/docara_apps"
				} else {
					plan.ExecRunDir = "/var/apps"
				}
				availRAMKB := activeNode.VarFreeKB
				if plan.ExecRunDir == "/tmp/docara_apps" {
					availRAMKB = activeNode.TmpFreeKB
				}
				effRAMKB := availRAMKB
				if activeNode.VarStalePortalKB > 0 && plan.ExecRunDir == "/var/apps" {
					effRAMKB += activeNode.VarStalePortalKB
					plan.Warnings = append(plan.Warnings,
						fmt.Sprintf("تم رصد نسخة قديمة متوقفة من docara_portal داخل /var/apps (%d MB) — سيتم حذفها تلقائياً لاسترداد مساحة الذاكرة قبل النقل.", activeNode.VarStalePortalKB/1024))
				}
				vaultReclaimKB := activeNode.VarVaultKB
				if vaultReclaimKB == 0 && activeNode.VaultRunning {
					vaultReclaimKB = 7680
				}
				if scope == "remote_migrate" && plan.StopTargetVault && vaultReclaimKB > 0 && availRAMKB > 0 && (availRAMKB+activeNode.VarStalePortalKB) < 14336 {
					plan.PreStopVaultForVar = true
					effRAMKB += vaultReclaimKB
				}
				if availRAMKB > 0 && effRAMKB < 13312 {
					plan.Allowed = false
					plan.Blockers = append(plan.Blockers,
						fmt.Sprintf("فلاشة USB مضمومة بوضع noexec ومساحة الذاكرة القابلة للتنفيذ (%s) المتاحة على %s هي %d MB فقط بعد الاسترداد (المطلوب >= 13 MB لتشغيل الثنائي).", plan.ExecRunDir, activeNode.IP, effRAMKB/1024))
				}
				plan.Warnings = append(plan.Warnings,
					fmt.Sprintf("فلاشة USB على %s مضمومة بوضع noexec (FAT32/vfat) — سيتم حفظ قاعدة البيانات والنسخة الدائمة على الفلاشة وتشغيل الثنائي من %s تلقائياً.", activeNode.IP, plan.ExecRunDir))
			} else {
				plan.ExecRunDir = path.Join(cleanUSB, "apps")
			}
			if scope == "remote_migrate" && plan.StopTargetVault && activeNode.WatchdogRunning {
				plan.Warnings = append(plan.Warnings,
					fmt.Sprintf("تم رصد watchdog.sh يعمل على %s — سيتم إيقافه قبل إيقاف docara_vault لمنع إعادة تشغيل الخزنة فوق البورتال.", activeNode.IP))
			}
		}

		if activeNode.Persistence.Tier == 4 {
			plan.Warnings = append(plan.Warnings,
				fmt.Sprintf("تنبيه استمرارية: الراوتر %s في المستوى Tier 4 (uid=%d) — لن يُعيد تشغيل البورتال تلقائياً بعد انقطاع الكهرباء بدون سكربت Auto-Wake من تبويب الاستمرارية.", activeNode.IP, activeNode.EUID))
		}
		if memLim.Name == "compact-96m" {
			plan.Warnings = append(plan.Warnings,
				fmt.Sprintf("سيُفعَّل بروفايل الذاكرة المضغوط compact-96m تلقائياً على %s (GOMEMLIMIT=24MB / 256 Tunnel / إيقاف docara_vault).", activeNode.IP))
		}

		if scope == "local" {
			plan.TransferTool = "local"
			plan.HealthzGateURL = fmt.Sprintf("http://%s:%d/healthz", cleanNewIP, listenPort)
			plan.ActionsSummary = append(plan.ActionsSummary,
				fmt.Sprintf("فك الاعتماد عن خزنة Vault وتوجيه التخزين الدائم مباشرةً إلى فلاشة USB (%s/apps) مع نسخ كافة الملفات والتحقق من SHA-256.", plan.TargetUSBMount),
				fmt.Sprintf("تفعيل وضع %s ببروفايل ذاكرة %s وحفظ config.json ذرياً.", mode, memLim.Name),
				"إعادة تشغيل البورتال المحلي بالمسار الدائم الجديد والتحقق عبر /healthz.",
			)
		} else {
			if !activeNode.MatchesHostBin {
				plan.Allowed = false
				plan.Blockers = append(plan.Blockers,
					fmt.Sprintf("معمارية الراوتر المستهدف (%s) تختلف عن معمارية البورتال الحالي — لا يمكن نقل الثنائي مباشرةً (ارفع ثنائي docara_portal_%s المناسب أولاً).", activeNode.BinaryTarget, activeNode.BinaryTarget))
			}
			switch {
			case activeNode.HasWget:
				plan.TransferTool = "wget"
			case activeNode.HasCurl:
				plan.TransferTool = "curl"
			default:
				plan.Allowed = false
				plan.Blockers = append(plan.Blockers,
					fmt.Sprintf("الراوتر المستهدف %s لا يحتوي على wget ولا curl لنقل الملفات بأمان عبر الشبكة المحلية.", activeNode.IP))
			}
			plan.HealthzGateURL = fmt.Sprintf("http://%s:%d/healthz", activeNode.IP, listenPort)
			plan.ActionsSummary = append(plan.ActionsSummary,
				fmt.Sprintf("فتح قناة نقل مؤقتة مقيدة بـ IP الهدف فقط ونقل الثنائي وكافة ملفات النظام إلى %s/apps/.stg عبر %s.", plan.TargetUSBMount, plan.TransferTool),
				"تشغيل فحص تشفيري حقيقي (docara_portal -sha256) على الهدف لمطابقة SHA-256 لكل ملف قبل الترقية — أي اختلاف يُلغي العملية فوراً بلا ضرر.",
				fmt.Sprintf("ترقية الملفات ذرياً وتشغيل البورتال الجديد على %s ببروفايل %s (مع إيقاف docara_vault=%v).", activeNode.IP, memLim.Name, plan.StopTargetVault),
				fmt.Sprintf("صمام الأمان /healthz: لن يتم تعديل أو إيقاف البورتال القديم إلا بعد استجابة %s بـ HTTP 200 ok.", plan.HealthzGateURL),
			)
			if req.DemoteOldPortal {
				plan.ActionsSummary = append(plan.ActionsSummary, "بعد نجاح /healthz: تنظيف سلاسل DOCARA_* من الراوتر القديم وإيقاف البورتال القديم بأمان.")
			}
			if req.ApplyWANHandover {
				plan.ActionsSummary = append(plan.ActionsSummary, "بعد نجاح /healthz: نقل اتصال WAN تلقائياً (فك ربط الـ Bridge وتفعيل PPPoE/VLAN/802.1p المحفوظ على الهدف مع حماية omci_ipv4_static_2، وتعطيل PPPoE على الراوتر القديم).")
			}
			if mode == "single-direct" && activeNode.HasSendcmd {
				if minP, maxP, ok := computeSafeDHCPPoolForIP(plan.NewRouterIP); ok {
					plan.ActionsSummary = append(plan.ActionsSummary,
						fmt.Sprintf("بعد نجاح /healthz: ضبط وتفعيل سيرفر DHCP المصنعي على الهدف (%s..%s | بوابة %s | DNS 163.121.128.134/8.8.8.8) لمنع أي انقطاع بعد إيقاف الخزنة.", minP, maxP, plan.NewRouterIP))
				}
			}
			if plan.SwapLANIP {
				plan.ActionsSummary = append(plan.ActionsSummary,
					fmt.Sprintf("بعد نجاح /healthz: تبادل ذري لعناوين LAN IP بدون تصادم — يتنازل الراوتر القديم إلى %s أولاً ثم يستلم الراوتر الجديد %s خلال 15 ثانية ليبقى البورتال دائماً على http://%s:%d/admin.", plan.OldRouterNewIP, plan.NewRouterIP, plan.NewRouterIP, listenPort))
			}
		}

		if mode == "single-direct" {
			plan.PostSwitchWiring = append(plan.PostSwitchWiring,
				fmt.Sprintf("وصّل خط الإنترنت (DSL/Fiber) مباشرةً في الراوتر %s، وتأكد من تفعيل سيرفر DHCP عليه (أو من صفحة الراوتر) لتوزيع العناوين للعملاء.", activeNode.IP),
			)
			if scope == "remote_migrate" {
				plan.PostSwitchWiring = append(plan.PostSwitchWiring,
					fmt.Sprintf("يمكنك استخدام الراوتر القديم كـ Access Point نقي بتوصيله عبر منفذ LAN-to-LAN وإغلاق DHCP عليه، ثم الدخول للوحة الإدارة عبر http://%s:%d/admin.", cleanNewIP, listenPort),
				)
			}
		} else {
			plan.PostSwitchWiring = append(plan.PostSwitchWiring,
				fmt.Sprintf("وصّل كابل Ethernet من منفذ LAN في راوتر الإنترنت العلوي إلى منفذ WAN في راوتر DOCARA (%s).", activeNode.IP),
				fmt.Sprintf("فعّل DHCP على راوتر DOCARA (%s) لتوزيع العناوين للعملاء، ويمكنك إغلاق الواي فاي في الراوتر العلوي لتمرير كل المستخدمين عبر البوابة.", cleanNewIP),
			)
		}
	}

	return plan
}

// buildTargetModeConfigJSON transforms existing config.json bytes losslessly for the target topology mode.
// Preserves 100% of users, passwords, quotas, bypass MACs, device names, Telegram settings, and paired nodes.
func buildTargetModeConfigJSON(srcCfgJSON []byte, plan TopologySwitchPlan) ([]byte, error) {
	var raw map[string]interface{}
	if err := json.Unmarshal(srcCfgJSON, &raw); err != nil {
		return nil, fmt.Errorf("تعذّر تحليل config.json الحالي: %v", err)
	}
	if raw == nil {
		return nil, fmt.Errorf("ملف config.json فارغ")
	}

	raw["topology_mode"] = plan.TargetMode
	raw["memory_profile"] = plan.ResolvedMemProfile
	if plan.NewRouterIP != "" {
		raw["router_ip"] = plan.NewRouterIP
	}

	if plan.TargetMode == "dual-router" {
		raw["vault_url"] = plan.ResolvedVaultURL
		if sd, _ := raw["state_dir"].(string); strings.HasPrefix(sd, "/mnt/") || strings.HasPrefix(sd, "/media/") {
			raw["state_dir"] = "/var/apps"
		}
	} else {
		raw["vault_url"] = ""
		if plan.TargetUSBMount != "" {
			raw["state_dir"] = path.Join(plan.TargetUSBMount, "apps")
			raw["mikrotik_dir"] = plan.TargetUSBMount
		}
	}

	if plan.ResolvedMemProfile == "compact-96m" {
		curEv := 400
		if f, ok := raw["event_log_max_ram"].(float64); ok && int(f) > 0 {
			curEv = int(f)
		}
		if curEv > compact96MEventLogCap {
			raw["event_log_max_ram"] = compact96MEventLogCap
		}
	}

	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func isSafeStageFileName(name string) bool {
	switch name {
	case "docara_portal", "config.json", "state_A.json", "state_B.json", "vouchers.json", "events_log.json", "docara_a.txt", "docara_b.txt":
		return true
	default:
		return false
	}
}

func validateSafeExecRunDir(raw, fallbackUSB string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return path.Join(fallbackUSB, "apps"), nil
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '/' || r == '_' || r == '-' || r == '.') {
			return "", fmt.Errorf("مسار التشغيل التنفيذي غير آمن: %q", raw)
		}
	}
	clean := path.Clean(s)
	if strings.Contains(clean, "..") || (!strings.HasPrefix(clean, "/var/") && !strings.HasPrefix(clean, "/tmp/") && !strings.HasPrefix(clean, "/mnt/") && !strings.HasPrefix(clean, "/media/")) {
		return "", fmt.Errorf("مسار التشغيل التنفيذي غير مسموح: %q", clean)
	}
	return clean, nil
}

// buildRemoteMigrationStageSteps builds short (<= 215 bytes), zero-/dev/null Telnet steps
// that stage all files into <usb>/apps/.stg (using quiet wget/curl), safely handle noexec FAT32 USB
// via executable tmpfs, and run real cryptographic SHA-256 verification via docara_portal -sha256.
func buildRemoteMigrationStageSteps(stageBaseURL, targetUSBMount, execRunDir string, fileNames []string, hasWget, hasCurl, usbNoExec, preStopVaultForVar bool) ([]TopoProbeStep, error) {
	cleanUSB, err := validateSafeUSBMountPath(targetUSBMount)
	if err != nil {
		return nil, err
	}
	cleanRunDir, err := validateSafeExecRunDir(execRunDir, cleanUSB)
	if err != nil {
		return nil, err
	}
	uBase := strings.TrimRight(strings.TrimSpace(stageBaseURL), "/")
	if !strings.HasPrefix(uBase, "http://") || strings.ContainsAny(uBase, " \t\r\n'\"$;|&`") {
		return nil, fmt.Errorf("رابط قناة النقل المؤقتة غير آمن")
	}
	if !hasWget && !hasCurl {
		return nil, fmt.Errorf("الهدف لا يدعم wget ولا curl")
	}

	steps := []TopoProbeStep{
		{"M_URL", fmt.Sprintf(`U="%s"; echo "URL_OK"`, uBase)},
		{"M_DIR", fmt.Sprintf(`D="%s/apps"; S="$D/.stg"; mkdir -p "$S" 2>&1; rm -rf "$S"/* 2>&1; echo "DIR_OK"`, cleanUSB)},
	}

	var validFiles []string
	for _, fn := range fileNames {
		if !isSafeStageFileName(fn) {
			return nil, fmt.Errorf("اسم ملف ترحيل غير مسموح: %q", fn)
		}
		validFiles = append(validFiles, fn)
		var dlCmd string
		switch {
		case hasWget && hasCurl:
			dlCmd = fmt.Sprintf(`wget -q -O "$S/%s" "$U/%s" 2>&1 || curl -sS -o "$S/%s" "$U/%s" 2>&1`, fn, fn, fn, fn)
		case hasWget:
			dlCmd = fmt.Sprintf(`wget -q -O "$S/%s" "$U/%s" 2>&1`, fn, fn)
		default:
			dlCmd = fmt.Sprintf(`curl -sS -o "$S/%s" "$U/%s" 2>&1`, fn, fn)
		}
		steps = append(steps, TopoProbeStep{"M_DL", dlCmd})
	}

	if usbNoExec {
		if preStopVaultForVar {
			steps = append(steps,
				TopoProbeStep{"M_MODE", `[ -d /userconfig ] && echo "DOCARA_MODE=single_we" > /userconfig/docara_mode.env; echo "MODE_OK"`},
				TopoProbeStep{"M_STOP_WD", `for p in $(ps 2>&1 | awk '!/awk/ && /watchdog\.sh/{print $1}'); do kill -9 "$p" 2>&1; done; echo "WD_OFF"`},
				TopoProbeStep{"M_FREE_V", `for p in $(ps 2>&1 | awk '!/awk/ && /docara_vault/{print $1}'); do kill "$p" 2>&1; done; sleep 1; rm -f /var/docara_vault 2>&1`},
			)
		}
		steps = append(steps,
			TopoProbeStep{"M_CLN_P", fmt.Sprintf(`R="%s"; ps 2>&1 | awk '!/awk/ && /docara_portal/{f=1} END{exit !f}' || rm -f "$R/docara_portal" "$R/.stg_bin" 2>&1; echo "CLN_OK"`, cleanRunDir)},
			TopoProbeStep{"M_RDIR", `mkdir -p "$R" 2>&1; cp -f "$S/docara_portal" "$R/.stg_bin" 2>&1; echo "RBIN_OK"`},
			TopoProbeStep{"M_EXEC", `X="$R/.stg_bin"; chmod 755 "$X" 2>&1; "$X" -version 2>&1`},
		)
	} else {
		steps = append(steps,
			TopoProbeStep{"M_EXEC", `X="$S/docara_portal"; chmod 755 "$X" 2>&1; "$X" -version 2>&1`},
		)
	}

	for _, fn := range validFiles {
		steps = append(steps, TopoProbeStep{"M_SHA", fmt.Sprintf(`"$X" -sha256 "$S/%s" 2>&1`, fn)})
	}
	return steps, nil
}

// buildRemoteMigrationCutoverSteps promotes SHA256-verified staged files atomically and boots the new Portal.
// On noexec FAT32 USB drives, keeps persistent files on USB ($D) and executes the binary from tmpfs ($R).
// MUST ONLY be invoked after verifyMigrationSHAMap returns allMatched == true!
func buildRemoteMigrationCutoverSteps(targetUSBMount, execRunDir string, stopTargetVault, usbNoExec bool) ([]TopoProbeStep, error) {
	cleanUSB, err := validateSafeUSBMountPath(targetUSBMount)
	if err != nil {
		return nil, err
	}
	cleanRunDir, err := validateSafeExecRunDir(execRunDir, cleanUSB)
	if err != nil {
		return nil, err
	}
	if !usbNoExec {
		cleanRunDir = path.Join(cleanUSB, "apps")
	}

	steps := []TopoProbeStep{
		{"C_INIT", fmt.Sprintf(`D="%s/apps"; S="$D/.stg"; M="%s"; R="%s"; echo "CUT_INIT"`, cleanUSB, cleanUSB, cleanRunDir)},
		{"C_STOP_P", `for p in $(ps 2>&1 | awk '!/awk/ && /docara_portal/{print $1}'); do kill "$p" 2>&1; done; sleep 1; echo "P_STOP"`},
	}
	if stopTargetVault {
		steps = append(steps,
			TopoProbeStep{"C_MODE", `[ -d /userconfig ] && echo "DOCARA_MODE=single_we" > /userconfig/docara_mode.env; echo "MODE_OK"`},
			TopoProbeStep{"C_STOP_WD", `for p in $(ps 2>&1 | awk '!/awk/ && /watchdog\.sh/{print $1}'); do kill -9 "$p" 2>&1; done; echo "WD_STOP"`},
			TopoProbeStep{"C_STOP_V", `for p in $(ps 2>&1 | awk '!/awk/ && /docara_vault/{print $1}'); do kill "$p" 2>&1; done; sleep 1; rm -f /var/docara_vault 2>&1`},
		)
	}
	steps = append(steps,
		TopoProbeStep{"C_PROM1", `for f in docara_portal config.json state_A.json state_B.json; do [ -f "$S/$f" ] && mv -f "$S/$f" "$D/$f" 2>&1; done`},
		TopoProbeStep{"C_PROM2", `for f in vouchers.json events_log.json; do [ -f "$S/$f" ] && mv -f "$S/$f" "$D/$f" 2>&1; done`},
		TopoProbeStep{"C_MT", `for f in docara_a.txt docara_b.txt; do [ -f "$S/$f" ] && mv -f "$S/$f" "$M/$f" 2>&1; done; rm -rf "$S" 2>&1`},
	)
	if usbNoExec {
		steps = append(steps,
			TopoProbeStep{"C_BIN", `mkdir -p "$R" 2>&1; mv -f "$R/.stg_bin" "$R/docara_portal" 2>&1 || cp -f "$D/docara_portal" "$R/docara_portal" 2>&1`},
		)
	}
	steps = append(steps,
		TopoProbeStep{"C_RUN", `chmod 755 "$R/docara_portal" 2>&1; "$R/docara_portal" -config "$D/config.json" -log "$R/docara.log" -pid "$R/docara.pid" -daemon 2>&1`},
		TopoProbeStep{"C_PS", `sleep 2; ps 2>&1 | awk '!/awk/ && /docara_portal/{print}'`},
	)
	return steps, nil
}

// parseMigrationSHAResults parses standard "<64-hex>  <path>" output from M_SHA sections into map[baseName]shaHex.
func parseMigrationSHAResults(raw string) map[string]string {
	sec := splitProbeSections(raw)
	out := make(map[string]string)
	for _, ln := range strings.Split(sec["M_SHA"], "\n") {
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 2 {
			continue
		}
		h := strings.ToLower(f[0])
		if len(h) != 64 {
			continue
		}
		validHex := true
		for _, c := range h {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				validHex = false
				break
			}
		}
		if !validHex {
			continue
		}
		base := path.Base(strings.TrimSpace(f[1]))
		if isSafeStageFileName(base) {
			out[base] = h
		}
	}
	return out
}

// verifyMigrationSHAMap strictly verifies that EVERY staged file matches its expected SHA-256 bit-for-bit.
func verifyMigrationSHAMap(expected map[string]string, sizes map[string]int64, observed map[string]string) ([]MigrationFileCheck, bool) {
	names := make([]string, 0, len(expected))
	for k := range expected {
		names = append(names, k)
	}
	sort.Strings(names)

	checks := make([]MigrationFileCheck, 0, len(names))
	allOK := len(names) > 0
	for _, name := range names {
		src := strings.ToLower(strings.TrimSpace(expected[name]))
		dst := strings.ToLower(strings.TrimSpace(observed[name]))
		ok := len(src) == 64 && src == dst
		if !ok {
			allOK = false
		}
		checks = append(checks, MigrationFileCheck{
			Name:      name,
			SizeBytes: sizes[name],
			SourceSHA: src,
			TargetSHA: dst,
			Matched:   ok,
		})
	}
	return checks, allOK
}
