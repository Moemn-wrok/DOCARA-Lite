package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminJS_EscJsAndRaceGuards(t *testing.T) {
	// F-04: escJs must escape '&' before any other replacement so HTML entities like &#39; cannot decode to '\''
	escIdx := strings.Index(adminJSBlock, "function escJs(s){")
	if escIdx < 0 {
		t.Fatal("escJs not found")
	}
	escBody := adminJSBlock[escIdx : escIdx+300]
	ampIdx := strings.Index(escBody, ".replace(/&/g,'&amp;')")
	bsIdx := strings.Index(escBody, `.replace(/\\/g,'\\\\')`)
	if ampIdx < 0 || bsIdx < 0 || ampIdx > bsIdx {
		t.Fatalf("escJs must escape '&' to '&amp;' before backslash/quote escapes: %s", escBody)
	}

	// F-02: submitUserModal must send explicit mode
	if !strings.Contains(adminJSBlock, "mode: modalIsEdit ? 'edit' : 'create'") {
		t.Fatal("submitUserModal must send explicit mode field")
	}

	// F-06: loadRouterStatus must discard stale responses
	if !strings.Contains(adminJSBlock, "if(seq !== routerStatusReqSeq || target !== curRouter) return;") {
		t.Fatal("loadRouterStatus missing stale/cross-router response guard")
	}

	// F-16: loadOverview must guard against overlapping polls and out-of-order responses
	if !strings.Contains(adminJSBlock, "if(!force && overviewInFlight) return;") ||
		!strings.Contains(adminJSBlock, "if(seq !== overviewReqSeq) return;") {
		t.Fatal("loadOverview missing overlap/sequence guard")
	}
	if !strings.Contains(adminJSBlock, "if(otaPollInFlight) return;") {
		t.Fatal("openOTAOverlay missing overlap guard")
	}

	// F-03: applyBatch skips immediate stale overview and displays pending_reboot badge
	if !strings.Contains(adminJSBlock, "{skipOverview: true}") ||
		!strings.Contains(adminJSBlock, "ss.pending_reboot") {
		t.Fatal("adminJSBlock missing applyBatch skipOverview or pending_reboot badge")
	}
}

func TestAdminTemplates_DynamicVersionAndNoStaleLabels(t *testing.T) {
	// 1. /admin/login rendered HTML
	loginRec := httptest.NewRecorder()
	renderAdminLogin(loginRec, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("renderAdminLogin code=%d, want 200", loginRec.Code)
	}
	loginHTML := loginRec.Body.String()
	for _, want := range []string{
		"<title>DOCARA Admin Login " + appVersion + "</title>",
		"لوحة تحكم الأدمن • DOCARA " + appVersion,
	} {
		if !strings.Contains(loginHTML, want) {
			t.Fatalf("/admin/login missing %q", want)
		}
	}
	for _, forbid := range []string{"v7.3.1", "v7.3.3", "الواي فاي و Wi-Fi 6", "{{"} {
		if strings.Contains(loginHTML, forbid) {
			t.Fatalf("/admin/login must not contain %q", forbid)
		}
	}

	// 2. /admin rendered HTML
	adminRec := httptest.NewRecorder()
	renderAdminPage(adminRec)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("renderAdminPage code=%d, want 200", adminRec.Code)
	}
	adminHTML := adminRec.Body.String()
	for _, want := range []string{
		"<title>DOCARA Admin Panel " + appVersion + "</title>",
		`<span id="app_ver">` + appVersion + `</span>`,
		"مركز التحكم الشامل في الراوترين — DOCARA " + appVersion,
		"Powered by DOCARA-Lite " + appVersion,
		`window.DOCARA_VERSION = "` + appVersion + `";`,
		"'=== DOCARA-Lite ' + ver + ' — WE F670L Fiber & VoIP Backup ==='",
	} {
		if !strings.Contains(adminHTML, want) {
			t.Fatalf("/admin missing %q", want)
		}
	}
	for _, forbid := range []string{"v7.3.1", "v7.3.3", "الواي فاي و Wi-Fi 6", "{{"} {
		if strings.Contains(adminHTML, forbid) {
			t.Fatalf("/admin must not contain %q", forbid)
		}
	}
}

func TestAdminUI_RouterIsolationStructureAndGuards(t *testing.T) {
	// Wi-Fi subtab label cleanup + hardware selector badges preserved
	for _, want := range []string{
		">إعدادات الواي فاي</button>",
		"10.0.0.1 • Wi-Fi 6 (MT7916 • 160MHz) • Portal",
		"10.0.0.2 • GPON ONT (Wi-Fi 5 • 80MHz) + Vault",
		`data-rsub="ports"`,
		`data-rsub="interfaces"`,
		`id="r_hw_panel"`,
		`id="r_ifaces_banner"`,
		`id="ifcfgmodal"`,
		`id="t_vouchers"`,
		`id="vouchers_tb"`,
		`id="set_ev_max_ram"`,
		`id="ev_max_ram"`,
		`id="blocked_mac_list"`,
		`id="hw_caps_card"`,
		`id="cap_modules"`,
		`data-rsub="wifi"`,
		`data-rsub="pon"`,
		`data-rsub="leds_creds"`,
		`data-rsub="wan"`,
		`data-rsub="db"`,
		`data-rsub="backup"`,
		`id="led_card_vf"`,
		`id="led_card_we"`,
		`id="cred_card_vf"`,
		`id="cred_card_we"`,
		`id="cred_card_portal"`,
		`id="leds_card_title"`,
		`id="creds_card_title"`,
		`id="creds_warn_box"`,
		`id="db_opt_router"`,
		`id="db_opt_portal_cfg"`,
		`id="btn_backup_vf"`,
		`id="btn_backup_we"`,
		`id="backup_info_box"`,
		`id="th_backups_name"`,
		`id="btn_pon_secrets"`,
	} {
		if !strings.Contains(adminHTMLHeadAndBody, want) {
			t.Fatalf("adminHTMLHeadAndBody missing %q", want)
		}
	}

	// Capability matrix, isolation hooks, and async sequence guards in JS
	for _, want := range []string{
		"var ROUTER_CAPS = {",
		"allowedSubs: ['ports', 'interfaces', 'wifi', 'leds_creds', 'wan', 'db', 'backup']",
		"allowedSubs: ['ports', 'interfaces', 'wifi', 'pon', 'leds_creds', 'db', 'backup']",
		"function applyRouterIsolation(target){",
		"function clearRouterPanels(){",
		"if(seq !== ponReqSeq || target !== curRouter || !getRouterCaps(curRouter).hasPON) return;",
		"if(seq !== ledsCredsReqSeq || target !== curRouter) return;",
		"if(seq !== dbViewReqSeq || target !== curRouter) return;",
		"if(seq !== backupsReqSeq || target !== curRouter) return;",
		"applyRouterIsolation(curRouter);",
		"function renderInterfacesTable(){",
		"function openIfaceModal(ifname){",
		"function fmtDurationAr(sec){",
		"if(silent && routerStatusInFlight) return;",
		"async function applySeqMACs(){",
		"async function generateVouchers(){",
		"async function voucherBulkAction(action, disabledVal){",
		"function printVouchers(){",
		"async function blockMACAction(act, mac, devName){",
	} {
		if !strings.Contains(adminJSBlock, want) {
			t.Fatalf("adminJSBlock missing %q", want)
		}
	}
}
