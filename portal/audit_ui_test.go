package main

import (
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
