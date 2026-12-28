package main

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

var vaultWiFiApplyMu sync.Mutex

func (rc *RouterController) getCachedWiFiPass(target string, pskRow int) string {
	key := fmt.Sprintf("%s|%d", target, pskRow)
	rc.mu.Lock()
	val := ""
	if rc.auth.WiFiPassCache != nil {
		val = rc.auth.WiFiPassCache[key]
	}
	rc.mu.Unlock()
	if isMaskedStars(val) {
		return ""
	}
	return val
}

func (rc *RouterController) captureWELiveRowStates() map[int]weLiveRowState {
	res := make(map[int]weLiveRowState)
	raw, err := rc.weExecTimeout(`ifconfig; echo "@@SEC:IWCFG@@"; iwconfig; echo "@@SEC:WCFG@@"; sendcmd 1 DB p WLANCfg; echo "@@SEC:WPSK@@"; sendcmd 1 DB p WLANPSK`, 12*time.Second)
	if err != nil || raw == "" {
		return res
	}
	p1 := strings.SplitN(raw, "@@SEC:IWCFG@@", 2)
	if len(p1) != 2 {
		return res
	}
	p2 := strings.SplitN(p1[1], "@@SEC:WCFG@@", 2)
	if len(p2) != 2 {
		return res
	}
	p3 := strings.SplitN(p2[1], "@@SEC:WPSK@@", 2)
	wcfgRaw := p3[0]
	pskRowByAPView := make(map[string]int)
	if len(p3) == 2 {
		for _, pr := range parseSendcmdXML(p3[1]) {
			vn := strings.TrimSpace(pr.Fields["ViewName"])
			if vn != "" {
				apVN := strings.TrimSuffix(vn, ".PSK1")
				pskRowByAPView[apVN] = pr.No
			}
		}
	}
	upMap := parseIFConfigUpMap(p1[0])
	iwMap := parseIWConfigESSIDs(p2[0])
	for _, r := range parseSendcmdXML(wcfgRaw) {
		ifn := r.Fields["IfName"]
		if ifn == "" {
			ifn = weDefaultIfName(r.No)
		}
		if ifn == "" {
			continue
		}
		pskRow := r.No
		if vn := strings.TrimSpace(r.Fields["ViewName"]); vn != "" {
			if mapped, ok := pskRowByAPView[vn]; ok {
				pskRow = mapped
			}
		}
		res[r.No] = weLiveRowState{
			Row:       r.No,
			PSKRow:    pskRow,
			HasPSKRow: true,
			IfName:    ifn,
			IsUp:      upMap[ifn],
			LiveESSID: iwMap[ifn],
		}
	}
	return res
}

func (rc *RouterController) resolveWEPasswordsForRows(changes []wifiDBChange, states map[int]weLiveRowState) map[int]string {
	cachedPass := make(map[int]string)
	seen := make(map[int]bool)
	for _, ch := range changes {
		if ch.Row < 0 || ch.Row > 9 || seen[ch.Row] {
			continue
		}
		seen[ch.Row] = true
		st, hasSt := states[ch.Row]
		pskRow := ch.Row
		if hasSt && st.HasPSKRow {
			pskRow = st.PSKRow
		}
		cp := rc.getCachedWiFiPass("we", pskRow)
		if cp == "" && pskRow != ch.Row {
			cp = rc.getCachedWiFiPass("we", ch.Row)
		}
		// Automatic fallback: read live key via get_wsc_profile on active WE interfaces
		if cp == "" && hasSt && st.IsUp && reIdentSafe.MatchString(st.IfName) {
			if wscOut, werr := rc.weExecTimeout("iwpriv "+st.IfName+" get_wsc_profile", 6*time.Second); werr == nil {
				if key := parseWSCProfileKey(wscOut); key != "" {
					cp = key
					rc.setCachedWiFiPass("we", pskRow, key)
				}
			}
		}
		if cp != "" {
			cachedPass[ch.Row] = cp
		}
	}
	return cachedPass
}

func (rc *RouterController) execWELivePlanSerialized(cmds []string) (string, error) {
	if len(cmds) == 0 {
		return "", nil
	}
	vaultWiFiApplyMu.Lock()
	defer vaultWiFiApplyMu.Unlock()
	// Use && chaining so any failed iwpriv (e.g. WPAPSK) halts immediately instead of leaving broken PMK
	return rc.execTarget("we", strings.Join(cmds, " && "), 14*time.Second)
}

func (rc *RouterController) applyVFChangesLive(changes []wifiDBChange) (allOK bool, applied []int, failed []int) {
	cards := vfAffectedCardsVault(changes)
	if len(cards) == 0 {
		return false, nil, nil
	}
	script := buildVFApplyCardsScript(cards)
	if script == "" {
		return false, nil, nil
	}
	vaultWiFiApplyMu.Lock()
	defer vaultWiFiApplyMu.Unlock()
	timeout := time.Duration(len(cards)*26+8) * time.Second
	out, err := rc.execTarget("vf", script, timeout)
	if err != nil && out == "" {
		return false, nil, cards
	}
	applied, failed = parseVFApplyScriptResults(out, cards)
	return len(applied) > 0 && len(failed) == 0, applied, failed
}
