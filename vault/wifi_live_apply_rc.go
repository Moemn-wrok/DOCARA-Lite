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
	raw, err := rc.weExec(`ifconfig; echo "@@SEC:IWCFG@@"; iwconfig; echo "@@SEC:WCFG@@"; sendcmd 1 DB p WLANCfg`)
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
	upMap := parseIFConfigUpMap(p1[0])
	iwMap := parseIWConfigESSIDs(p2[0])
	for _, r := range parseSendcmdXML(p2[1]) {
		ifn := r.Fields["IfName"]
		if ifn == "" {
			ifn = weDefaultIfName(r.No)
		}
		if ifn == "" {
			continue
		}
		res[r.No] = weLiveRowState{
			Row:       r.No,
			IfName:    ifn,
			IsUp:      upMap[ifn],
			LiveESSID: iwMap[ifn],
		}
	}
	return res
}

func (rc *RouterController) execWELivePlanSerialized(cmds []string) (string, error) {
	if len(cmds) == 0 {
		return "", nil
	}
	vaultWiFiApplyMu.Lock()
	defer vaultWiFiApplyMu.Unlock()
	return rc.execTarget("we", strings.Join(cmds, "; "), 14*time.Second)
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
