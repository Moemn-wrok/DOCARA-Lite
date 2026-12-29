package main

import (
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
)

var vfWiFiApplyMu sync.Mutex

type wifiDBChange struct {
	Table string
	Row   int
	Key   string
	Val   string
}

// vfAffectedCards maps Vodafone H1601P V9 Wi-Fi DB changes to wlan_mgr card indices:
// Card 0 (DEV.WIFI.RD1 / 2.4GHz): WLANCfg/WLANPSK rows 0,1,2,3,8; WLANBase row 0.
// Card 1 (DEV.WIFI.RD2 / 5GHz):   WLANCfg/WLANPSK rows 4,5,6,7,9; WLANBase row 1.
// WLANSetting (e.g. DualBandSync): both cards 0 and 1.
func vfAffectedCards(changes []wifiDBChange) []int {
	var c0, c1 bool
	for _, ch := range changes {
		switch strings.ToLower(strings.TrimSpace(ch.Table)) {
		case "wlancfg", "wlanpsk":
			switch ch.Row {
			case 0, 1, 2, 3, 8:
				c0 = true
			case 4, 5, 6, 7, 9:
				c1 = true
			}
		case "wlanbase":
			if ch.Row == 0 {
				c0 = true
			} else if ch.Row == 1 {
				c1 = true
			}
		case "wlansetting":
			c0 = true
			c1 = true
		}
	}
	var cards []int
	if c0 {
		cards = append(cards, 0)
	}
	if c1 {
		cards = append(cards, 1)
	}
	return cards
}

func vfBatchDisabledRows(changes []wifiDBChange) map[int]bool {
	res := make(map[int]bool)
	for _, ch := range changes {
		if strings.EqualFold(ch.Table, "WLANCfg") && strings.EqualFold(ch.Key, "Enable") && strings.TrimSpace(ch.Val) == "0" {
			res[ch.Row] = true
		}
	}
	return res
}

func parseVFConfigPidIdle(out string) (idle bool, found bool) {
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "g_bConfigPidIdle") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		v := strings.TrimSpace(parts[1])
		if v == "1" {
			return true, true
		}
		if v == "0" {
			return false, true
		}
	}
	return false, false
}

func vfWaitConfigIdle(execFn func(string, ...string) (string, error), sleepFn func(time.Duration), maxChecks int) bool {
	if maxChecks < 1 {
		maxChecks = 1
	}
	for i := 0; i < maxChecks; i++ {
		out, err := execFn("sendcmd", "1", "wlan_mgr", "status")
		if err == nil {
			if idle, found := parseVFConfigPidIdle(out); found && idle {
				return true
			}
		}
		if i+1 < maxChecks {
			sleepFn(1 * time.Second)
		}
	}
	return false
}

func vfApplyCardsLive(cards []int, execFn func(string, ...string) (string, error), sleepFn func(time.Duration)) (applied []int, failed []int) {
	for _, card := range cards {
		if !vfWaitConfigIdle(execFn, sleepFn, 10) {
			failed = append(failed, card)
			continue
		}
		if _, err := execFn("sendcmd", "1", "wlan_mgr", "wlansetall", strconv.Itoa(card)); err != nil {
			failed = append(failed, card)
			continue
		}
		sleepFn(3 * time.Second)
		if vfWaitConfigIdle(execFn, sleepFn, 22) {
			applied = append(applied, card)
		} else {
			failed = append(failed, card)
		}
	}
	return applied, failed
}

func vfNeedsMultiAPReload(changes []wifiDBChange) bool {
	for _, ch := range changes {
		switch strings.ToLower(strings.TrimSpace(ch.Table)) {
		case "wlansetting", "multiapmaster", "multiapdomain", "multiapcfg", "wlancfg":
			return true
		}
	}
	return false
}

func vfApplyBatchLiveLocal(changes []wifiDBChange, execFn func(string, ...string) (string, error)) (allOK bool, applied []int, failed []int) {
	cards := vfAffectedCards(changes)
	needMap := vfNeedsMultiAPReload(changes)
	if len(cards) == 0 && !needMap {
		return false, nil, nil
	}
	vfWiFiApplyMu.Lock()
	defer vfWiFiApplyMu.Unlock()
	if len(cards) > 0 {
		applied, failed = vfApplyCardsLive(cards, execFn, time.Sleep)
	}
	var mapErr error
	if needMap {
		_, mapErr = execFn("sendcmd", "multiapd.map.master", "reloadcfg")
	}
	if len(cards) == 0 {
		return mapErr == nil, nil, nil
	}
	return len(applied) > 0 && len(failed) == 0, applied, failed
}

type vfSSIDDriftCandidate struct {
	Row        int
	ViewName   string
	IfName     string
	Enable     bool
	DBESSID    string
	LiveESSID  string
	HasPending bool
}

func vfIsMaskedStars(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	for _, r := range t {
		if r != '*' {
			return false
		}
	}
	return true
}

func vfExtractDiagDMVal(line, dmName string) string {
	needle := `name="` + dmName + `"`
	idx := strings.Index(line, needle)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(needle):]
	vIdx := strings.Index(rest, `val="`)
	if vIdx < 0 {
		return ""
	}
	rest = rest[vIdx+5:]
	endIdx := strings.IndexByte(rest, '"')
	if endIdx < 0 {
		return ""
	}
	return rest[:endIdx]
}

// parseWlandDiagSSIDInfoVF parses `wlandiagcli show ssidinfo` on Vodafone H1601P V9,
// mapping strictly by ViewName (e.g. "DEV.WIFI.AP5" -> "DOCARA") rather than Row No.
func parseWlandDiagSSIDInfoVF(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, `name="ViewName"`) || !strings.Contains(line, `name="ESSID"`) {
			continue
		}
		vn := strings.TrimSpace(vfExtractDiagDMVal(line, "ViewName"))
		essid := strings.TrimSpace(vfExtractDiagDMVal(line, "ESSID"))
		if vn == "" || essid == "" || vfIsMaskedStars(essid) {
			continue
		}
		out[vn] = essid
	}
	return out
}

func parseIWConfigESSIDsVF(raw string) map[string]string {
	out := make(map[string]string)
	curIf := ""
	for _, line := range strings.Split(raw, "\n") {
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				curIf = fields[0]
			}
		}
		if curIf == "" {
			continue
		}
		if idx := strings.Index(line, `ESSID:"`); idx >= 0 {
			rest := line[idx+7:]
			if end := strings.IndexByte(rest, '"'); end >= 0 {
				if val := strings.TrimSpace(rest[:end]); val != "" {
					out[curIf] = val
				}
			}
		}
	}
	return out
}

func buildVFSSIDAutoSyncCards(candidates []vfSSIDDriftCandidate) []int {
	var changes []wifiDBChange
	seen := make(map[int]bool)
	for _, c := range candidates {
		if c.Row < 0 || c.Row > 9 || seen[c.Row] {
			continue
		}
		if !c.Enable || c.HasPending {
			continue
		}
		dbS := strings.TrimSpace(c.DBESSID)
		liveS := strings.TrimSpace(c.LiveESSID)
		if dbS == "" || vfIsMaskedStars(dbS) || liveS == "" || dbS == liveS {
			continue
		}
		seen[c.Row] = true
		changes = append(changes, wifiDBChange{Table: "WLANCfg", Row: c.Row, Key: "ESSID", Val: dbS})
	}
	return vfAffectedCards(changes)
}

var (
	vfAutoSyncMu       sync.Mutex
	vfAutoSyncRunning  bool
	vfSSIDAutoSyncLast = make(map[int]time.Time)
)

// vfAutoSyncDriftedSSIDsLocal reconciles Vodafone live radio ESSIDs with unmasked DB
// when Web UI modifies DB while wlan_config's RAM shadow skips applying to the chip.
func vfAutoSyncDriftedSSIDsLocal(candidates []vfSSIDDriftCandidate, execFn func(string, ...string) (string, error)) map[string]string {
	initialCards := buildVFSSIDAutoSyncCards(candidates)
	if len(initialCards) == 0 {
		return nil
	}
	now := time.Now()
	vfAutoSyncMu.Lock()
	if vfAutoSyncRunning {
		vfAutoSyncMu.Unlock()
		return nil
	}
	var eligible []vfSSIDDriftCandidate
	for _, c := range candidates {
		cardList := buildVFSSIDAutoSyncCards([]vfSSIDDriftCandidate{c})
		if len(cardList) == 0 {
			continue
		}
		if last, ok := vfSSIDAutoSyncLast[cardList[0]]; ok && now.Sub(last) < 25*time.Second {
			continue
		}
		eligible = append(eligible, c)
	}
	if len(eligible) == 0 {
		vfAutoSyncMu.Unlock()
		return nil
	}
	vfAutoSyncRunning = true
	vfAutoSyncMu.Unlock()
	defer func() {
		vfAutoSyncMu.Lock()
		vfAutoSyncRunning = false
		vfAutoSyncMu.Unlock()
	}()

	time.Sleep(1500 * time.Millisecond)

	iwRaw, err1 := execFn("iwconfig")
	wssidRaw, err2 := execFn("wlandiagcli", "show", "ssidinfo")
	if err1 != nil || err2 != nil || iwRaw == "" || wssidRaw == "" {
		return nil
	}
	freshIW := parseIWConfigESSIDsVF(iwRaw)
	freshWSSID := parseWlandDiagSSIDInfoVF(wssidRaw)

	var verified []vfSSIDDriftCandidate
	for _, c := range eligible {
		liveS := strings.TrimSpace(freshIW[c.IfName])
		dbS := strings.TrimSpace(freshWSSID[c.ViewName])
		if liveS == "" || dbS == "" || dbS == liveS {
			continue
		}
		verified = append(verified, vfSSIDDriftCandidate{
			Row:       c.Row,
			ViewName:  c.ViewName,
			IfName:    c.IfName,
			Enable:    true,
			DBESSID:   dbS,
			LiveESSID: liveS,
		})
	}
	cards := buildVFSSIDAutoSyncCards(verified)
	if len(cards) == 0 {
		return nil
	}

	attemptTime := time.Now()
	vfAutoSyncMu.Lock()
	for _, card := range cards {
		vfSSIDAutoSyncLast[card] = attemptTime
	}
	vfAutoSyncMu.Unlock()

	var changes []wifiDBChange
	for _, c := range verified {
		changes = append(changes, wifiDBChange{Table: "WLANCfg", Row: c.Row, Key: "ESSID", Val: c.DBESSID})
	}
	ok, _, _ := vfApplyBatchLiveLocal(changes, execFn)
	if !ok {
		log.Printf("VF Wi-Fi Auto-Sync: live apply incomplete for card(s) %v", cards)
		return nil
	}
	log.Printf("VF Wi-Fi Auto-Sync: reconciled drifted SSID(s) on card(s) %v with router DB", cards)
	if iwAfter, ierr := execFn("iwconfig"); ierr == nil && iwAfter != "" {
		return parseIWConfigESSIDsVF(iwAfter)
	}
	return nil
}
