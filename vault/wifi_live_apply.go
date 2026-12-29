package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type wifiDBChange struct {
	Table string
	Row   int
	Key   string
	Val   string
}

type weLiveRowState struct {
	Row       int
	PSKRow    int
	HasPSKRow bool
	IfName    string
	IsUp      bool
	LiveESSID string
}

type weLiveApplyPlan struct {
	Cmds           []string
	AppliedRows    map[int]bool
	PendingRows    map[int]string
	NeedsPassCache bool
	SkippedOpen    bool
}

func wifiLiveIsMasked(s string) bool {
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

func wifiLiveSafeIdent(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func wifiLiveShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func vfAffectedCardsVault(changes []wifiDBChange) []int {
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

func vfBatchDisabledRowsVault(changes []wifiDBChange) map[int]bool {
	res := make(map[int]bool)
	for _, ch := range changes {
		if strings.EqualFold(ch.Table, "WLANCfg") && strings.EqualFold(ch.Key, "Enable") && strings.TrimSpace(ch.Val) == "0" {
			res[ch.Row] = true
		}
	}
	return res
}

func vfNeedsMultiAPReloadVault(changes []wifiDBChange) bool {
	for _, ch := range changes {
		switch strings.ToLower(strings.TrimSpace(ch.Table)) {
		case "wlansetting", "multiapmaster", "multiapdomain", "multiapcfg", "wlancfg":
			return true
		}
	}
	return false
}

func buildVFApplyCardsScript(cards []int) string {
	return buildVFApplyScript(cards, false)
}

func buildVFApplyScript(cards []int, reloadMultiAP bool) string {
	var cList []string
	for _, c := range cards {
		if c == 0 || c == 1 {
			cList = append(cList, strconv.Itoa(c))
		}
	}
	if len(cList) == 0 && !reloadMultiAP {
		return ""
	}
	var parts []string
	parts = append(parts, `N=/tmp/vf_live.err; : > "$N"`)
	if len(cList) > 0 {
		parts = append(parts, fmt.Sprintf(
			`for c in %s; do i=0; while [ "$i" -lt 10 ]; do st=$(sendcmd 1 wlan_mgr status 2>"$N" | awk '/g_bConfigPidIdle/{print $3; exit}'); [ "$st" = "1" ] && break; sleep 1; i=$((i+1)); done; sendcmd 1 wlan_mgr wlansetall "$c" >"$N" 2>&1; sleep 3; t=3; st=""; while [ "$t" -lt 25 ]; do st=$(sendcmd 1 wlan_mgr status 2>"$N" | awk '/g_bConfigPidIdle/{print $3; exit}'); [ "$st" = "1" ] && break; sleep 1; t=$((t+1)); done; if [ "$st" = "1" ]; then echo "VF_APPLY_OK:$c"; else echo "VF_APPLY_BUSY:$c"; fi; done`,
			strings.Join(cList, " "),
		))
	}
	if reloadMultiAP {
		parts = append(parts, `if sendcmd multiapd.map.master reloadcfg >"$N" 2>&1; then echo "VF_MAP_OK"; else echo "VF_MAP_ERR"; fi`)
	}
	parts = append(parts, `rm -f "$N"`)
	return strings.Join(parts, "; ")
}

func parseVFApplyScriptResults(out string, cards []int) (applied []int, failed []int) {
	for _, c := range cards {
		if strings.Contains(out, fmt.Sprintf("VF_APPLY_OK:%d", c)) {
			applied = append(applied, c)
		} else {
			failed = append(failed, c)
		}
	}
	return applied, failed
}

func weDefaultIfName(row int) string {
	switch row {
	case 0:
		return "wlan0"
	case 1:
		return "wlan1"
	case 2:
		return "wlan2"
	case 3:
		return "wlan3"
	case 4:
		return "wlan5"
	case 5:
		return "wlan6"
	case 6:
		return "wlan7"
	case 7:
		return "wlan8"
	case 8:
		return "wlan4"
	case 9:
		return "wlan9"
	default:
		return ""
	}
}

func weIs24GIfName(ifn string) bool {
	switch ifn {
	case "wlan0", "wlan1", "wlan2", "wlan3", "wlan4":
		return true
	default:
		return false
	}
}

func parseIFConfigUpMap(raw string) map[string]bool {
	res := make(map[string]bool)
	curIf := ""
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			curIf = ""
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				curIf = strings.TrimSuffix(fields[0], ":")
				if _, exists := res[curIf]; !exists {
					res[curIf] = false
				}
			}
			continue
		}
		if curIf != "" {
			for _, f := range strings.Fields(line) {
				if f == "UP" {
					res[curIf] = true
					break
				}
			}
		}
	}
	return res
}

type weRowPatch struct {
	hasEnable bool
	enable    string
	hasHide   bool
	hide      string
	hasIso    bool
	iso       string
	hasMax    bool
	maxSta    string
	wantESSID string
	wantPass  string
}

func buildWELiveWiFiPlan(changes []wifiDBChange, states map[int]weLiveRowState, cachedPass map[int]string) weLiveApplyPlan {
	plan := weLiveApplyPlan{
		AppliedRows: make(map[int]bool),
		PendingRows: make(map[int]string),
	}

	patches := make(map[int]*weRowPatch)
	getPatch := func(row int) *weRowPatch {
		p, ok := patches[row]
		if !ok {
			p = &weRowPatch{}
			patches[row] = p
		}
		return p
	}

	for _, ch := range changes {
		if ch.Row < 0 || ch.Row > 9 {
			continue
		}
		tbl := strings.ToLower(strings.TrimSpace(ch.Table))
		key := strings.ToLower(strings.TrimSpace(ch.Key))
		val := strings.TrimSpace(ch.Val)
		switch tbl {
		case "wlancfg":
			p := getPatch(ch.Row)
			switch key {
			case "enable":
				if val == "0" || val == "1" {
					p.hasEnable = true
					p.enable = val
				}
			case "essidhideenable":
				if val == "0" || val == "1" {
					p.hasHide = true
					p.hide = val
				}
			case "vapisolationenable":
				if val == "0" || val == "1" {
					p.hasIso = true
					p.iso = val
				}
			case "maxusernum":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 && n <= 64 {
					p.hasMax = true
					p.maxSta = strconv.Itoa(n)
				}
			case "essid":
				if val != "" && !wifiLiveIsMasked(val) {
					p.wantESSID = val
				}
			}
		case "wlanpsk":
			if key == "keypassphrase" || key == "presharedkey" {
				if ch.Val != "" && !wifiLiveIsMasked(ch.Val) {
					targetRow := ch.Row
					for rNo, st := range states {
						if st.HasPSKRow && st.PSKRow == ch.Row {
							targetRow = rNo
							break
						}
					}
					p := getPatch(targetRow)
					p.wantPass = ch.Val
				}
			}
		}
	}

	if len(patches) == 0 {
		return plan
	}

	var rows []int
	for r := range patches {
		rows = append(rows, r)
	}
	sort.Ints(rows)

	appendFlagCmds := func(ifn string, p *weRowPatch) bool {
		added := false
		if p.hasHide {
			plan.Cmds = append(plan.Cmds, fmt.Sprintf("iwpriv %s set HideSSID=%s", ifn, p.hide))
			added = true
		}
		if p.hasIso {
			plan.Cmds = append(plan.Cmds, fmt.Sprintf("iwpriv %s set NoForwarding=%s", ifn, p.iso))
			added = true
		}
		if p.hasMax {
			plan.Cmds = append(plan.Cmds, fmt.Sprintf("iwpriv %s set MaxStaNum=%s", ifn, p.maxSta))
			added = true
		}
		return added
	}

	for _, row := range rows {
		p := patches[row]
		st, stateKnown := states[row]
		if !stateKnown {
			if p.wantESSID != "" {
				plan.PendingRows[row] = p.wantESSID
			}
			continue
		}
		ifn := st.IfName
		if ifn == "" {
			ifn = weDefaultIfName(row)
		}
		if ifn == "" || !wifiLiveSafeIdent(ifn) {
			continue
		}

		effPass := p.wantPass
		if effPass == "" && cachedPass != nil {
			cp := cachedPass[row]
			if cp != "" && !wifiLiveIsMasked(cp) {
				effPass = cp
			}
		}
		essidChanged := p.wantESSID != "" && p.wantESSID != st.LiveESSID
		effSSID := p.wantESSID
		if effSSID == "" {
			effSSID = st.LiveESSID
		}

		if p.hasEnable && p.enable == "0" {
			if st.IsUp {
				plan.Cmds = append(plan.Cmds, fmt.Sprintf("ifconfig %s down", ifn))
			}
			plan.AppliedRows[row] = true
			continue
		}

		if !st.IsUp && p.hasEnable && p.enable == "1" {
			if effPass == "" || effSSID == "" {
				plan.SkippedOpen = true
				if p.wantESSID != "" {
					plan.PendingRows[row] = p.wantESSID
				}
				continue
			}
			plan.Cmds = append(plan.Cmds,
				fmt.Sprintf("ifconfig %s up", ifn),
				fmt.Sprintf("iwpriv %s set AuthMode=WPA2PSK", ifn),
				fmt.Sprintf("iwpriv %s set EncrypType=AES", ifn),
			)
			appendFlagCmds(ifn, p)
			plan.Cmds = append(plan.Cmds,
				fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+effSSID)),
				fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("WPAPSK="+effPass)),
				fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+effSSID)),
			)
			plan.AppliedRows[row] = true
			continue
		}

		if !st.IsUp {
			continue
		}

		flagsAdded := appendFlagCmds(ifn, p)

		if p.wantPass != "" {
			if effSSID != "" {
				plan.Cmds = append(plan.Cmds,
					fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+effSSID)),
					fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("WPAPSK="+p.wantPass)),
					fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+effSSID)),
				)
				plan.AppliedRows[row] = true
			} else if p.wantESSID != "" {
				plan.PendingRows[row] = p.wantESSID
			}
			continue
		}

		if essidChanged {
			if weIs24GIfName(ifn) {
				if effPass != "" {
					plan.Cmds = append(plan.Cmds,
						fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+p.wantESSID)),
						fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("WPAPSK="+effPass)),
						fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+p.wantESSID)),
					)
					plan.AppliedRows[row] = true
				} else {
					plan.NeedsPassCache = true
					plan.PendingRows[row] = p.wantESSID
				}
			} else {
				if effPass != "" {
					plan.Cmds = append(plan.Cmds,
						fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+p.wantESSID)),
						fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("WPAPSK="+effPass)),
						fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+p.wantESSID)),
					)
				} else {
					plan.Cmds = append(plan.Cmds,
						fmt.Sprintf("iwpriv %s set %s", ifn, wifiLiveShellQuote("SSID="+p.wantESSID)),
					)
				}
				plan.AppliedRows[row] = true
			}
			continue
		}

		if flagsAdded || p.wantESSID != "" || (p.hasEnable && p.enable == "1") {
			plan.AppliedRows[row] = true
		}
	}

	return plan
}

type weSSIDDriftCandidate struct {
	Row        int
	ViewName   string
	IfName     string
	Enable     bool
	DBESSID    string
	LiveESSID  string
	HasPending bool
}

func extractDiagDMVal(line, dmName string) string {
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

// parseWlandDiagSSIDInfo parses `wlandiagcli show ssidinfo` output on WE F670L,
// mapping strictly by ViewName (e.g. "DEV.WIFI.AP5" -> "DOCARA") rather than Row No,
// because wlandiagcli row numbering differs from WLANCfg row numbering.
func parseWlandDiagSSIDInfo(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, `name="ViewName"`) || !strings.Contains(line, `name="ESSID"`) {
			continue
		}
		vn := strings.TrimSpace(extractDiagDMVal(line, "ViewName"))
		essid := strings.TrimSpace(extractDiagDMVal(line, "ESSID"))
		if vn == "" || essid == "" || wifiLiveIsMasked(essid) {
			continue
		}
		out[vn] = essid
	}
	return out
}

// buildWESSIDAutoSyncChanges returns WLANCfg ESSID updates for enabled WE interfaces
// whose unmasked DB ESSID (from wlandiagcli) diverged from the live radio ESSID
// (e.g. when WE Web UI reverted an SSID back to csp_wlan_config's stale RAM shadow).
func buildWESSIDAutoSyncChanges(candidates []weSSIDDriftCandidate) []wifiDBChange {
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
		if dbS == "" || wifiLiveIsMasked(dbS) || liveS == "" || dbS == liveS {
			continue
		}
		seen[c.Row] = true
		changes = append(changes, wifiDBChange{
			Table: "WLANCfg",
			Row:   c.Row,
			Key:   "ESSID",
			Val:   dbS,
		})
	}
	return changes
}
