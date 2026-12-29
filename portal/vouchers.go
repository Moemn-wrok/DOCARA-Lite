package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func (p *Portal) ensureVoucherMapLocked() {
	if p.vouchers == nil {
		p.vouchers = make(map[string]*Voucher)
	}
}

func (p *Portal) findVoucherLocked(uname string) (*Voucher, string) {
	if p.vouchers == nil {
		return nil, ""
	}
	if v, ok := p.vouchers[uname]; ok && v != nil {
		return v, uname
	}
	for k, v := range p.vouchers {
		if v != nil && strings.EqualFold(k, uname) {
			return v, k
		}
	}
	return nil, ""
}

func (p *Portal) hasAccountLocked(uname string) bool {
	if _, ok := p.usersCfg[uname]; ok {
		return true
	}
	if p.vouchers != nil {
		if _, ok := p.vouchers[uname]; ok {
			return true
		}
	}
	return false
}

func (p *Portal) lookupAccountLocked(uname string) (ucfg UserConfig, usedBytes uint64, quotaBytes uint64, isVoucher bool, exists bool) {
	if u, ok := p.usersCfg[uname]; ok {
		if ust := p.state.Users[uname]; ust != nil {
			usedBytes = ust.UsedBytes
			quotaBytes = ust.QuotaBytes
		}
		return u, usedBytes, quotaBytes, false, true
	}
	if p.vouchers != nil {
		if v, ok := p.vouchers[uname]; ok && v != nil {
			return v.toUserConfig(), v.UsedBytes, v.QuotaBytes, true, true
		}
	}
	return UserConfig{}, 0, 0, false, false
}

func (p *Portal) isAccountQuotaExhaustedLocked(uname string) bool {
	if _, ok := p.usersCfg[uname]; ok {
		ust := p.state.Users[uname]
		return ust == nil || ust.UsedBytes >= ust.QuotaBytes
	}
	if p.vouchers != nil {
		if v, ok := p.vouchers[uname]; ok && v != nil {
			return isVoucherQuotaFinished(v)
		}
	}
	return true
}

func (p *Portal) markVouchersDirtyLocked(immediate bool) {
	p.vouchersDirty = true
	if immediate && p.saveCh != nil {
		select {
		case p.saveCh <- struct{}{}:
		default:
		}
	}
}

func (p *Portal) loadVouchersFromVault() {
	var best *VoucherStore
	vaultLoaded := false

	if p.vaultURL != "" {
		if b, code, err := p.vaultGet("/file?name=" + vouchersFileName); err == nil && code == http.StatusOK && len(b) > 0 {
			var st VoucherStore
			if json.Unmarshal(b, &st) == nil && st.Vouchers != nil {
				best = &st
				vaultLoaded = true
			}
		}
	}
	if p.cfg.StateDir != "" {
		if b, err := os.ReadFile(filepath.Join(p.cfg.StateDir, vouchersFileName)); err == nil && len(b) > 0 {
			var st VoucherStore
			if json.Unmarshal(b, &st) == nil && st.Vouchers != nil {
				if best == nil || st.Version > best.Version {
					cp := st
					best = &cp
					vaultLoaded = false
				}
			}
		}
	}

	p.mu.Lock()
	p.ensureVoucherMapLocked()
	if best != nil && best.Vouchers != nil {
		p.vouchers = make(map[string]*Voucher, len(best.Vouchers))
		for k, v := range best.Vouchers {
			if v == nil || strings.TrimSpace(k) == "" {
				continue
			}
			if v.Code == "" {
				v.Code = k
			}
			if v.SharedUsers < 1 {
				v.SharedUsers = 1
			}
			p.vouchers[v.Code] = v
		}
		p.voucherOrder = make([]string, 0, len(best.Order))
		seen := make(map[string]bool, len(p.vouchers))
		for _, k := range best.Order {
			if _, ok := p.vouchers[k]; ok && !seen[k] {
				p.voucherOrder = append(p.voucherOrder, k)
				seen[k] = true
			}
		}
		for k := range p.vouchers {
			if !seen[k] {
				p.voucherOrder = append(p.voucherOrder, k)
			}
		}
		p.vouchersVer = best.Version
		p.vouchersSavedAt = best.SavedAt
		src := "local"
		if vaultLoaded {
			src = "Vault USB"
		}
		log.Printf("Loaded %d isolated vouchers (v%d) from %s (%s)", len(p.vouchers), p.vouchersVer, src, vouchersFileName)
	}
	p.mu.Unlock()
}

func (p *Portal) saveVouchersToVault(force bool) error {
	p.vouchersSaveMu.Lock()
	defer p.vouchersSaveMu.Unlock()

	p.mu.Lock()
	if !force && !p.vouchersDirty {
		p.mu.Unlock()
		return nil
	}
	p.ensureVoucherMapLocked()
	p.vouchersVer++
	p.vouchersSavedAt = p.nowCairoLocked().Format("2006-01-02 15:04:05")
	snap := VoucherStore{
		Version:  p.vouchersVer,
		SavedAt:  p.vouchersSavedAt,
		Order:    append([]string(nil), p.voucherOrder...),
		Vouchers: make(map[string]*Voucher, len(p.vouchers)),
	}
	for k, v := range p.vouchers {
		if v != nil {
			cp := *v
			snap.Vouchers[k] = &cp
		}
	}
	p.vouchersDirty = false
	stateDir := p.cfg.StateDir
	vaultURL := p.vaultURL
	p.mu.Unlock()

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		p.mu.Lock()
		p.vouchersDirty = true
		p.mu.Unlock()
		return err
	}
	if stateDir != "" {
		_ = os.MkdirAll(stateDir, 0777)
		if err := atomicWriteFile(filepath.Join(stateDir, vouchersFileName), data, 0666); err != nil {
			log.Printf("local save vouchers error: %v", err)
		}
	}
	if vaultURL != "" {
		if _, _, err := p.vaultPost("/file?name="+vouchersFileName, "application/json", data); err != nil {
			p.mu.Lock()
			p.vouchersDirty = true
			p.mu.Unlock()
			return err
		}
	}
	return nil
}

func (p *Portal) deleteVoucherLocked(code string, reason string, upMap, dnMap map[string]uint64, sendAlert bool) bool {
	if p.vouchers == nil {
		return false
	}
	if _, ok := p.vouchers[code]; !ok {
		return false
	}
	var ips []string
	for ip, s := range p.sessions {
		if s.Username == code {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	for _, ip := range ips {
		p.endSessionLocked(ip, reason, sendAlert, upMap, dnMap)
	}
	p.eraseCookiesByUserLocked(code)
	delete(p.vouchers, code)
	delete(p.vpnLimiters, code)
	delete(p.userBudgets, code)
	delete(p.userBaseUsed, code)
	newOrder := make([]string, 0, len(p.voucherOrder))
	for _, c := range p.voucherOrder {
		if c != code {
			newOrder = append(newOrder, c)
		}
	}
	p.voucherOrder = newOrder
	p.markVouchersDirtyLocked(false)
	p.markStateDirtyLocked(false)
	return true
}

func (p *Portal) autoPurgeVoucherLocked(code, cause string) bool {
	if p.vouchers == nil {
		return false
	}
	v, ok := p.vouchers[code]
	if !ok || v == nil || !v.AutoDelete {
		return false
	}
	p.eraseCookiesByUserLocked(code)
	delete(p.vouchers, code)
	delete(p.vpnLimiters, code)
	delete(p.userBudgets, code)
	delete(p.userBaseUsed, code)
	newOrder := make([]string, 0, len(p.voucherOrder))
	for _, c := range p.voucherOrder {
		if c != code {
			newOrder = append(newOrder, c)
		}
	}
	p.voucherOrder = newOrder
	p.markVouchersDirtyLocked(true)
	p.markStateDirtyLocked(false)
	p.logEventLocked("vf", "portal", "info",
		fmt.Sprintf("حذف تلقائي للكرت المنتهي: %s", code),
		fmt.Sprintf("السبب: %s | الباقة: %s", cause, v.Batch))
	log.Printf("Auto-purged finished voucher %s (batch=%s, cause=%s)", code, v.Batch, cause)
	return true
}

func (p *Portal) sweepFinishedVouchersLocked() int {
	if len(p.vouchers) == 0 {
		return 0
	}
	now, clockOK := p.isClockValidForExpiryLocked()
	nowUnix := now.Unix()
	activeCodes := make(map[string]bool)
	for _, s := range p.sessions {
		activeCodes[s.Username] = true
	}
	var toPurge []struct {
		code  string
		cause string
	}
	for code, v := range p.vouchers {
		if v == nil || !v.AutoDelete || activeCodes[code] {
			continue
		}
		if isVoucherQuotaFinished(v) {
			toPurge = append(toPurge, struct {
				code  string
				cause string
			}{code, "traffic limit reached"})
			continue
		}
		if isVoucherExpiredAt(v, nowUnix, clockOK) {
			toPurge = append(toPurge, struct {
				code  string
				cause string
			}{code, "subscription expired"})
		}
	}
	if len(toPurge) == 0 {
		return 0
	}
	for _, item := range toPurge {
		p.autoPurgeVoucherLocked(item.code, item.cause)
	}
	return len(toPurge)
}

type AdminVoucherView struct {
	Code              string  `json:"code"`
	Password          string  `json:"password"`
	Batch             string  `json:"batch"`
	Status            string  `json:"status"` // "unused" | "online" | "active" | "disabled" | "expired" | "exhausted"
	QuotaBytes        uint64  `json:"quota_bytes"`
	UsedBytes         uint64  `json:"used_bytes"`
	RemBytes          uint64  `json:"rem_bytes"`
	UsedExact         string  `json:"used_exact"`
	RemExact          string  `json:"rem_exact"`
	TotalExact        string  `json:"total_exact"`
	UnlimitedData     bool    `json:"unlimited_data"`
	Percent           float64 `json:"percent"`
	DownMbps          float64 `json:"down_mbps"`
	UpMbps            float64 `json:"up_mbps"`
	SpeedLimitStr     string  `json:"speed_limit_str"`
	SharedUsers       int     `json:"shared_users"`
	VPNLock           bool    `json:"vpn_lock"`
	Disabled          bool    `json:"disabled"`
	AutoDelete        bool    `json:"auto_delete"`
	DurationSec       int64   `json:"duration_sec"`
	DurationLabel     string  `json:"duration_label"`
	StartOnFirstLogin bool    `json:"start_on_first_login"`
	CreatedAtStr      string  `json:"created_at_str"`
	ExpiresAt         int64   `json:"expires_at"`
	ExpiryDateStr     string  `json:"expiry_date_str"`
	ExpiryRemStr      string  `json:"expiry_rem_str"`
	Online            int     `json:"online"`
}

func (p *Portal) handleAdminVouchersList(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	p.mu.Lock()
	p.sweepFinishedVouchersLocked()

	onlineMap := make(map[string]int)
	for _, s := range p.sessions {
		onlineMap[s.Username]++
	}

	batchSet := make(map[string]int)
	list := make([]AdminVoucherView, 0, len(p.vouchers))
	seen := make(map[string]bool, len(p.vouchers))
	var cntUnused, cntOnline, cntActive, cntDisabled int

	addOne := func(code string) {
		if seen[code] {
			return
		}
		v, ok := p.vouchers[code]
		if !ok || v == nil {
			return
		}
		seen[code] = true
		if v.Batch != "" {
			batchSet[v.Batch]++
		}

		var rem uint64
		pct := 0.0
		totalStr := "مفتوح (وقت فقط)"
		remStr := "مفتوح"
		if v.QuotaBytes > 0 {
			if v.QuotaBytes > v.UsedBytes {
				rem = v.QuotaBytes - v.UsedBytes
			}
			pct = math.Min(100, (float64(v.UsedBytes)/float64(v.QuotaBytes))*100)
			totalStr = formatExact(v.QuotaBytes)
			remStr = formatExact(rem)
		}

		expired, expRemSec, expAt, expPending, _ := p.getUserExpiryInfoLocked(code)
		expDateStr := ""
		expRemStr := "مفتوحة"
		if expAt > 0 {
			expDateStr = toCairo(time.Unix(expAt, 0).UTC()).Format("2006-01-02 15:04")
			if expired {
				expRemStr = "منتهية"
			} else if expRemSec < 0 {
				expRemStr = "بانتظار الساعة"
			} else {
				expRemStr = formatDurationCompact(expRemSec)
			}
		} else if v.DurationSec > 0 {
			if expPending {
				expRemStr = "يبدأ عند أول دخول (" + formatDurationCompact(v.DurationSec) + ")"
			} else {
				expRemStr = formatDurationCompact(v.DurationSec)
			}
		}

		durLbl := "مفتوحة"
		if v.DurationSec > 0 {
			durLbl = formatDurationCompact(v.DurationSec)
		}
		createdStr := "-"
		if v.CreatedAt > 0 {
			createdStr = toCairo(time.Unix(v.CreatedAt, 0).UTC()).Format("2006-01-02 15:04")
		}

		onCnt := onlineMap[code]
		st := "unused"
		switch {
		case v.Disabled:
			st = "disabled"
			cntDisabled++
		case expired:
			st = "expired"
		case v.QuotaBytes > 0 && v.UsedBytes >= v.QuotaBytes:
			st = "exhausted"
		case onCnt > 0:
			st = "online"
			cntOnline++
		case v.UsedBytes > 0 || v.ActivatedAt > 0:
			st = "active"
			cntActive++
		default:
			st = "unused"
			cntUnused++
		}

		list = append(list, AdminVoucherView{
			Code:              code,
			Password:          v.Password,
			Batch:             v.Batch,
			Status:            st,
			QuotaBytes:        v.QuotaBytes,
			UsedBytes:         v.UsedBytes,
			RemBytes:          rem,
			UsedExact:         formatExact(v.UsedBytes),
			RemExact:          remStr,
			TotalExact:        totalStr,
			UnlimitedData:     v.QuotaBytes == 0,
			Percent:           math.Round(pct*100) / 100,
			DownMbps:          v.DownMbps,
			UpMbps:            v.UpMbps,
			SpeedLimitStr:     formatSpeedLimit(v.DownMbps, v.UpMbps),
			SharedUsers:       v.SharedUsers,
			VPNLock:           v.VPNLock,
			Disabled:          v.Disabled,
			AutoDelete:        v.AutoDelete,
			DurationSec:       v.DurationSec,
			DurationLabel:     durLbl,
			StartOnFirstLogin: v.StartOnFirstLogin,
			CreatedAtStr:      createdStr,
			ExpiresAt:         expAt,
			ExpiryDateStr:     expDateStr,
			ExpiryRemStr:      expRemStr,
			Online:            onCnt,
		})
	}

	for _, c := range p.voucherOrder {
		addOne(c)
	}
	var rest []string
	for c := range p.vouchers {
		if !seen[c] {
			rest = append(rest, c)
		}
	}
	sort.Strings(rest)
	for _, c := range rest {
		addOne(c)
	}

	type batchInfo struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	batches := make([]batchInfo, 0, len(batchSet))
	for name, cnt := range batchSet {
		batches = append(batches, batchInfo{Name: name, Count: cnt})
	}
	sort.Slice(batches, func(i, j int) bool { return batches[i].Name < batches[j].Name })

	savedAt := p.vouchersSavedAt
	ver := p.vouchersVer
	p.mu.Unlock()

	setNoCacheHeaders(w)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":        true,
		"file":      vouchersFileName,
		"version":   ver,
		"saved_at":  savedAt,
		"total":     len(list),
		"unused":    cntUnused,
		"online":    cntOnline,
		"active":    cntActive,
		"disabled":  cntDisabled,
		"max_total": maxTotalVouchers,
		"batches":   batches,
		"vouchers":  list,
	})
}

func (p *Portal) handleAdminVouchersGenerate(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var spec VoucherGenerateSpec
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات التوليد غير صالحة"})
		return
	}

	p.mu.Lock()
	p.ensureVoucherMapLocked()
	if len(p.vouchers)+spec.Count > maxTotalVouchers {
		cur := len(p.vouchers)
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("الحد الأقصى الإجمالي للكروت المحفوظة هو %d كرت (الحالي: %d)", maxTotalVouchers, cur),
		})
		return
	}
	if strings.TrimSpace(spec.Batch) == "" {
		spec.Batch = formatVoucherBatchDefault(p.nowCairoLocked())
	}
	existing := make(map[string]bool, len(p.usersCfg)+len(p.vouchers))
	for u := range p.usersCfg {
		existing[strings.ToLower(u)] = true
	}
	for c := range p.vouchers {
		existing[strings.ToLower(c)] = true
	}
	nowUTC, _ := p.nowUTCLocked()
	created, err := buildVoucherBatch(spec, existing, nowUTC.Unix())
	if err != nil {
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	codes := make([]string, 0, len(created))
	for _, v := range created {
		p.vouchers[v.Code] = v
		p.voucherOrder = append(p.voucherOrder, v.Code)
		codes = append(codes, v.Code)
	}
	p.markVouchersDirtyLocked(false)
	p.logEventLocked("vf", "portal", "ok",
		fmt.Sprintf("توليد %d كرت جديد (%s)", len(created), spec.Batch),
		fmt.Sprintf("Quota=%s | Duration=%s | Speed=%s | AutoDel=%v",
			func() string {
				if created[0].QuotaBytes == 0 {
					return "Unlimited"
				}
				return formatExact(created[0].QuotaBytes)
			}(),
			formatDurationCompact(created[0].DurationSec),
			formatSpeedLimit(created[0].DownMbps, created[0].UpMbps),
			created[0].AutoDelete))
	p.mu.Unlock()

	if saveErr := p.saveVouchersToVault(true); saveErr != nil {
		log.Printf("voucher immediate save warning: %v", saveErr)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":    fmt.Sprintf("تم توليد %d كرت وحفظها في %s بنجاح ✓", len(created), vouchersFileName),
		"count": len(created),
		"batch": spec.Batch,
		"codes": codes,
	})
}

func (p *Portal) handleAdminVouchersAction(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Action   string   `json:"action"` // delete_selected | delete_all | delete_batch | delete_unused | delete_finished | toggle_selected | kick_selected
		Codes    []string `json:"codes"`
		Batch    string   `json:"batch"`
		Disabled bool     `json:"disabled"`
	}
	if err := decodeJSONBody(w, r, 512<<10, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}

	upMap, dnMap := p.readAcctCounters()
	needDrain := false
	affected := 0
	var msg string

	p.mu.Lock()
	p.ensureVoucherMapLocked()

	switch req.Action {
	case "delete_selected":
		for _, c := range req.Codes {
			c = strings.TrimSpace(c)
			if p.deleteVoucherLocked(c, "user deleted", upMap, dnMap, false) {
				affected++
				needDrain = true
			}
		}
		if affected > 0 {
			p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("حذف %d كرت محدد بواسطة الأدمن", affected), "")
		}
		msg = fmt.Sprintf("تم حذف %d كرت بنجاح", affected)

	case "delete_all":
		all := make([]string, 0, len(p.vouchers))
		for c := range p.vouchers {
			all = append(all, c)
		}
		for _, c := range all {
			if p.deleteVoucherLocked(c, "user deleted", upMap, dnMap, false) {
				affected++
				needDrain = true
			}
		}
		if affected > 0 {
			p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("حذف جميع الكروت بالكامل (%d كرت)", affected), "")
		}
		msg = fmt.Sprintf("تم حذف جميع الكروت بالكامل (%d كرت)", affected)

	case "delete_batch":
		bName := strings.TrimSpace(req.Batch)
		if bName == "" {
			p.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "اختر المجموعة المراد حذفها"})
			return
		}
		var targets []string
		for c, v := range p.vouchers {
			if v != nil && v.Batch == bName {
				targets = append(targets, c)
			}
		}
		for _, c := range targets {
			if p.deleteVoucherLocked(c, "user deleted", upMap, dnMap, false) {
				affected++
				needDrain = true
			}
		}
		if affected > 0 {
			p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("حذف مجموعة كروت: %s (%d كرت)", bName, affected), "")
		}
		msg = fmt.Sprintf("تم حذف %d كرت من المجموعة %s", affected, bName)

	case "delete_unused":
		var targets []string
		for c, v := range p.vouchers {
			if v != nil && v.UsedBytes == 0 && v.ActivatedAt == 0 {
				online := false
				for _, s := range p.sessions {
					if s.Username == c {
						online = true
						break
					}
				}
				if !online {
					targets = append(targets, c)
				}
			}
		}
		for _, c := range targets {
			if p.deleteVoucherLocked(c, "user deleted", upMap, dnMap, false) {
				affected++
			}
		}
		if affected > 0 {
			p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("حذف %d كرت غير مستخدم", affected), "")
		}
		msg = fmt.Sprintf("تم حذف %d كرت غير مستخدم", affected)

	case "delete_finished":
		now, clockOK := p.isClockValidForExpiryLocked()
		nowUnix := now.Unix()
		var targets []string
		for c, v := range p.vouchers {
			if v != nil && (isVoucherQuotaFinished(v) || isVoucherExpiredAt(v, nowUnix, clockOK)) {
				targets = append(targets, c)
			}
		}
		for _, c := range targets {
			if p.deleteVoucherLocked(c, "subscription expired", upMap, dnMap, false) {
				affected++
				needDrain = true
			}
		}
		msg = fmt.Sprintf("تم تنظيف %d كرت منتهي", affected)

	case "toggle_selected":
		for _, c := range req.Codes {
			v, ok := p.vouchers[strings.TrimSpace(c)]
			if !ok || v == nil {
				continue
			}
			v.Disabled = req.Disabled
			affected++
			if req.Disabled {
				for ip, s := range p.sessions {
					if s.Username == v.Code {
						p.endSessionLocked(ip, "user disabled", false, upMap, dnMap)
						needDrain = true
					}
				}
			}
		}
		if affected > 0 {
			p.markVouchersDirtyLocked(false)
			stLbl := "تفعيل"
			if req.Disabled {
				stLbl = "تعطيل"
			}
			p.logEventLocked("vf", "portal", "info", fmt.Sprintf("%s %d كرت محدد", stLbl, affected), "")
			msg = fmt.Sprintf("تم %s %d كرت بنجاح", stLbl, affected)
		} else {
			msg = "لم يتم تحديد كروت صالحة"
		}

	case "kick_selected":
		codeSet := make(map[string]bool, len(req.Codes))
		for _, c := range req.Codes {
			codeSet[strings.TrimSpace(c)] = true
		}
		var kickIPs []string
		for ip, s := range p.sessions {
			if codeSet[s.Username] {
				kickIPs = append(kickIPs, ip)
			}
		}
		sort.Strings(kickIPs)
		for _, ip := range kickIPs {
			p.endSessionLocked(ip, "admin kick", false, upMap, dnMap)
			affected++
			needDrain = true
		}
		msg = fmt.Sprintf("تم فصل %d جهاز متصل على الكروت المحددة", affected)

	default:
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "إجراء غير معروف"})
		return
	}
	p.mu.Unlock()

	if needDrain {
		p.drainFW()
	}
	if affected > 0 && req.Action != "kick_selected" {
		_ = p.saveVouchersToVault(true)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":       msg,
		"affected": affected,
	})
}
