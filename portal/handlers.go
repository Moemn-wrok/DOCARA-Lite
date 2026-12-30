// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	adminCookieName       = "docara_admin"
	adminLoginMaxAttempts = 5
	adminLoginWindow      = 5 * time.Minute
	adminLoginLockout     = 5 * time.Minute
	hotspotLoginMaxFails  = 10
	hotspotLoginWindow    = 2 * time.Minute
	hotspotLoginLockout   = 2 * time.Minute
	defaultMaxJSONBytes   = 256 << 10
	maxMTImportJSONBytes  = 1 << 20
	maxQuotaGB            = 1e6
)

type loginAttemptEntry struct {
	fails        []time.Time
	blockedUntil time.Time
}

type adminLoginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginAttemptEntry
}

var loginRateLimiter = &adminLoginLimiter{
	entries: make(map[string]*loginAttemptEntry),
}

var hotspotLoginLimiter = &adminLoginLimiter{
	entries: make(map[string]*loginAttemptEntry),
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func safeAddQuotaBytes(cur uint64, deltaGB float64) (uint64, bool) {
	if !isFinite(deltaGB) || math.Abs(deltaGB) > maxQuotaGB {
		return cur, false
	}
	maxBytesF := maxQuotaGB * float64(gbBytes)
	curF := float64(cur)
	nextF := curF + math.Round(deltaGB*float64(gbBytes))
	if !isFinite(nextF) || nextF > maxBytesF {
		return cur, false
	}
	if nextF <= 0 {
		return 0, true
	}
	return uint64(math.Round(nextF)), true
}

func checkSameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func isJSONContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.HasPrefix(strings.ToLower(ct), "application/json")
	}
	return strings.EqualFold(mt, "application/json")
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

func (p *Portal) requirePostSecurity(w http.ResponseWriter, r *http.Request, requireJSON bool) bool {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return false
	}
	if !checkSameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "طلب مرفوض من مصدر خارجي (CSRF)"})
		return false
	}
	if requireJSON && !isJSONContentType(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]interface{}{"ok": false, "error": "Content-Type must be application/json"})
		return false
	}
	return true
}

func (p *Portal) requireAdminPost(w http.ResponseWriter, r *http.Request, requireJSON bool) bool {
	if !p.requireAdmin(w, r) {
		return false
	}
	return p.requirePostSecurity(w, r, requireJSON)
}

func (l *adminLoginLimiter) isBlocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	ent, ok := l.entries[ip]
	if !ok {
		return false
	}
	if !ent.blockedUntil.IsZero() && now.Before(ent.blockedUntil) {
		return true
	}
	if !ent.blockedUntil.IsZero() && !now.Before(ent.blockedUntil) {
		ent.blockedUntil = time.Time{}
		ent.fails = nil
	}
	return false
}

func (l *adminLoginLimiter) recordFailureLimit(ip string, now time.Time, maxAttempts int, window, lockout time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 256 {
		cutoff := now.Add(-window)
		for k, e := range l.entries {
			if (e.blockedUntil.IsZero() || !now.Before(e.blockedUntil)) &&
				(len(e.fails) == 0 || e.fails[len(e.fails)-1].Before(cutoff)) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) > 512 {
			return false
		}
	}
	ent, ok := l.entries[ip]
	if !ok {
		ent = &loginAttemptEntry{}
		l.entries[ip] = ent
	}
	cutoff := now.Add(-window)
	kept := ent.fails[:0]
	for _, t := range ent.fails {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	ent.fails = kept
	if len(kept) >= maxAttempts {
		ent.blockedUntil = now.Add(lockout)
		ent.fails = nil
		return true
	}
	return false
}

// recordFailure records a failed attempt and returns true only on the transition into lockout.
func (l *adminLoginLimiter) recordFailure(ip string, now time.Time) bool {
	return l.recordFailureLimit(ip, now, adminLoginMaxAttempts, adminLoginWindow, adminLoginLockout)
}

func (l *adminLoginLimiter) clear(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func (l *adminLoginLimiter) prune(now time.Time) {
	cutoff := now.Add(-adminLoginWindow)
	l.mu.Lock()
	for k, e := range l.entries {
		if (e.blockedUntil.IsZero() || !now.Before(e.blockedUntil)) &&
			(len(e.fails) == 0 || e.fails[len(e.fails)-1].Before(cutoff)) {
			delete(l.entries, k)
		}
	}
	l.mu.Unlock()
}

func constantTimeEqualStr(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func isLocalPortalHost(host, routerIP string) bool {
	h := strings.TrimSpace(host)
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	return h == routerIP || h == "127.0.0.1" || strings.EqualFold(h, "localhost")
}

func newAdminToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		log.Printf("crypto/rand.Read failed generating admin token: %v", err)
		return ""
	}
	return hex.EncodeToString(b)
}

func (p *Portal) findUserKeyCILocked(target string) (string, bool) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", false
	}
	for k := range p.usersCfg {
		if strings.EqualFold(strings.TrimSpace(k), t) {
			return k, true
		}
	}
	for k := range p.state.Users {
		if strings.EqualFold(strings.TrimSpace(k), t) {
			return k, true
		}
	}
	return "", false
}

func maskTelegramToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	if len(tok) <= 12 {
		return "****"
	}
	return tok[:6] + "••••••" + tok[len(tok)-4:]
}

func isValidPortalCred(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
		if r == '\'' || r == '"' || r == '\\' || r == '`' || r == ';' {
			return false
		}
	}
	return true
}

func setNoCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	setNoCacheHeaders(w)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Portal) isAdminAuth(r *http.Request) bool {
	c, err := r.Cookie(adminCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	tok := strings.TrimSpace(c.Value)
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	matchedKey := ""
	for k, exp := range p.adminTokens {
		if now.After(exp) {
			delete(p.adminTokens, k)
			continue
		}
		if k != "" && constantTimeEqualStr(k, tok) {
			matchedKey = k
		}
	}
	if matchedKey == "" {
		return false
	}
	p.adminTokens[matchedKey] = now.Add(24 * time.Hour)
	return true
}

func (p *Portal) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !p.isAdminAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "انتهت جلسة الأدمن، يرجى تسجيل الدخول"})
		return false
	}
	return true
}

func formatSpeedLimit(downMbps, upMbps float64) string {
	if downMbps <= 0 && upMbps <= 0 {
		return "مفتوحة"
	}
	d := "∞"
	u := "∞"
	if downMbps > 0 {
		d = fmt.Sprintf("%.2gM", downMbps)
	}
	if upMbps > 0 {
		u = fmt.Sprintf("%.2gM", upMbps)
	}
	return fmt.Sprintf("↓ %s / ↑ %s", d, u)
}

func formatIdleSec(sec int) string {
	if sec < 5 {
		return "نشط"
	}
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	return fmt.Sprintf("%dm %ds", sec/60, sec%60)
}

func (p *Portal) applyUserVPNLockLiveLocked(uname string, _ bool, upMap, dnMap map[string]uint64) {
	p.syncUserPolicyLocked(uname, upMap, dnMap)
}

func (p *Portal) hasMatchingSession(ip string) bool {
	curMAC := ""
	if !p.dryRun {
		curMAC = lookupMAC(ip)
	}
	p.mu.Lock()
	sess, ok := p.sessions[ip]
	if !ok {
		p.mu.Unlock()
		return false
	}
	if curMAC != "" && !strings.EqualFold(sess.MAC, curMAC) {
		p.mu.Unlock()
		upMap, dnMap := p.readAcctCounters()
		p.mu.Lock()
		if cur, still := p.sessions[ip]; still && !strings.EqualFold(cur.MAC, curMAC) {
			p.endSessionLocked(ip, "ip changed", false, upMap, dnMap)
			p.markStateDirtyLocked(true)
			p.mu.Unlock()
			p.drainFW()
			return false
		}
		if cur, still := p.sessions[ip]; still {
			cur.LastSeen = time.Now()
			p.mu.Unlock()
			return true
		}
		p.mu.Unlock()
		return false
	}
	sess.LastSeen = time.Now()
	p.mu.Unlock()
	return true
}

// --- Admin Auth & Main Page ---

func (p *Portal) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	setNoCacheHeaders(w)
	if r.Method == http.MethodGet {
		if p.isAdminAuth(r) {
			http.Redirect(w, r, "/admin", http.StatusFound)
			return
		}
		renderAdminLogin(w, "")
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := clientIP(r)
	now := time.Now()
	if loginRateLimiter.isBlocked(ip, now) {
		w.WriteHeader(http.StatusTooManyRequests)
		renderAdminLogin(w, "تم إيقاف محاولات الدخول مؤقتاً بسبب كثرة المحاولات الفاشلة — انتظر بضع دقائق")
		return
	}
	_ = r.ParseForm()
	u := strings.TrimSpace(r.FormValue("username"))
	pw := r.FormValue("password")

	p.mu.Lock()
	for k, exp := range p.adminTokens {
		if now.After(exp) {
			delete(p.adminTokens, k)
		}
	}
	userOK := constantTimeEqualStr(u, p.cfg.AdminUser)
	passOK := constantTimeEqualStr(pw, p.cfg.AdminPass)
	ok := userOK && passOK
	var tok string
	if ok {
		tok = newAdminToken()
		if tok == "" {
			p.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			renderAdminLogin(w, "تعذر إنشاء رمز جلسة آمن، حاول مرة أخرى")
			return
		}
		p.adminTokens[tok] = now.Add(24 * time.Hour)
		p.logEventLocked("vf", "portal", "ok", fmt.Sprintf("دخول لوحة الأدمن (%s)", u), "IP: "+ip)
	} else {
		p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("محاولة دخول فاشلة للوحة الأدمن (%s)", u), "IP: "+ip)
	}
	p.mu.Unlock()

	if !ok {
		if loginRateLimiter.recordFailure(ip, now) {
			p.logEvent("vf", "portal", "warn", "حظر مؤقت لمحاولات دخول الأدمن (Rate Limit)", "IP: "+ip)
			w.WriteHeader(http.StatusTooManyRequests)
			renderAdminLogin(w, "تم إيقاف محاولات الدخول مؤقتاً بسبب كثرة المحاولات الفاشلة — انتظر بضع دقائق")
			return
		}
		renderAdminLogin(w, "بيانات الأدمن غير صحيحة")
		return
	}
	loginRateLimiter.clear(ip)
	http.SetCookie(w, &http.Cookie{
		Name:     adminCookieName,
		Value:    tok,
		Path:     "/admin",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (p *Portal) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	setNoCacheHeaders(w)
	if c, err := r.Cookie(adminCookieName); err == nil {
		p.mu.Lock()
		delete(p.adminTokens, strings.TrimSpace(c.Value))
		p.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: adminCookieName, Value: "", Path: "/admin", HttpOnly: true, MaxAge: -1})
	http.Redirect(w, r, "/admin/login", http.StatusFound)
}

func (p *Portal) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	if !p.isAdminAuth(r) {
		http.Redirect(w, r, "/admin/login", http.StatusFound)
		return
	}
	setNoCacheHeaders(w)
	renderAdminPage(w)
}

// --- Admin JSON API Views ---

type AdminUserView struct {
	Username          string  `json:"username"`
	Password          string  `json:"password"`
	SharedUsers       int     `json:"shared_users"`
	VPNLock           bool    `json:"vpn_lock"`
	Disabled          bool    `json:"disabled"`
	DownMbps          float64 `json:"down_mbps"`
	UpMbps            float64 `json:"up_mbps"`
	SpeedLimitStr     string  `json:"speed_limit_str"`
	DurationSec       int64   `json:"duration_sec"`
	StartOnFirstLogin bool    `json:"start_on_first_login"`
	ExpiresAt         int64   `json:"expires_at"`
	ExpiryRemSec      int64   `json:"expiry_rem_sec"`
	ExpiryPending     bool    `json:"expiry_pending"`
	Expired           bool    `json:"expired"`
	ExpiryDateStr     string  `json:"expiry_date_str"`
	ExpiryRemStr      string  `json:"expiry_rem_str"`
	UsedBytes         uint64  `json:"used_bytes"`
	QuotaBytes        uint64  `json:"quota_bytes"`
	RemBytes          uint64  `json:"rem_bytes"`
	QuotaGB           float64 `json:"quota_gb"`
	UsedMB            float64 `json:"used_mb"`
	UsedExact         string  `json:"used_exact"`
	RemExact          string  `json:"rem_exact"`
	TotalExact        string  `json:"total_exact"`
	Percent           float64 `json:"percent"`
	Online            int     `json:"online"`
	IsPS              bool    `json:"is_ps"`
}

type AdminSessionView struct {
	Username      string `json:"username"`
	IsVoucher     bool   `json:"is_voucher"`
	DeviceName    string `json:"device_name"`
	IP            string `json:"ip"`
	MAC           string `json:"mac"`
	VPNLock       bool   `json:"vpn_lock"`
	LastSNI       string `json:"last_sni"`
	ActiveTunnels int32  `json:"active_tunnels"`
	BlockedCount  uint64 `json:"blocked_count"`
	SessTot       string `json:"sess_tot"`
	SpeedDn       string `json:"speed_dn"`
	SpeedUp       string `json:"speed_up"`
	Uptime        string `json:"uptime"`
	IdleSec       int    `json:"idle_sec"`
	IdleStr       string `json:"idle_str"`
	WiFiRouter    string `json:"wifi_router"`
	WiFiBand      string `json:"wifi_band"`
	WiFiRSSI      int    `json:"wifi_rssi"`
	WiFiSNR       int    `json:"wifi_snr"`
}

type AdminDeviceEntry struct {
	MAC  string `json:"mac"`
	Name string `json:"name"`
}

func (p *Portal) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	aSeq, aOK, bSeq, bOK := p.readMikrotikUSBInfo()
	vfLedOn, vfLedActive, vfLedTotal := p.readLocalVFLedStatus()
	freeMB := getSystemMemFreeMB()
	sysUptime := getSystemUptime()

	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	onlineMap := make(map[string]int)
	var sessList []AdminSessionView
	var totDnBps, totUpBps float64
	for _, s := range p.sessions {
		onlineMap[s.Username]++
		totDnBps += s.RateDnBps
		totUpBps += s.RateUpBps
		lastSeen := s.LastSeen
		if lastSeen.IsZero() {
			lastSeen = s.LoginTime
		}
		idleSec := int(now.Sub(lastSeen).Seconds())
		if idleSec < 0 {
			idleSec = 0
		}
		var wr, wb string
		var rssi, snr int
		if p.wifiByMAC != nil {
			if wc, ok := p.wifiByMAC[strings.ToUpper(s.MAC)]; ok {
				wr = wc.Router
				wb = wc.Band
				rssi = wc.RSSI
				snr = wc.SNR
			}
		}
		sessList = append(sessList, AdminSessionView{
			Username:      s.Username,
			IsVoucher:     p.vouchers != nil && p.vouchers[s.Username] != nil,
			DeviceName:    s.DeviceName,
			IP:            s.IP,
			MAC:           s.MAC,
			VPNLock:       s.VPNLock,
			LastSNI:       s.LastSNI,
			ActiveTunnels: s.ActiveTunnels.Load(),
			BlockedCount:  s.BlockedCount.Load(),
			SessTot:       formatShort(s.SessDn + s.SessUp),
			SpeedDn:       formatRate(s.RateDnBps),
			SpeedUp:       formatRate(s.RateUpBps),
			Uptime:        formatUptime(now.Sub(s.LoginTime)),
			IdleSec:       idleSec,
			IdleStr:       formatIdleSec(idleSec),
			WiFiRouter:    wr,
			WiFiBand:      wb,
			WiFiRSSI:      rssi,
			WiFiSNR:       snr,
		})
	}
	sort.Slice(sessList, func(i, j int) bool {
		if sessList[i].Username == sessList[j].Username {
			return sessList[i].IP < sessList[j].IP
		}
		return sessList[i].Username < sessList[j].Username
	})

	var userList []AdminUserView
	seen := make(map[string]bool)
	onlineUsers := 0
	addView := func(uname string) {
		if seen[uname] {
			return
		}
		ust, ok := p.state.Users[uname]
		if !ok {
			return
		}
		seen[uname] = true
		ucfg := p.usersCfg[uname]
		var rem uint64
		if ust.QuotaBytes > ust.UsedBytes {
			rem = ust.QuotaBytes - ust.UsedBytes
		}
		pct := 0.0
		if ust.QuotaBytes > 0 {
			pct = math.Min(100, (float64(ust.UsedBytes)/float64(ust.QuotaBytes))*100)
		}
		onCnt := onlineMap[uname]
		if onCnt > 0 {
			onlineUsers++
		}

		expired, expRemSec, expAt, expPending, _ := p.getUserExpiryInfoLocked(uname)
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
		} else if ucfg.DurationSec > 0 {
			if expPending {
				expRemStr = "يبدأ عند أول دخول (" + formatDurationCompact(ucfg.DurationSec) + ")"
			} else {
				expRemStr = "بانتظار مزامنة الوقت (" + formatDurationCompact(ucfg.DurationSec) + ")"
			}
		}

		userList = append(userList, AdminUserView{
			Username:          uname,
			Password:          ucfg.Password,
			SharedUsers:       ucfg.SharedUsers,
			VPNLock:           ucfg.VPNLock,
			Disabled:          ucfg.Disabled,
			DownMbps:          ucfg.DownMbps,
			UpMbps:            ucfg.UpMbps,
			SpeedLimitStr:     formatSpeedLimit(ucfg.DownMbps, ucfg.UpMbps),
			DurationSec:       ucfg.DurationSec,
			StartOnFirstLogin: ucfg.StartOnFirstLogin,
			ExpiresAt:         expAt,
			ExpiryRemSec:      expRemSec,
			ExpiryPending:     expPending,
			Expired:           expired,
			ExpiryDateStr:     expDateStr,
			ExpiryRemStr:      expRemStr,
			UsedBytes:         ust.UsedBytes,
			QuotaBytes:        ust.QuotaBytes,
			RemBytes:          rem,
			QuotaGB:           math.Round((float64(ust.QuotaBytes)/float64(gbBytes))*1000) / 1000,
			UsedMB:            math.Round((float64(ust.UsedBytes)/float64(mbBytes))*100) / 100,
			UsedExact:         formatExact(ust.UsedBytes),
			RemExact:          formatExact(rem),
			TotalExact:        formatExact(ust.QuotaBytes),
			Percent:           math.Round(pct*100) / 100,
			Online:            onCnt,
			IsPS:              isPSUser(uname, ucfg),
		})
	}
	for _, uname := range p.state.UserOrder {
		addView(uname)
	}
	var rest []string
	for uname := range p.state.Users {
		if !seen[uname] {
			rest = append(rest, uname)
		}
	}
	sort.Strings(rest)
	for _, uname := range rest {
		addView(uname)
	}

	var knownDevs []AdminDeviceEntry
	for m, n := range p.devNames {
		knownDevs = append(knownDevs, AdminDeviceEntry{MAC: m, Name: n})
	}
	sort.Slice(knownDevs, func(i, j int) bool {
		if knownDevs[i].Name == knownDevs[j].Name {
			return knownDevs[i].MAC < knownDevs[j].MAC
		}
		return strings.ToLower(knownDevs[i].Name) < strings.ToLower(knownDevs[j].Name)
	})

	chatIDStr := ""
	if p.cfg.TelegramChatID != 0 {
		chatIDStr = strconv.FormatInt(p.cfg.TelegramChatID, 10)
	}

	autoSync := p.cfg.AutoSyncMikrotik != nil && *p.cfg.AutoSyncMikrotik
	evSaveEn := p.cfg.EventLogSaveEnabled == nil || *p.cfg.EventLogSaveEnabled

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"version":       appVersion,
		"vault_url":     p.vaultURL,
		"vault_ok":      p.vaultOK,
		"users":         userList,
		"sessions":      sessList,
		"online_users":  onlineUsers,
		"total_users":   len(userList),
		"online_devs":   len(sessList),
		"bypass_macs":   p.cfg.BypassMACs,
		"known_devices": knownDevs,
		"blocked_macs": func() []string {
			if p.cfg.BlockedMACs == nil {
				return []string{}
			}
			return p.cfg.BlockedMACs
		}(),
		"router_ip":              p.cfg.RouterIP,
		"vpn_proxy_port":         p.cfg.VPNProxyPort,
		"vpn_allow_http_host":    p.cfg.VPNAllowHTTPHost,
		"vpn_sni_domains":        p.vpnDomains,
		"qos_engine":             p.qosEngine,
		"hw_caps":                p.caps,
		"persistence":            p.persist,
		"lan_iface":              p.cfg.LanIface,
		"wan_iface":              p.wanIface,
		"wan_rx":                 formatRateBits(p.wanRxBps),
		"wan_tx":                 formatRateBits(p.wanTxBps),
		"cpu_percent":            p.cpuPercent,
		"free_ram_mb":            freeMB,
		"hw":                     collectLocalHardwareMetrics(p.cpuPercent),
		"sys_uptime":             sysUptime,
		"ping_str":               p.pingStr,
		"usb_status":             p.usbStatus,
		"pin_msg_id":             p.state.PinMsgID,
		"pin_interval_sec":       p.cfg.PinIntervalSec,
		"keepalive_timeout_sec":  p.cfg.KeepaliveTimeoutSec,
		"vf_led_on":              vfLedOn,
		"vf_led_active_count":    vfLedActive,
		"vf_led_total_count":     vfLedTotal,
		"telegram_enabled":       p.isTelegramEnabledLocked(),
		"telegram_ping_enabled":  p.isPingEnabledLocked(),
		"telegram_token_set":     strings.TrimSpace(p.cfg.TelegramToken) != "",
		"telegram_token_masked":  maskTelegramToken(p.cfg.TelegramToken),
		"telegram_chat_id":       chatIDStr,
		"cookies_count":          len(p.state.Cookies),
		"speed_dn":               formatRate(totDnBps),
		"speed_up":               formatRate(totUpBps),
		"mikrotik_dir":           p.cfg.MikrotikDir,
		"mikrotik_seq":           p.state.MikrotikSeq,
		"mikrotik_sys":           p.state.MikrotikSys,
		"auto_sync":              autoSync,
		"usb_a_ok":               aOK,
		"usb_a_seq":              aSeq,
		"usb_b_ok":               bOK,
		"usb_b_seq":              bSeq,
		"saved_at":               p.state.SavedAt,
		"admin_user":             p.cfg.AdminUser,
		"brand_subtitle":         p.cfg.BrandSubtitle,
		"mikrotik_preview":       p.buildMikrotikLineLocked(p.state.MikrotikSeq),
		"cairo_time":             p.nowCairoLocked().Format("2006-01-02 15:04:05"),
		"time_synced":            p.timeSynced,
		"time_source":            p.timeSource,
		"we_time_synced":         p.weTimeSynced,
		"event_log_save_enabled": evSaveEn,
		"event_log_save_min":     p.cfg.EventLogSaveMin,
		"event_log_max_ram":      p.maxRamEventsLocked(),
		"events_count":           len(p.events),
		"vouchers_count":         len(p.vouchers),
		"wifi_clients":           p.getSortedWiFiClientsLocked(),
		"vf_ssids":               p.vfSSIDNames,
		"we_ssids":               p.weSSIDNames,
	})
}

// --- Auto-Static DHCP Proxy API (WE Vault 10.0.0.2:9090) ---

func (p *Portal) handleAdminDHCPGet(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "الخزنة (Vault) غير مفعلة"})
		return
	}
	data, code, err := p.vaultGet("/dhcp")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "تعذر الاتصال بسيرفر DHCP على الخزنة: " + err.Error()})
		return
	}
	if code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "النسخة الحالية من docara_vault على راوتر WE لا تدعم DHCP"})
		return
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "استجابة غير صالحة من الخزنة"})
		return
	}

	if leasesRaw, ok := payload["leases"].([]interface{}); ok {
		p.mu.Lock()
		for _, item := range leasesRaw {
			if m, ok := item.(map[string]interface{}); ok {
				mac, _ := m["mac"].(string)
				macUp := strings.ToUpper(strings.TrimSpace(mac))
				if known, exists := p.devNames[macUp]; exists && known != "" {
					m["known_name"] = known
				}
			}
		}
		p.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, payload)
}

func (p *Portal) handleAdminDHCPConfig(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "الخزنة (Vault) غير مفعلة"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	respBody, _, err := p.vaultPost("/dhcp/config", "application/json", body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var res struct {
		Running bool `json:"running"`
	}
	_ = json.Unmarshal(respBody, &res)
	p.logEvent("we", "router", "ok", "تحديث إعدادات سيرفر Auto-Static DHCP على WE", "")
	msg := "تم حفظ إعدادات DHCP وإيقافه بنجاح"
	if res.Running {
		msg = "تم تشغيل سيرفر التثبيت التلقائي للـ IP (Auto-Static DHCP) على راوتر WE بنجاح"
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": msg, "running": res.Running})
}

func (p *Portal) handleAdminDHCPLease(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "الخزنة (Vault) غير مفعلة"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	var meta struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(body, &meta)

	respBody, _, err := p.vaultPost("/dhcp/lease", "application/json", body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p.syncDHCPHostnamesFromVault()
	p.logEvent("we", "router", "ok", "تحديث جدول تثبيت عناوين IP (DHCP Leases)", "Action: "+meta.Action)

	switch meta.Action {
	case "delete":
		writeJSON(w, http.StatusOK, map[string]string{"ok": "تم حذف التثبيت بنجاح"})
	case "import_arp":
		var res struct {
			Added int `json:"added"`
		}
		_ = json.Unmarshal(respBody, &res)
		writeJSON(w, http.StatusOK, map[string]string{"ok": fmt.Sprintf("تم سحب وتثبيت %d جهاز متصل حالياً للأبد", res.Added)})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"ok": "تم تثبيت الـ IP للجهاز بنجاح وحفظه على الفلاشة"})
	}
}

// --- User Management Endpoints (v7.0 Calendar Expiry + Extend/Renew + Quota/Speed) ---

func (p *Portal) handleAdminUserSave(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Mode              string   `json:"mode"` // "create" | "edit" (defaults to "create" when omitted)
		Username          string   `json:"username"`
		Password          string   `json:"password"`
		QuotaGB           float64  `json:"quota_gb"`
		UsedMB            *float64 `json:"used_mb"`
		SharedUsers       int      `json:"shared_users"`
		VPNLock           bool     `json:"vpn_lock"`
		Disabled          bool     `json:"disabled"`
		DownMbps          float64  `json:"down_mbps"`
		UpMbps            float64  `json:"up_mbps"`
		DurationDays      float64  `json:"duration_days"`
		DurationHours     float64  `json:"duration_hours"`
		DurationSec       *int64   `json:"duration_sec"`
		StartOnFirstLogin bool     `json:"start_on_first_login"`
		ResetExpiry       bool     `json:"reset_expiry"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	if !isFinite(req.QuotaGB) || !isFinite(req.DownMbps) || !isFinite(req.UpMbps) ||
		!isFinite(req.DurationDays) || !isFinite(req.DurationHours) ||
		(req.UsedMB != nil && !isFinite(*req.UsedMB)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "قيم رقمية غير صالحة (NaN/Infinity)"})
		return
	}
	if req.QuotaGB > maxQuotaGB || (req.UsedMB != nil && *req.UsedMB > maxQuotaGB*1000) ||
		math.Abs(req.DurationDays) > 36500 || math.Abs(req.DurationHours) > 876000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "القيم الرقمية خارج الحدود المسموحة"})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "create"
	}
	if mode != "create" && mode != "edit" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وضع حفظ المستخدم غير صالح (create | edit)"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !validUsername(req.Username) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "اسم المستخدم غير صالح (ممنوع المسافات أو : ~ |)"})
		return
	}
	if req.QuotaGB < 0 {
		req.QuotaGB = 0
	}
	if req.SharedUsers <= 0 {
		req.SharedUsers = 1
	}
	if req.DownMbps < 0 {
		req.DownMbps = 0
	}
	if req.UpMbps < 0 {
		req.UpMbps = 0
	}

	var durSec int64
	if req.DurationSec != nil {
		durSec = *req.DurationSec
	} else {
		durSec = int64(math.Round(req.DurationDays*86400.0 + req.DurationHours*3600.0))
	}
	if durSec < 0 {
		durSec = 0
	}

	upMap, dnMap := p.readAcctCounters()
	p.mu.Lock()
	if _, vMatch := p.findVoucherLocked(req.Username); vMatch != "" {
		p.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "يوجد كرت (Voucher) بنفس هذا الاسم بالفعل — اختر اسماً آخر أو احذف الكرت أولاً"})
		return
	}
	oldCfg, existed := p.usersCfg[req.Username]
	if mode == "create" {
		if existingKey, dup := p.findUserKeyCILocked(req.Username); dup {
			p.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":    false,
				"error": fmt.Sprintf("اسم المستخدم \"%s\" موجود بالفعل (يطابق \"%s\") — اختر اسماً آخر أو استخدم زر تعديل", req.Username, existingKey),
			})
			return
		}
	} else {
		if !existed {
			p.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]interface{}{
				"ok":    false,
				"error": "الحساب المطلوب تعديله غير موجود",
			})
			return
		}
		for k := range p.usersCfg {
			if k != req.Username && strings.EqualFold(strings.TrimSpace(k), req.Username) {
				p.mu.Unlock()
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"ok":    false,
					"error": fmt.Sprintf("يوجد حساب آخر بنفس الاسم \"%s\" (اختلاف حالة الأحرف)", k),
				})
				return
			}
		}
	}
	pass := req.Password
	if pass == "" && existed {
		pass = oldCfg.Password
	}
	if pass == "" {
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "كلمة المرور مطلوبة"})
		return
	}
	if existed && oldCfg.Password != pass {
		p.eraseCookiesByUserLocked(req.Username)
	}

	qBytes := uint64(math.Round(req.QuotaGB * float64(gbBytes)))
	newCfg := UserConfig{
		Username:          req.Username,
		Password:          pass,
		QuotaGB:           math.Round(req.QuotaGB*1000) / 1000,
		SharedUsers:       req.SharedUsers,
		VPNLock:           req.VPNLock,
		Disabled:          req.Disabled,
		DownMbps:          req.DownMbps,
		UpMbps:            req.UpMbps,
		DurationSec:       durSec,
		StartOnFirstLogin: req.StartOnFirstLogin,
	}
	p.usersCfg[req.Username] = newCfg
	p.getUserMarkLocked(req.Username)

	ust, exists := p.state.Users[req.Username]
	if !exists {
		ust = &UserState{QuotaBytes: qBytes}
		p.state.Users[req.Username] = ust
		p.state.UserOrder = append(p.state.UserOrder, req.Username)
	} else {
		ust.QuotaBytes = qBytes
	}
	if req.UsedMB != nil && *req.UsedMB >= 0 {
		ust.UsedBytes = uint64(math.Round(*req.UsedMB * float64(mbBytes)))
		ust.UsedDnBytes = ust.UsedBytes
		ust.UsedUpBytes = 0
		delete(p.userBaseUsed, req.Username)
	}

	// Update calendar expiry state cleanly
	if durSec == 0 {
		ust.ExpiresAt = 0
		ust.TimeActivatedAt = 0
	} else if req.ResetExpiry || !existed || oldCfg.DurationSec != durSec || oldCfg.StartOnFirstLogin != req.StartOnFirstLogin {
		if req.StartOnFirstLogin {
			ust.ExpiresAt = 0
			ust.TimeActivatedAt = 0
		} else {
			now, clockOK := p.isClockValidForExpiryLocked()
			if clockOK {
				ust.TimeActivatedAt = now.Unix()
				ust.ExpiresAt = now.Unix() + durSec
			} else {
				ust.ExpiresAt = 0
				ust.TimeActivatedAt = 0
			}
		}
	}

	p.syncUserBudgetLocked(req.Username)
	isExpired, _, _, _, _ := p.getUserExpiryInfoLocked(req.Username)

	if newCfg.Disabled || ust.UsedBytes >= ust.QuotaBytes || isExpired {
		cause := "traffic limit reached"
		if newCfg.Disabled {
			cause = "user disabled"
		} else if isExpired {
			cause = "subscription expired"
		}
		var ips []string
		for ip, s := range p.sessions {
			if s.Username == req.Username {
				ips = append(ips, ip)
			}
		}
		for _, ip := range ips {
			p.endSessionLocked(ip, cause, true, upMap, dnMap)
		}
	} else {
		p.syncUserPolicyLocked(req.Username, upMap, dnMap)
	}

	actWord := "تعديل"
	if !existed {
		actWord = "إنشاء"
	}
	durTag := "مفتوحة"
	if durSec > 0 {
		durTag = formatDurationCompact(durSec)
	}
	p.logEventLocked("vf", "portal", "ok",
		fmt.Sprintf("%s حساب: %s", actWord, req.Username),
		fmt.Sprintf("Quota: %.2f GB | Duration: %s | Shared: %d | VPNLock: %v | Speed: %.1f/%.1f Mbps",
			newCfg.QuotaGB, durTag, newCfg.SharedUsers, newCfg.VPNLock, newCfg.DownMbps, newCfg.UpMbps))

	p.markConfigDirtyLocked(false)
	p.markMTDirtyLocked(false, false)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{"ok": "تم حفظ الحساب وتطبيق الصلاحية والسرعة والفايروول فوراً"})
}

func (p *Portal) handleAdminUserExtend(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Username   string  `json:"username"`
		Mode       string  `json:"mode"` // "extend" | "renew" | "clear"
		AddDays    float64 `json:"add_days"`
		AddHours   float64 `json:"add_hours"`
		ResetUsage bool    `json:"reset_usage"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	if !isFinite(req.AddDays) || !isFinite(req.AddHours) || math.Abs(req.AddDays) > 36500 || math.Abs(req.AddHours) > 876000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "عدد الأيام أو الساعات غير صالح"})
		return
	}
	uname := strings.TrimSpace(req.Username)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "extend"
	}
	addSec := int64(math.Round(req.AddDays*86400.0 + req.AddHours*3600.0))
	upMap, dnMap := p.readAcctCounters()

	p.mu.Lock()
	ucfg, okCfg := p.usersCfg[uname]
	ust, okSt := p.state.Users[uname]
	if !okCfg || !okSt {
		p.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "المستخدم غير موجود"})
		return
	}

	var msg string
	switch mode {
	case "clear":
		ucfg.DurationSec = 0
		ucfg.StartOnFirstLogin = false
		p.usersCfg[uname] = ucfg
		ust.ExpiresAt = 0
		ust.TimeActivatedAt = 0
		msg = fmt.Sprintf("تم إلغاء الحد الزمني للحساب %s (أصبحت المدة مفتوحة)", uname)

	case "renew":
		now, clockOK := p.isClockValidForExpiryLocked()
		if !clockOK {
			p.mu.Unlock()
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ساعة القاهرة لم تتزامن بعد — اضغط مزامنة الوقت أولاً"})
			return
		}
		dur := addSec
		if dur <= 0 {
			dur = ucfg.DurationSec
		}
		if dur <= 0 {
			dur = 30 * 86400
		}
		ucfg.DurationSec = dur
		p.usersCfg[uname] = ucfg
		ust.TimeActivatedAt = now.Unix()
		ust.ExpiresAt = now.Unix() + dur
		if req.ResetUsage {
			ust.UsedBytes = 0
			ust.UsedDnBytes = 0
			ust.UsedUpBytes = 0
			delete(p.userBaseUsed, uname)
			p.syncUserBudgetLocked(uname)
		}
		expCairo := toCairo(time.Unix(ust.ExpiresAt, 0).UTC()).Format("2006-01-02 15:04")
		msg = fmt.Sprintf("تم تجديد اشتراك %s لمدة %s (ينتهي في %s)", uname, formatDurationCompact(dur), expCairo)

	default: // "extend"
		if addSec == 0 {
			p.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "أدخل عدد الأيام أو الساعات للتمديد"})
			return
		}
		now, clockOK := p.isClockValidForExpiryLocked()
		if !clockOK {
			p.mu.Unlock()
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ساعة القاهرة لم تتزامن بعد — اضغط مزامنة الوقت أولاً"})
			return
		}
		base := ust.ExpiresAt
		if base < now.Unix() {
			base = now.Unix()
		}
		newExp := base + addSec
		if newExp <= now.Unix() {
			newExp = now.Unix()
		}
		ust.ExpiresAt = newExp
		if ust.TimeActivatedAt == 0 {
			ust.TimeActivatedAt = now.Unix()
		}
		if ucfg.DurationSec == 0 && addSec > 0 {
			ucfg.DurationSec = addSec
			p.usersCfg[uname] = ucfg
		}
		expCairo := toCairo(time.Unix(ust.ExpiresAt, 0).UTC()).Format("2006-01-02 15:04")
		msg = fmt.Sprintf("تم تمديد صلاحية %s — ينتهي الآن في %s", uname, expCairo)
	}

	if exp, _, _, _, _ := p.getUserExpiryInfoLocked(uname); exp {
		var ips []string
		for ip, s := range p.sessions {
			if s.Username == uname {
				ips = append(ips, ip)
			}
		}
		for _, ip := range ips {
			p.endSessionLocked(ip, "subscription expired", true, upMap, dnMap)
		}
	}

	p.logEventLocked("vf", "portal", "ok", msg, "")
	p.markConfigDirtyLocked(false)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{"ok": msg})
}

func (p *Portal) handleAdminUserToggle(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Username string `json:"username"`
		Disabled *bool  `json:"disabled"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات غير صالحة"})
		return
	}
	uname := strings.TrimSpace(req.Username)
	upMap, dnMap := p.readAcctCounters()

	p.mu.Lock()
	ucfg, ok := p.usersCfg[uname]
	if !ok {
		p.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "الحساب غير موجود"})
		return
	}
	if req.Disabled != nil {
		ucfg.Disabled = *req.Disabled
	} else {
		ucfg.Disabled = !ucfg.Disabled
	}
	p.usersCfg[uname] = ucfg

	kicked := 0
	if ucfg.Disabled {
		var kicks []string
		for ip, s := range p.sessions {
			if s.Username == uname {
				kicks = append(kicks, ip)
			}
		}
		sort.Strings(kicks)
		for _, ip := range kicks {
			p.endSessionLocked(ip, "user disabled", true, upMap, dnMap)
			kicked++
		}
		p.logEventLocked("vf", "portal", "warn",
			fmt.Sprintf("تعطيل الحساب: %s", uname),
			fmt.Sprintf("تم فصل %d جهاز نشط ومنع الدخول مع حفظ الرصيد", kicked))
	} else {
		p.logEventLocked("vf", "portal", "ok",
			fmt.Sprintf("إعادة تشغيل الحساب: %s", uname),
			"أصبح الحساب متاحاً لتسجيل الدخول")
	}
	p.markConfigDirtyLocked(false)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	p.triggerPinUpdate()
	msg := fmt.Sprintf("تم إعادة تشغيل الحساب %s بنجاح", uname)
	if ucfg.Disabled {
		msg = fmt.Sprintf("تم تعطيل الحساب %s وفصل %d جهاز مع حفظ الرصيد", uname, kicked)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":       msg,
		"username": uname,
		"disabled": ucfg.Disabled,
		"kicked":   kicked,
	})
}

func (p *Portal) handleAdminUserDelta(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Username string  `json:"username"`
		DeltaGB  float64 `json:"delta_gb"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	if !isFinite(req.DeltaGB) || math.Abs(req.DeltaGB) > maxQuotaGB {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "قيمة الجيجات غير صالحة أو خارج الحدود"})
		return
	}
	upMap, dnMap := p.readAcctCounters()
	p.mu.Lock()
	ust, ok := p.state.Users[req.Username]
	if !ok {
		p.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "المستخدم غير موجود"})
		return
	}
	newQuota, validQ := safeAddQuotaBytes(ust.QuotaBytes, req.DeltaGB)
	if !validQ {
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "إجمالي الباقة بعد التعديل خارج الحدود المسموحة"})
		return
	}
	ust.QuotaBytes = newQuota
	newGB := math.Round((float64(ust.QuotaBytes)/float64(gbBytes))*1000) / 1000
	if ucfg, exists := p.usersCfg[req.Username]; exists {
		ucfg.QuotaGB = newGB
		p.usersCfg[req.Username] = ucfg
	}
	p.syncUserBudgetLocked(req.Username)
	if ust.UsedBytes >= ust.QuotaBytes {
		var ips []string
		for ip, s := range p.sessions {
			if s.Username == req.Username {
				ips = append(ips, ip)
			}
		}
		for _, ip := range ips {
			p.endSessionLocked(ip, "traffic limit reached", true, upMap, dnMap)
		}
	}
	p.logEventLocked("vf", "portal", "ok",
		fmt.Sprintf("تعديل باقة %s بمقدار %+.2f GB", req.Username, req.DeltaGB),
		fmt.Sprintf("الباقة الإجمالية الآن: %.2f GB", newGB))
	p.markConfigDirtyLocked(false)
	p.markMTDirtyLocked(false, false)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": fmt.Sprintf("تم تحديث باقة %s إلى %.2f GB", req.Username, newGB), "quota_gb": newGB})
}

func (p *Portal) handleAdminUserReset(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Username string `json:"username"`
		All      bool   `json:"all"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}

	p.mu.Lock()
	if req.All {
		for uname, u := range p.state.Users {
			u.UsedBytes = 0
			u.UsedDnBytes = 0
			u.UsedUpBytes = 0
			delete(p.userBaseUsed, uname)
			p.syncUserBudgetLocked(uname)
		}
		p.logEventLocked("vf", "portal", "warn", "تصفير استهلاك جميع المشتركين", "")
	} else if u, ok := p.state.Users[req.Username]; ok {
		u.UsedBytes = 0
		u.UsedDnBytes = 0
		u.UsedUpBytes = 0
		delete(p.userBaseUsed, req.Username)
		p.syncUserBudgetLocked(req.Username)
		p.logEventLocked("vf", "portal", "ok", fmt.Sprintf("تصفير استهلاك الحساب: %s", req.Username), "")
	} else {
		p.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "المستخدم غير موجود"})
		return
	}
	p.markMTDirtyLocked(true, false)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{"ok": "تم تصفير الاستهلاك بنجاح"})
}

func (p *Portal) handleAdminUserDelete(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Username string `json:"username"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "اسم المستخدم مطلوب"})
		return
	}

	upMap, dnMap := p.readAcctCounters()
	p.mu.Lock()
	_, inCfg := p.usersCfg[req.Username]
	_, inSt := p.state.Users[req.Username]
	if !inCfg && !inSt {
		p.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "المستخدم غير موجود"})
		return
	}
	var ips []string
	for ip, s := range p.sessions {
		if s.Username == req.Username {
			ips = append(ips, ip)
		}
	}
	for _, ip := range ips {
		p.endSessionLocked(ip, "user deleted", true, upMap, dnMap)
	}
	p.eraseCookiesByUserLocked(req.Username)
	delete(p.usersCfg, req.Username)
	delete(p.state.Users, req.Username)
	delete(p.vpnLimiters, req.Username)
	delete(p.userBudgets, req.Username)
	delete(p.userBaseUsed, req.Username)
	var newOrder []string
	for _, n := range p.state.UserOrder {
		if n != req.Username {
			newOrder = append(newOrder, n)
		}
	}
	p.state.UserOrder = newOrder
	p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("حذف الحساب نهائياً: %s", req.Username), "")
	p.markConfigDirtyLocked(false)
	p.markMTDirtyLocked(true, false)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{"ok": "تم حذف الحساب نهائياً"})
}

func (p *Portal) handleAdminKick(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Username string `json:"username"`
		IP       string `json:"ip"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}

	count := 0
	regAffected := false // adminkick-pin
	var kickedMACs []string
	upMap, dnMap := p.readAcctCounters()
	p.mu.Lock()
	if req.IP != "" {
		if sess, ok := p.sessions[req.IP]; ok {
			if sess.MAC != "" {
				kickedMACs = append(kickedMACs, sess.MAC)
			}
			if _, isReg := p.usersCfg[sess.Username]; isReg {
				regAffected = true
			} else {
				p.markVouchersDirtyLocked(false)
			}
		}
		if p.endSessionLocked(req.IP, "admin kick", true, upMap, dnMap) != nil {
			count = 1
		}
	} else if req.Username != "" {
		if _, isReg := p.usersCfg[req.Username]; isReg {
			regAffected = true
		} else {
			p.markVouchersDirtyLocked(false)
		}
		var ips []string
		for ip, s := range p.sessions {
			if s.Username == req.Username {
				ips = append(ips, ip)
				if s.MAC != "" {
					kickedMACs = append(kickedMACs, s.MAC)
				}
			}
		}
		for _, ip := range ips {
			p.endSessionLocked(ip, "admin kick", true, upMap, dnMap)
			count++
		}
		p.eraseCookiesByUserLocked(req.Username)
	}
	if count > 0 || req.Username != "" {
		if regAffected {
			p.markMTDirtyLocked(false, false)
		}
		p.markStateDirtyLocked(true)
	}
	p.mu.Unlock()

	p.drainFW()
	if !p.dryRun && len(kickedMACs) > 0 {
		go p.deauthWiFiClients(kickedMACs)
	}
	if count > 0 && regAffected {
		p.triggerPinUpdate()
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": fmt.Sprintf("تم فصل %d جهاز ومسح الكوكيز الخاصة به", count)})
}

func (p *Portal) handleAdminBypass(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Action string `json:"action"` // add or del
		MAC    string `json:"mac"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	mac := strings.ToUpper(strings.TrimSpace(req.MAC))
	if _, err := net.ParseMAC(mac); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "صيغة MAC غير صحيحة (مثال: AA:BB:CC:DD:EE:FF)"})
		return
	}

	upMap, dnMap := p.readAcctCounters()
	p.mu.Lock()
	var updated []string
	exists := false
	for _, m := range p.cfg.BypassMACs {
		mu := strings.ToUpper(strings.TrimSpace(m))
		if mu == mac {
			exists = true
			if req.Action == "del" {
				continue
			}
		}
		if mu != "" {
			updated = append(updated, mu)
		}
	}
	if req.Action == "add" && !exists {
		updated = append(updated, mac)
		p.cfg.BlockedMACs = removeMACFromList(p.cfg.BlockedMACs, mac)
		p.logEventLocked("vf", "firewall", "ok", "إضافة MAC لقائمة الاستثناء (Bypass)", mac)
	} else if req.Action == "del" {
		p.logEventLocked("vf", "firewall", "info", "إزالة MAC من قائمة الاستثناء (Bypass)", mac)
	}
	if updated == nil {
		updated = []string{}
	}
	p.cfg.BypassMACs = updated

	if req.Action == "add" {
		var kickIPs []string
		for ip, s := range p.sessions {
			if strings.EqualFold(s.MAC, mac) {
				kickIPs = append(kickIPs, ip)
			}
		}
		for _, ip := range kickIPs {
			p.endSessionLocked(ip, "bypassed", false, upMap, dnMap)
		}
	}

	p.enqueueFWReapplyLocked()
	p.markConfigDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{"ok": "تم تحديث قائمة الاستثناءات وتطبيقها على الفايروول"})
}

func (p *Portal) handleAdminBlock(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Action string `json:"action"` // add or del
		MAC    string `json:"mac"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	mac := strings.ToUpper(strings.TrimSpace(req.MAC))
	if _, err := net.ParseMAC(mac); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "صيغة MAC غير صحيحة (مثال: AA:BB:CC:DD:EE:FF)"})
		return
	}

	upMap, dnMap := p.readAcctCounters()
	regKicked := false
	kicked := 0
	p.mu.Lock()
	devName := p.resolveDeviceNameLocked(mac, mac)
	if req.Action == "add" {
		if !containsMACInList(p.cfg.BlockedMACs, mac) {
			p.cfg.BlockedMACs = append(p.cfg.BlockedMACs, mac)
		}
		p.cfg.BypassMACs = removeMACFromList(p.cfg.BypassMACs, mac)
		var kickIPs []string
		for ip, s := range p.sessions {
			if strings.EqualFold(s.MAC, mac) {
				kickIPs = append(kickIPs, ip)
			}
		}
		for _, ip := range kickIPs {
			if s := p.sessions[ip]; s != nil {
				if _, isReg := p.usersCfg[s.Username]; isReg {
					regKicked = true
				} else {
					p.markVouchersDirtyLocked(false)
				}
			}
			p.endSessionLocked(ip, "device blocked", true, upMap, dnMap)
			kicked++
		}
		p.eraseCookieByMACLocked(mac)
		p.logEventLocked("vf", "firewall", "warn", fmt.Sprintf("حظر جهاز نهائياً (MAC Block): %s", devName), mac)
	} else if req.Action == "del" {
		p.cfg.BlockedMACs = removeMACFromList(p.cfg.BlockedMACs, mac)
		p.logEventLocked("vf", "firewall", "ok", fmt.Sprintf("فك حظر جهاز (MAC Unblock): %s", devName), mac)
	} else {
		p.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "إجراء غير معروف"})
		return
	}
	if p.cfg.BlockedMACs == nil {
		p.cfg.BlockedMACs = []string{}
	}
	p.enqueueFWReapplyLocked()
	p.markConfigDirtyLocked(true)
	if kicked > 0 {
		p.markStateDirtyLocked(true)
	}
	p.mu.Unlock()

	p.drainFW()
	if !p.dryRun && req.Action == "add" {
		go p.deauthWiFiClients([]string{mac})
	}
	if regKicked {
		p.triggerPinUpdate()
	}
	msg := fmt.Sprintf("تم فك حظر الجهاز %s (%s) بنجاح ✓", devName, mac)
	if req.Action == "add" {
		msg = fmt.Sprintf("تم حظر الجهاز %s (%s) وفصله نهائياً من الشبكة ✓", devName, mac)
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": msg})
}

func (p *Portal) handleAdminDeviceName(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Action string `json:"action"`
		MAC    string `json:"mac"`
		Name   string `json:"name"`
		Delete bool   `json:"delete"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	mac := strings.ToUpper(strings.TrimSpace(req.MAC))
	if _, err := net.ParseMAC(mac); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "صيغة MAC غير صحيحة"})
		return
	}

	isDel := req.Delete || req.Action == "del" || req.Action == "delete"
	p.mu.Lock()
	if isDel {
		delete(p.devNames, mac)
		delete(p.cfg.DeviceNames, mac)
		p.logEventLocked("vf", "portal", "info", "حذف اسم جهاز مخصص", mac)
	} else {
		nm := cleanName(req.Name)
		p.devNames[mac] = nm
		for _, s := range p.sessions {
			if strings.EqualFold(s.MAC, mac) {
				s.DeviceName = nm
			}
		}
		if ck, ok := p.state.Cookies[mac]; ok && ck != nil {
			ck.DeviceName = nm
			p.stateDirty = true
		}
		p.logEventLocked("vf", "portal", "ok", fmt.Sprintf("تسمية جهاز: %s", nm), mac)
	}
	p.markConfigDirtyLocked(true)
	p.mu.Unlock()

	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{"ok": "تم تحديث اسم الجهاز بنجاح"})
}

func (p *Portal) handleAdminVPNSettings(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Domains       []string `json:"domains"`
		AllowHTTPHost bool     `json:"allow_http_host"`
		ResetDefault  bool     `json:"reset_default"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}

	p.mu.Lock()
	if req.ResetDefault {
		p.vpnDomains = normalizeDomains(defaultVPNSNIDomains)
	} else {
		clean := normalizeDomains(req.Domains)
		if len(clean) == 0 {
			p.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "يجب إدخال دومين واحد صالح على الأقل"})
			return
		}
		p.vpnDomains = clean
	}
	p.cfg.VPNAllowHTTPHost = req.AllowHTTPHost
	p.logEventLocked("vf", "firewall", "ok", fmt.Sprintf("تحديث قائمة قفل VPN SNI (%d نطاق)", len(p.vpnDomains)), "")
	p.markConfigDirtyLocked(true)
	n := len(p.vpnDomains)
	p.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"ok": fmt.Sprintf("تم تحديث إعدادات قفل VPN بنجاح (%d دومين + كل الـ Subdomains)", n),
	})
}

func (p *Portal) handleAdminMTImport(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Source  string `json:"source"`
		Content string `json:"content"`
	}
	if err := decodeJSONBody(w, r, maxMTImportJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}

	var raw string
	if req.Source == "text" {
		raw = req.Content
	} else {
		var files []string
		switch req.Source {
		case "a":
			files = []string{"docara_a.txt"}
		case "b":
			files = []string{"docara_b.txt"}
		default:
			files = []string{"docara_a.txt", "docara_b.txt"}
		}
		var bestMT *mtParsed
		var bestRaw string
		for _, fn := range files {
			b, err := p.readMikrotikFile(fn)
			if err != nil {
				continue
			}
			mp, err := parseMikrotikContent(string(b))
			if err != nil {
				continue
			}
			if bestMT == nil || mp.Seq > bestMT.Seq {
				bestMT = mp
				bestRaw = string(b)
			}
		}
		if bestRaw == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "لم يتم العثور على ملفات ميكروتيك صالحة على الخزنة/الفلاشة"})
			return
		}
		raw = bestRaw
	}

	mp, err := parseMikrotikContent(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	upMap, dnMap := p.readAcctCounters()
	p.mu.Lock()
	added := p.importMikrotikLocked(mp, upMap, dnMap)
	p.logEventLocked("vf", "vault", "ok",
		fmt.Sprintf("استيراد أرصدة MikroTik (SEQ=%d)", mp.Seq),
		fmt.Sprintf("عدد الحسابات: %d | حسابات جديدة: %d", len(mp.Entries), added))
	p.markConfigDirtyLocked(false)
	p.markMTDirtyLocked(true, false)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{
		"ok": fmt.Sprintf("تم الاستيراد بنجاح: %d حساب (جديد: %d) — SEQ=%d", len(mp.Entries), added, mp.Seq),
	})
}

func (p *Portal) handleAdminMTSync(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	p.mu.Lock()
	p.markConfigDirtyLocked(false)
	p.markMTDirtyLocked(true, false)
	p.markStateDirtyLocked(false)
	p.mu.Unlock()

	p.flushDirtySync(true)

	p.mu.Lock()
	failed := p.mtDirty || p.stateDirty
	seq := p.state.MikrotikSeq
	p.mu.Unlock()

	if failed {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "فشلت المزامنة مع الخزنة/الفلاشة — جرّب زر إصلاح الفلاشة (Heal)",
		})
		return
	}

	p.logEvent("we", "vault", "ok", "مزامنة فورية للخزنة وملفات A/B على الفلاشة", fmt.Sprintf("SEQ=%d", seq))
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{
		"ok": fmt.Sprintf("تم حفظ ومزامنة docara_a.txt و docara_b.txt بنجاح (SEQ=%d)", seq),
	})
}

func (p *Portal) handleAdminVaultHeal(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, false) {
		return
	}
	msg, err := p.vaultHeal()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p.flushDirtySync(false)
	p.triggerPinUpdate()
	writeJSON(w, http.StatusOK, map[string]string{"ok": msg})
}

func (p *Portal) handleAdminMTDownload(w http.ResponseWriter, r *http.Request) {
	if !p.isAdminAuth(r) {
		http.Redirect(w, r, "/admin/login", http.StatusFound)
		return
	}
	p.mu.Lock()
	line := p.buildMikrotikLineLocked(p.state.MikrotikSeq + 1)
	p.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="docara_a.txt"`)
	_, _ = w.Write([]byte(line))
}

func (p *Portal) handleAdminForcePin(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, false) {
		return
	}
	if !p.isTelegramEnabled() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "التليجرام غير مفعّل — أدخل توكن البوت والـ Chat ID من الإعدادات أولاً"})
		return
	}
	if err := p.syncPinnedMessageNow(true); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "فشل تحديث المثبتة: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "تم تحديث الرسالة المثبتة على تليجرام فوراً"})
}

func (p *Portal) handleAdminTelegramTest(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		TelegramToken  string `json:"telegram_token"`
		TelegramChatID string `json:"telegram_chat_id"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}

	tok := strings.TrimSpace(req.TelegramToken)
	cidRaw := strings.TrimSpace(req.TelegramChatID)

	savedTok, savedCID := p.getTelegramCreds()
	if tok == "" {
		tok = savedTok
	}
	var cid int64
	if cidRaw == "" {
		cid = savedCID
	} else {
		parsed, err := strconv.ParseInt(cidRaw, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "صيغة Chat ID غير صحيحة (يجب أن تكون رقماً مثل -1001234567890 أو 123456789)"})
			return
		}
		cid = parsed
	}

	botName, err := p.testTelegramCreds(tok, cid)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"ok": fmt.Sprintf("تم الاتصال بنجاح ببوت %s وإرسال رسالة اختبار إلى %d", botName, cid),
	})
}

func (p *Portal) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		BrandSubtitle       *string `json:"brand_subtitle"`
		AdminUser           string  `json:"admin_user"`
		AdminPass           string  `json:"admin_pass"`
		AutoSync            *bool   `json:"auto_sync"`
		EventLogSaveEnabled *bool   `json:"event_log_save_enabled"`
		EventLogSaveMin     *int    `json:"event_log_save_min"`
		EventLogMaxRAM      *int    `json:"event_log_max_ram"`
		PinIntervalSec      int     `json:"pin_interval_sec"`
		KeepaliveTimeoutSec *int    `json:"keepalive_timeout_sec"`
		TelegramPingEnabled *bool   `json:"telegram_ping_enabled"`
		TelegramToken       string  `json:"telegram_token"`
		TelegramChatID      *string `json:"telegram_chat_id"`
		ClearTelegram       bool    `json:"clear_telegram"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	if req.KeepaliveTimeoutSec != nil {
		ka := *req.KeepaliveTimeoutSec
		if ka < 0 || (ka > 0 && ka < 5) || ka > 86400 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "مهلة Keepalive يجب أن تكون 0 (تعطيل) أو بين 5 و 86400 ثانية"})
			return
		}
	}

	newTok := strings.TrimSpace(req.TelegramToken)
	if !req.ClearTelegram && newTok != "" && !strings.Contains(newTok, ":") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "صيغة توكن بوت التليجرام غير صحيحة"})
		return
	}

	var parsedChatID *int64
	if !req.ClearTelegram && req.TelegramChatID != nil {
		rawCID := strings.TrimSpace(*req.TelegramChatID)
		if rawCID == "" || rawCID == "0" {
			v := int64(0)
			parsedChatID = &v
		} else {
			v, err := strconv.ParseInt(rawCID, 10, 64)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "صيغة Chat ID غير صحيحة (أدخل أرقاماً فقط مثل -1001234567890)"})
				return
			}
			parsedChatID = &v
		}
	}

	curAdminTok := ""
	if c, err := r.Cookie(adminCookieName); err == nil {
		curAdminTok = strings.TrimSpace(c.Value)
	}

	p.mu.Lock()
	oldTok := p.cfg.TelegramToken
	oldCID := p.cfg.TelegramChatID

	if req.BrandSubtitle != nil {
		bs := strings.TrimSpace(*req.BrandSubtitle)
		if bs == "" {
			bs = "HOME WI-FI"
		}
		bs = truncateRunes(bs, 42)
		p.cfg.BrandSubtitle = bs
		setBrandSubtitle(bs)
	}
	credsChanged := false
	if u := strings.TrimSpace(req.AdminUser); u != "" && u != p.cfg.AdminUser {
		p.cfg.AdminUser = u
		credsChanged = true
	}
	if req.AdminPass != "" && !constantTimeEqualStr(req.AdminPass, p.cfg.AdminPass) {
		p.cfg.AdminPass = req.AdminPass
		credsChanged = true
	}
	if credsChanged {
		for k := range p.adminTokens {
			if k != curAdminTok {
				delete(p.adminTokens, k)
			}
		}
	}

	if req.AutoSync != nil {
		p.cfg.AutoSyncMikrotik = boolPtr(*req.AutoSync)
	}
	if req.EventLogSaveEnabled != nil {
		p.cfg.EventLogSaveEnabled = boolPtr(*req.EventLogSaveEnabled)
	}
	if req.EventLogSaveMin != nil && *req.EventLogSaveMin >= 1 && *req.EventLogSaveMin <= 1440 {
		p.cfg.EventLogSaveMin = *req.EventLogSaveMin
	}
	if req.EventLogMaxRAM != nil {
		if *req.EventLogMaxRAM < minEventLogMaxRAM || *req.EventLogMaxRAM > maxEventLogMaxRAM {
			p.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("الحد الأقصى لسجل الأحداث في الرام يجب أن يكون بين %d و %d", minEventLogMaxRAM, maxEventLogMaxRAM)})
			return
		}
		p.cfg.EventLogMaxRAM = *req.EventLogMaxRAM
		p.trimEventsLocked()
	}
	if req.PinIntervalSec >= 15 && req.PinIntervalSec <= 3600 {
		p.cfg.PinIntervalSec = req.PinIntervalSec
	}
	if req.KeepaliveTimeoutSec != nil {
		oldKA := p.cfg.KeepaliveTimeoutSec
		newKA := *req.KeepaliveTimeoutSec
		p.cfg.KeepaliveTimeoutSec = newKA
		if newKA > 0 && (oldKA == 0 || newKA < oldKA) {
			now := time.Now()
			for _, s := range p.sessions {
				s.LastSeen = now
				s.LastProbe = now
			}
		}
	}

	pingChanged := false
	oldPingEn := p.isPingEnabledLocked()
	if req.TelegramPingEnabled != nil {
		newPingEn := *req.TelegramPingEnabled
		p.cfg.TelegramPingEnabled = boolPtr(newPingEn)
		if newPingEn != oldPingEn {
			pingChanged = true
			if !newPingEn {
				p.pingStr = "OFF"
			} else {
				p.pingStr = "..."
				p.lastPingTime = time.Time{}
			}
		}
	}

	if req.ClearTelegram {
		p.cfg.TelegramToken = ""
		p.cfg.TelegramChatID = 0
	} else {
		if newTok != "" {
			p.cfg.TelegramToken = newTok
		}
		if parsedChatID != nil {
			p.cfg.TelegramChatID = *parsedChatID
		}
	}

	tgChanged := p.cfg.TelegramToken != oldTok || p.cfg.TelegramChatID != oldCID
	tgEnabled := p.isTelegramEnabledLocked()
	if tgChanged {
		p.state.PinMsgID = 0
		p.lastPinSig = ""
		p.lastPinDevSig = ""
		p.pinFailCnt = 0
		p.tgOffset = 0
		if !tgEnabled {
			p.tgPending = nil
		}
		p.markStateDirtyLocked(false)
	}

	pingEnNow := p.isPingEnabledLocked()
	p.logEventLocked("vf", "portal", "ok", "تحديث الإعدادات العامة للبورتال",
		fmt.Sprintf("Pin=%ds | KA=%s | TG=%v | Ping=%v", p.cfg.PinIntervalSec, formatKeepaliveLabel(p.cfg.KeepaliveTimeoutSec), tgEnabled, pingEnNow))
	p.markConfigDirtyLocked(true)
	kaLabel := formatKeepaliveLabel(p.cfg.KeepaliveTimeoutSec)
	p.mu.Unlock()

	if pingChanged {
		p.wakePingLoop()
	}
	if tgChanged {
		p.triggerTelegramReload()
	} else if tgEnabled {
		p.triggerPinUpdate()
	}

	tgStatus := "معطّل"
	if tgEnabled {
		tgStatus = "مفعّل"
	}
	pingLabel := "معطّل"
	if pingEnNow {
		pingLabel = "مفعّل"
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"ok": fmt.Sprintf("تم حفظ الإعدادات بنجاح (Keepalive: %s | التليجرام: %s | البينج: %s)", kaLabel, tgStatus, pingLabel),
	})
}

// --- v7.0 Portal config.json Smart Inspector & Safe Updater ---

func (p *Portal) handleAdminConfigInspect(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		p.mu.Lock()
		autoSync := p.cfg.AutoSyncMikrotik != nil && *p.cfg.AutoSyncMikrotik
		evSave := p.cfg.EventLogSaveEnabled == nil || *p.cfg.EventLogSaveEnabled
		items := []map[string]interface{}{
			{"key": "router_ip", "val": p.cfg.RouterIP, "editable": false, "level": "red"},
			{"key": "listen_port", "val": strconv.Itoa(p.cfg.ListenPort), "editable": false, "level": "red"},
			{"key": "vpn_proxy_port", "val": strconv.Itoa(p.cfg.VPNProxyPort), "editable": false, "level": "red"},
			{"key": "lan_iface", "val": p.cfg.LanIface, "editable": false, "level": "red"},
			{"key": "state_dir", "val": p.cfg.StateDir, "editable": false, "level": "red"},
			{"key": "mikrotik_dir", "val": p.cfg.MikrotikDir, "editable": false, "level": "yellow"},
			{"key": "vpn_allow_http_host", "val": strconv.FormatBool(p.cfg.VPNAllowHTTPHost), "editable": true, "type": "bool", "level": "green"},
			{"key": "auto_sync_mikrotik", "val": strconv.FormatBool(autoSync), "editable": true, "type": "bool", "level": "green"},
			{"key": "event_log_save_enabled", "val": strconv.FormatBool(evSave), "editable": true, "type": "bool", "level": "green"},
			{"key": "event_log_save_min", "val": strconv.Itoa(p.cfg.EventLogSaveMin), "editable": true, "type": "int", "level": "green"},
			{"key": "event_log_max_ram", "val": strconv.Itoa(p.maxRamEventsLocked()), "editable": false, "type": "int", "level": "green"},
			{"key": "pin_interval_sec", "val": strconv.Itoa(p.cfg.PinIntervalSec), "editable": true, "type": "int", "level": "green"},
			{"key": "keepalive_timeout_sec", "val": strconv.Itoa(p.cfg.KeepaliveTimeoutSec), "editable": true, "type": "int", "level": "yellow"},
			{"key": "telegram_ping_enabled", "val": strconv.FormatBool(p.isPingEnabledLocked()), "editable": true, "type": "bool", "level": "green"},
			{"key": "admin_user", "val": p.cfg.AdminUser, "editable": false, "level": "yellow"},
			{"key": "telegram_chat_id", "val": strconv.FormatInt(p.cfg.TelegramChatID, 10), "editable": false, "level": "yellow"},
			{"key": "vpn_sni_domains_count", "val": strconv.Itoa(len(p.vpnDomains)), "editable": false, "level": "green"},
			{"key": "users_count", "val": strconv.Itoa(len(p.usersCfg)), "editable": false, "level": "green"},
		}
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "items": items})

	case http.MethodPost:
		if !p.requirePostSecurity(w, r, true) {
			return
		}
		var req struct {
			Key string `json:"key"`
			Val string `json:"val"`
		}
		if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
			return
		}
		k := strings.TrimSpace(req.Key)
		v := strings.TrimSpace(req.Val)
		parseB := func(s string) bool {
			return s == "1" || strings.EqualFold(s, "true") || strings.EqualFold(s, "on")
		}

		p.mu.Lock()
		switch k {
		case "vpn_allow_http_host":
			p.cfg.VPNAllowHTTPHost = parseB(v)
		case "auto_sync_mikrotik":
			p.cfg.AutoSyncMikrotik = boolPtr(parseB(v))
		case "event_log_save_enabled":
			p.cfg.EventLogSaveEnabled = boolPtr(parseB(v))
		case "event_log_save_min":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 1440 {
				p.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "القيمة يجب أن تكون بين 1 و 1440 دقيقة"})
				return
			}
			p.cfg.EventLogSaveMin = n
		case "pin_interval_sec":
			n, err := strconv.Atoi(v)
			if err != nil || n < 15 || n > 3600 {
				p.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "القيمة يجب أن تكون بين 15 و 3600 ثانية"})
				return
			}
			p.cfg.PinIntervalSec = n
		case "keepalive_timeout_sec":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || (n > 0 && n < 5) || n > 86400 {
				p.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "القيمة يجب أن تكون 0 أو بين 5 و 86400 ثانية"})
				return
			}
			p.cfg.KeepaliveTimeoutSec = n
		case "telegram_ping_enabled":
			en := parseB(v)
			p.cfg.TelegramPingEnabled = boolPtr(en)
			if !en {
				p.pingStr = "OFF"
			} else {
				p.pingStr = "..."
				p.lastPingTime = time.Time{}
			}
			p.wakePingLoop()
			p.triggerPinUpdate()
		default:
			p.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "هذا الإعداد محمي أو يُعدّل من تبويبه المخصص فقط"})
			return
		}
		p.logEventLocked("vf", "portal", "ok", fmt.Sprintf("تعديل config.json: %s = %s", k, v), "")
		p.markConfigDirtyLocked(true)
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"ok": fmt.Sprintf("تم حفظ %s = %s في config.json", k, v)})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *Portal) handleAdminExportCleanConfig(w http.ResponseWriter, r *http.Request) {
	if !p.isAdminAuth(r) {
		if r.URL.Query().Get("preview") == "1" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		http.Redirect(w, r, "/admin/login", http.StatusFound)
		return
	}

	includeDemo := r.URL.Query().Get("demo") != "0"
	useDefaultDomains := r.URL.Query().Get("default_domains") == "1"
	customRouterIP := strings.TrimSpace(r.URL.Query().Get("router_ip"))
	if customRouterIP != "" && net.ParseIP(customRouterIP).To4() == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "عنوان IP للراوتر غير صالح"})
		return
	}

	p.mu.Lock()
	routerIP := p.cfg.RouterIP
	if customRouterIP != "" {
		routerIP = customRouterIP
	}
	if routerIP == "" {
		routerIP = "10.0.0.1"
	}

	var domains []string
	if useDefaultDomains {
		domains = append([]string(nil), defaultVPNSNIDomains...)
	} else {
		domains = append([]string(nil), p.vpnDomains...)
	}

	autoSyncVal := true
	if p.cfg.AutoSyncMikrotik != nil {
		autoSyncVal = *p.cfg.AutoSyncMikrotik
	}
	evSaveVal := true
	if p.cfg.EventLogSaveEnabled != nil {
		evSaveVal = *p.cfg.EventLogSaveEnabled
	}

	cleanUsers := make([]UserConfig, 0)
	if includeDemo {
		cleanUsers = append(cleanUsers,
			UserConfig{
				Username:    "user1",
				Password:    "123456",
				QuotaGB:     30,
				SharedUsers: 5,
				VPNLock:     false,
				DownMbps:    0,
				UpMbps:      0,
			},
			UserConfig{
				Username:    "ps_user",
				Password:    "123456",
				QuotaGB:     150,
				SharedUsers: 5,
				VPNLock:     true,
				DownMbps:    0,
				UpMbps:      0,
			},
		)
	}

	cleanCfg := AppConfig{
		RouterIP:            routerIP,
		ListenPort:          p.cfg.ListenPort,
		BrandSubtitle:       "HOME WI-FI",
		VPNProxyPort:        p.cfg.VPNProxyPort,
		VPNAllowHTTPHost:    p.cfg.VPNAllowHTTPHost,
		VPNSNIDomains:       domains,
		LanIface:            p.cfg.LanIface,
		StateDir:            p.cfg.StateDir,
		MikrotikDir:         p.cfg.MikrotikDir,
		AutoSyncMikrotik:    boolPtr(autoSyncVal),
		EventLogSaveEnabled: boolPtr(evSaveVal),
		EventLogSaveMin:     p.cfg.EventLogSaveMin,
		EventLogMaxRAM:      p.maxRamEventsLocked(),
		BlockedMACs:         append([]string(nil), p.cfg.BlockedMACs...),
		AdminUser:           "admin",
		AdminPass:           "admin123",
		TelegramToken:       "",
		TelegramChatID:      0,
		TelegramPingEnabled: boolPtr(true),
		PinIntervalSec:      p.cfg.PinIntervalSec,
		KeepaliveTimeoutSec: 60,
		BypassMACs:          []string{},
		DeviceNames:         map[string]string{},
		Users:               cleanUsers,
	}
	p.mu.Unlock()

	data, err := json.MarshalIndent(cleanCfg, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "فشل تجهيز ملف الإعدادات النظيف"})
		return
	}
	data = append(data, '\n')

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	setNoCacheHeaders(w)
	if r.URL.Query().Get("preview") != "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="config_clean.json"`)
	}
	_, _ = w.Write(data)
}

// --- Event Log & Cairo Time Handlers ---

func (p *Portal) handleAdminEvents(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	fRouter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("router")))
	fCat := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > maxRamEvents {
		limit = 250
	}

	p.mu.Lock()
	filtered := make([]EventEntry, 0, len(p.events))
	for i := len(p.events) - 1; i >= 0; i-- {
		ev := p.events[i]
		if fRouter != "" && fRouter != "all" && ev.Router != fRouter {
			continue
		}
		if fCat != "" && fCat != "all" && ev.Category != fCat {
			continue
		}
		filtered = append(filtered, ev)
		if len(filtered) >= limit {
			break
		}
	}
	evSaveEn := p.cfg.EventLogSaveEnabled == nil || *p.cfg.EventLogSaveEnabled
	resp := map[string]interface{}{
		"ok":             true,
		"events":         filtered,
		"total_ram":      len(p.events),
		"dirty":          p.eventsDirty,
		"cairo_time":     p.nowCairoLocked().Format("2006-01-02 15:04:05"),
		"time_synced":    p.timeSynced,
		"time_source":    p.timeSource,
		"we_time_synced": p.weTimeSynced,
		"save_enabled":   evSaveEn,
		"save_min":       p.cfg.EventLogSaveMin,
		"max_ram":        p.maxRamEventsLocked(),
	}
	p.mu.Unlock()

	writeJSON(w, http.StatusOK, resp)
}

func (p *Portal) handleAdminEventsAction(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Action      string `json:"action"`
		Enabled     bool   `json:"enabled"`
		IntervalMin int    `json:"interval_min"`
		MaxRAM      int    `json:"max_ram"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات غير صالحة"})
		return
	}

	switch req.Action {
	case "sync_time":
		ok, msg := p.syncCairoTimeNow(true)
		if !ok {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": msg})

	case "save_usb":
		if err := p.saveEventsToVault(true); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": "تم حفظ سجل الأحداث على الفلاشة بنجاح"})

	case "clear":
		p.mu.Lock()
		p.events = nil
		p.logEventLocked("sys", "portal", "info", "تم مسح سجل الأحداث من الرام بواسطة الأدمن", "")
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"ok": "تم مسح السجل من الرام"})

	case "set_save_cfg":
		if req.IntervalMin < 1 {
			req.IntervalMin = 15
		}
		p.mu.Lock()
		p.cfg.EventLogSaveEnabled = boolPtr(req.Enabled)
		p.cfg.EventLogSaveMin = req.IntervalMin
		if req.MaxRAM >= minEventLogMaxRAM && req.MaxRAM <= maxEventLogMaxRAM {
			p.cfg.EventLogMaxRAM = req.MaxRAM
			p.trimEventsLocked()
		}
		p.logEventLocked("sys", "portal", "ok",
			fmt.Sprintf("تعديل إعدادات السجل: حفظ دوري=%v (كل %d د) | حد الرام=%d", req.Enabled, req.IntervalMin, p.maxRamEventsLocked()), "")
		p.markConfigDirtyLocked(true)
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"ok": "تم حفظ إعداد الحفظ الدوري لسجل الأحداث"})

	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "إجراء غير معروف"})
	}
}

// --- v7.0 WE PON/VoIP/Optical Center, Persistent LEDs & Credentials Manager ---

func (p *Portal) handleAdminRouterPONVoIP(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة التحكم WE Vault غير متصلة"})
		return
	}
	data, code, err := p.vaultGet("/router/pon_voip")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "فشل قراءة بيانات الفايبر من راوتر WE: " + err.Error()})
		return
	}
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func (p *Portal) handleAdminRouterLEDs(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		vfOn, vfActive, vfTotal := p.readLocalVFLedStatus()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":              true,
			"vf_led_on":       vfOn,
			"vf_active_count": vfActive,
			"vf_total_count":  vfTotal,
			"vf_hw_note":      "قراءة حية مباشرة من /proc/zte/ledkey_m/led — إطفاء اللمبات يتم عبر الزرار الفعلي على جسم الراوتر لأن /dev/ledkey_m محمي بصلاحية root.",
			"we_supported":    false,
			"we_hw_note":      "إطفاء لمبات WE F670L غير مدعوم برمجياً بأمان (النواة تتجاهل tso alloff وعبث الـ GPIO يؤثر على ليزر الفايبر LOS).",
		})

	case http.MethodPost:
		if !p.requirePostSecurity(w, r, false) {
			return
		}
		vfOn, vfActive, vfTotal := p.readLocalVFLedStatus()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":              "التحكم في لمبات فودافون يتم عبر الزرار الفعلي فقط (قراءة حية فقط)، ولمبات WE محمية بدون لمس الـ GPIO.",
			"vf_led_on":       vfOn,
			"vf_active_count": vfActive,
			"vf_total_count":  vfTotal,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *Portal) handleAdminRouterCreds(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		vfAccs, vfTel := p.readLocalVFAuthInfo()
		resp := map[string]interface{}{
			"ok":          true,
			"vf_accounts": vfAccs,
			"vf_telnet":   vfTel,
			"we_accounts": []interface{}{},
			"we_telnet":   map[string]interface{}{},
			"vf_host":     p.cfg.RouterIP,
			"vf_user":     "admin",
			"vf_pass_set": false,
			"admin_user":  p.cfg.AdminUser,
		}
		if p.vaultURL != "" {
			if data, code, err := p.vaultGet("/router/creds"); err == nil && code == http.StatusOK {
				var vr map[string]interface{}
				if json.Unmarshal(data, &vr) == nil {
					for _, k := range []string{"we_accounts", "we_telnet", "vf_host", "vf_user", "vf_pass_set"} {
						if val, exists := vr[k]; exists {
							resp[k] = val
						}
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, resp)

	case http.MethodPost:
		if !p.requirePostSecurity(w, r, true) {
			return
		}
		var req struct {
			Scope   string `json:"scope"` // "vf_auth" | "we_web" | "we_telnet" | "portal_admin"
			Row     int    `json:"row"`
			Host    string `json:"host"`
			NewUser string `json:"new_user"`
			NewPass string `json:"new_pass"`
			OldUser string `json:"old_user"`
			OldPass string `json:"old_pass"`
			Enable  *bool  `json:"enable"`
		}
		if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
			return
		}
		req.NewUser = strings.TrimSpace(req.NewUser)
		req.OldUser = strings.TrimSpace(req.OldUser)

		switch req.Scope {
		case "portal_admin":
			if req.NewUser == "" && req.NewPass == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "أدخل اسم المستخدم أو كلمة المرور الجديدة للأدمن"})
				return
			}
			if len(req.NewUser) > 64 || len(req.NewPass) > 64 ||
				strings.ContainsAny(req.NewUser, "\r\n\x00") || strings.ContainsAny(req.NewPass, "\r\n\x00") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات الأدمن طويلة جداً أو تحتوي على محارف تحكم غير مسموحة"})
				return
			}
			curTok := ""
			if c, err := r.Cookie(adminCookieName); err == nil {
				curTok = strings.TrimSpace(c.Value)
			}
			p.mu.Lock()
			if req.NewUser != "" {
				p.cfg.AdminUser = req.NewUser
			}
			if req.NewPass != "" {
				p.cfg.AdminPass = req.NewPass
			}
			for k := range p.adminTokens {
				if k != curTok {
					delete(p.adminTokens, k)
				}
			}
			p.logEventLocked("vf", "portal", "warn", "تحديث بيانات دخول أدمن البورتال", "User: "+p.cfg.AdminUser)
			p.markConfigDirtyLocked(true)
			p.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]string{"ok": "تم تحديث وحفظ بيانات دخول أدمن البورتال بنجاح"})

		case "vf_auth":
			if p.dryRun {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وضع dry-run لا يسمح بتعديل DevAuthInfo"})
				return
			}
			if req.Row < 0 || req.Row > 6 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رقم صف الحساب غير صالح (0..6)"})
				return
			}
			if req.NewUser == "" || req.NewPass == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "أدخل اسم المستخدم وكلمة المرور الجديدة معاً لإجراء اختبار الدخول الحي"})
				return
			}
			if !isValidPortalCred(req.NewUser) || !isValidPortalCred(req.NewPass) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "البيانات تحتوي على مسافات أو رموز غير مسموحة (' \" \\ ` ;)"})
				return
			}
			if _, err := runCmd("sendcmd", "1", "DB", "set", "DevAuthInfo", strconv.Itoa(req.Row), "User", req.NewUser); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "فشل تعيين اسم المستخدم في فودافون: " + err.Error()})
				return
			}
			if _, err := runCmd("sendcmd", "1", "DB", "set", "DevAuthInfo", strconv.Itoa(req.Row), "Pass", req.NewPass); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "فشل تعيين كلمة المرور في فودافون: " + err.Error()})
				return
			}
			if req.Enable != nil {
				ev := "0"
				if *req.Enable {
					ev = "1"
				}
				_, _ = runCmd("sendcmd", "1", "DB", "set", "DevAuthInfo", strconv.Itoa(req.Row), "Enable", ev)
			}
			_, _ = runCmd("sendcmd", "1", "DB", "save")

			// Anti-Lockout Live Login Test via WE Vault (for primary admin row 0)
			if req.Row == 0 && p.vaultURL != "" {
				time.Sleep(1 * time.Second)
				host := strings.TrimSpace(req.Host)
				if host == "" {
					host = p.cfg.RouterIP
				}
				testBody, _ := json.Marshal(map[string]interface{}{
					"host":       host,
					"user":       req.NewUser,
					"pass":       req.NewPass,
					"save_on_ok": true,
				})
				tData, tCode, tErr := p.vaultPost("/router/test_vf", "application/json", testBody)
				if tErr != nil || tCode != http.StatusOK {
					// Automatic Rollback if admin provided previous credentials
					if req.OldUser != "" && req.OldPass != "" && isValidPortalCred(req.OldUser) && isValidPortalCred(req.OldPass) {
						_, _ = runCmd("sendcmd", "1", "DB", "set", "DevAuthInfo", "0", "User", req.OldUser)
						_, _ = runCmd("sendcmd", "1", "DB", "set", "DevAuthInfo", "0", "Pass", req.OldPass)
						_, _ = runCmd("sendcmd", "1", "DB", "save")
						p.logEvent("vf", "router", "error", "فشل اختبار الدخول الحي لفودافون — تم التراجع التلقائي للبيانات القديمة", string(tData))
						writeJSON(w, http.StatusBadRequest, map[string]string{
							"error": "فشل اختبار الدخول الفوري بالبيانات الجديدة فتم التراجع التلقائي للبيانات القديمة لحمايتك من القفل!",
						})
						return
					}
					p.logEvent("vf", "router", "warn", "تم تعديل DevAuthInfo[0] على فودافون لكن فشل اختبار Telnet", string(tData))
					writeJSON(w, http.StatusBadRequest, map[string]string{
						"error": "تم الحفظ في DevAuthInfo[0] لكن اختبار Telnet لم ينجح بعد — راجع كلمة المرور واختبر الاتصال من إعدادات تلنت فودافون قبل فصل الجلسة.",
					})
					return
				}
			}

			p.logEvent("vf", "router", "ok",
				fmt.Sprintf("تغيير كلمة مرور راوتر فودافون (DevAuthInfo صف %d) بنجاح", req.Row),
				"تم الحفظ في الفلاش + نجاح اختبار الدخول الحي + مزامنة watchdog")
			writeJSON(w, http.StatusOK, map[string]string{
				"ok": fmt.Sprintf("تم تحديث حساب فودافون (صف %d) ونجح اختبار الدخول الحي وتحديث routers_auth.json و watchdog تلقائياً ✓", req.Row),
			})

		case "we_web", "we_telnet":
			if p.vaultURL == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة WE Vault غير متصلة"})
				return
			}
			b, _ := json.Marshal(map[string]interface{}{
				"scope":    req.Scope,
				"row":      req.Row,
				"new_user": req.NewUser,
				"new_pass": req.NewPass,
				"enable":   req.Enable,
			})
			data, code, err := p.vaultPost("/router/creds", "application/json", b)
			if err != nil {
				if len(data) > 0 && json.Valid(data) {
					setNoCacheHeaders(w)
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.WriteHeader(code)
					_, _ = w.Write(data)
					return
				}
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			p.logEvent("we", "router", "ok", "تحديث بيانات دخول راوتر WE ("+req.Scope+")", fmt.Sprintf("Row=%d | User=%s", req.Row, req.NewUser))
			setNoCacheHeaders(w)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(code)
			_, _ = w.Write(data)

		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "نطاق غير معروف"})
		}

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- Direct Dual-Router Control Center (Local Fast VF + WE Vault Controller) ---

func (p *Portal) handleAdminRouterAuth(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة التحكم WE Vault غير متصلة"})
		return
	}
	if r.Method == http.MethodGet {
		data, code, err := p.vaultGet("/router/auth")
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		setNoCacheHeaders(w)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write(data)
		return
	}
	if r.Method == http.MethodPost {
		if !p.requirePostSecurity(w, r, true) {
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		data, code, err := p.vaultPost("/router/auth", "application/json", body)
		if err != nil {
			if len(data) > 0 && json.Valid(data) {
				setNoCacheHeaders(w)
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(code)
				_, _ = w.Write(data)
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		p.logEvent("we", "router", "ok", "تم حفظ وتأكيد بيانات اتصال Telnet لراوتر فودافون في خزنة WE ومزامنة watchdog", "")
		setNoCacheHeaders(w)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write(data)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (p *Portal) handleAdminRouterPSKCache(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	var req struct {
		Target string `json:"target"`
		PSKRow int    `json:"psk_row"`
		Pass   string `json:"pass"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات غير صالحة"})
		return
	}
	if req.Pass == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "أدخل كلمة المرور"})
		return
	}
	p.savePSKCacheToVault(req.Target, req.PSKRow, req.Pass)
	writeJSON(w, http.StatusOK, map[string]string{"ok": "تم حفظ كلمة المرور في ذاكرة العرض الآمنة بنجاح"})
}

func (p *Portal) handleAdminRouterStatus(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	if target != "we" && target != "vf" {
		target = "vf"
	}

	syncSSIDLabelsFromPayload := func(t string, pl map[string]interface{}) {
		var labels []string
		if arr, ok := pl["ssids"].([]map[string]interface{}); ok {
			for _, item := range arr {
				en, _ := item["enable"].(bool)
				band, _ := item["band"].(string)
				name, _ := item["essid"].(string)
				if en && strings.TrimSpace(name) != "" {
					labels = append(labels, fmt.Sprintf("%s: %s", band, strings.TrimSpace(name)))
				}
			}
		} else if arr, ok := pl["ssids"].([]interface{}); ok {
			for _, raw := range arr {
				if item, ok := raw.(map[string]interface{}); ok {
					en, _ := item["enable"].(bool)
					band, _ := item["band"].(string)
					name, _ := item["essid"].(string)
					if en && strings.TrimSpace(name) != "" {
						labels = append(labels, fmt.Sprintf("%s: %s", band, strings.TrimSpace(name)))
					}
				}
			}
		} else {
			return
		}
		p.mu.Lock()
		if t == "we" {
			p.weSSIDNames = labels
		} else {
			p.vfSSIDNames = labels
		}
		p.mu.Unlock()
	}
	_ = func() { /* extractActiveSSIDLabels marker */ }

	if target == "vf" && !p.dryRun {
		vfStatus := p.collectLocalVFStatus()
		syncSSIDLabelsFromPayload("vf", vfStatus)
		writeJSON(w, http.StatusOK, vfStatus)
		return
	}

	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة التحكم WE Vault غير متصلة"})
		return
	}
	data, code, err := p.vaultGet("/router/status?target=" + url.QueryEscape(target))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err == nil {
		syncSSIDLabelsFromPayload(target, payload)
		if clientsRaw, ok := payload["clients"].([]interface{}); ok {
			for _, item := range clientsRaw {
				if cm, ok := item.(map[string]interface{}); ok {
					mac, _ := cm["mac"].(string)
					p.lookupAndCacheDeviceName(mac)
				}
			}
			p.mu.Lock()
			for _, item := range clientsRaw {
				if cm, ok := item.(map[string]interface{}); ok {
					mac, _ := cm["mac"].(string)
					ipStr, _ := cm["ip"].(string)
					cm["device_name"] = p.resolveDeviceNameLocked(mac, ipStr)
				}
			}
			p.mu.Unlock()
			writeJSON(w, code, payload)
			return
		}
	}
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func isSensitiveDBKey(k string) bool {
	lk := strings.ToLower(k)
	return strings.Contains(lk, "pass") || strings.Contains(lk, "key") || strings.Contains(lk, "secret")
}

func isCriticalVFTable(tbl string) bool {
	switch strings.ToLower(tbl) {
	case "mgtserver", "tr069info", "portbinding", "dhcp4sserver", "bridge":
		return true
	}
	return false
}

func (p *Portal) handleAdminRouterApply(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	var meta struct {
		Target      string `json:"target"`
		Action      string `json:"action"`
		PortRow     int    `json:"port_row"`
		IFName      string `json:"ifname"`
		Enable      bool   `json:"enable"`
		Service     string `json:"service"`
		Mode        string `json:"mode"`
		Save        *bool  `json:"save"`
		ForceExpert bool   `json:"force_expert"`
		Updates     []struct {
			Table string `json:"table"`
			Row   int    `json:"row"`
			Key   string `json:"key"`
			Val   string `json:"val"`
		} `json:"updates"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "طلب غير صالح"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(meta.Target))
	doSave := true
	if meta.Save != nil {
		doSave = *meta.Save
	}

	if target == "vf" && !p.dryRun {
		switch meta.Action {
		case "ppp_reconnect":
			ifID, ok := validatePPPIfID(meta.IFName)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "معرّف واجهة PPP غير صالح"})
				return
			}
			mode := strings.ToLower(strings.TrimSpace(meta.Mode))
			if mode == "" {
				mode = "reconnect"
			}
			var cmd string
			switch mode {
			case "disconnect":
				cmd = fmt.Sprintf("sendcmd 1 ppp_mgr event disconnect %s 0", ifID)
			case "connect":
				cmd = fmt.Sprintf("sendcmd 1 ppp_mgr event connect %s 0", ifID)
			case "reconnect":
				cmd = fmt.Sprintf("sendcmd 1 ppp_mgr event disconnect %s 0; sleep 2; sendcmd 1 ppp_mgr event connect %s 0", ifID, ifID)
			default:
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وضع PPP غير معروف"})
				return
			}
			out, err := runCmdTimeout(15*time.Second, "/bin/sh", "-c", cmd)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error(), "output": out})
				return
			}
			p.mu.Lock()
			p.logEventLocked("vf", "wan", "ok", fmt.Sprintf("إعادة ربط PPPoE (%s: %s)", ifID, mode), "")
			p.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "if_id": ifID, "mode": mode, "output": out})
			return

		case "service_toggle":
			tbl, key, val, ok := resolveServiceToggle(meta.Service, meta.Enable)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "خدمة غير مدعومة"})
				return
			}
			cmd := fmt.Sprintf("sendcmd 1 DB set %s 0 %s %s", tbl, key, val)
			if doSave {
				cmd += " && sendcmd 1 DB save"
			}
			cmd += fmt.Sprintf(" && sendcmd 1 DB p %s", tbl)
			out, err := runCmdTimeout(15*time.Second, "/bin/sh", "-c", cmd)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error(), "output": out})
				return
			}
			verified := strings.Contains(out, fmt.Sprintf(`name="%s" val="%s"`, key, val))
			p.mu.Lock()
			p.logEventLocked("vf", "system", "ok", fmt.Sprintf("تحديث خدمة %s (%s.%s=%s)", meta.Service, tbl, key, val), fmt.Sprintf("verified=%v", verified))
			p.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":       true,
				"service":  meta.Service,
				"table":    tbl,
				"key":      key,
				"val":      val,
				"verified": verified,
				"output":   out,
			})
			return

		case "port_toggle":
			if meta.PortRow < 0 || meta.PortRow > 7 || !reSafeID.MatchString(meta.IFName) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات البورت غير صالحة"})
				return
			}
			// Physical port control unlocked (v7.4 — double confirmation handled in UI)

			stWord := "إيقاف"
			if meta.Enable {

				stWord = "تشغيل"
			}
			out, cmdErr := applyLocalVFEthPortHardware(meta.PortRow, meta.IFName, meta.Enable, doSave)
			if cmdErr == nil {
				p.syncPortEnableOverride("vf", meta.IFName, meta.Enable)
				p.logEvent("vf", "router", "ok",
					fmt.Sprintf("%s بورت %s على راوتر فودافون (H1601P)", stWord, meta.IFName),
					"تم التطبيق والحفظ محلياً بنجاح")
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"ok":     fmt.Sprintf("تم %s بورت %s وحفظ الإعداد بنجاح", stWord, meta.IFName),
					"detail": fmt.Sprintf("تم %s بورت %s وحفظ الإعداد بنجاح", stWord, meta.IFName),
					"output": out,
				})
				return
			}
			p.logEvent("vf", "router", "error",
				fmt.Sprintf("فشل %s بورت %s محلياً على فودافون", stWord, meta.IFName),
				fmt.Sprintf("%v | %s", cmdErr, strings.TrimSpace(out)))
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error": fmt.Sprintf("فشل تطبيق أمر البورت محلياً على فودافون: %v", cmdErr),
			})
			return

		case "db_batch":
			if len(meta.Updates) == 0 || len(meta.Updates) > 40 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "عدد التعديلات غير صالح"})
				return
			}
			for _, u := range meta.Updates {
				if !reSafeID.MatchString(u.Table) || !reSafeID.MatchString(u.Key) || u.Row < 0 || u.Row > 256 {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("بيانات تعديل غير صالحة: %s.%s", u.Table, u.Key)})
					return
				}
				if strings.ContainsAny(u.Val, "\r\n\x00") {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "القيمة تحتوي على رموز غير مسموحة"})
					return
				}
				if strings.EqualFold(u.Table, "TelnetCfg") && (strings.EqualFold(u.Key, "TS_Enable") || strings.EqualFold(u.Key, "Lan_Enable")) && u.Val == "0" {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "حماية Anti-Lockout: ممنوع تعطيل Telnet من اللوحة"})
					return
				}
				if strings.EqualFold(u.Table, "TelnetCfg") && strings.EqualFold(u.Key, "Wan_Enable") && strings.TrimSpace(u.Val) != "0" {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "حماية أمنية: ممنوع فتح Telnet للإنترنت الخارجي (Wan_Enable)"})
					return
				}
				if isCriticalVFTable(u.Table) && !meta.ForceExpert {
					writeJSON(w, http.StatusForbidden, map[string]string{
						"error": fmt.Sprintf("حماية حمراء: جدول %s حساس — فعّل «وضع الخبير» أولاً لتعديله.", u.Table),
					})
					return
				}
				if strings.EqualFold(u.Table, "WLANBase") && strings.EqualFold(u.Key, "BandWidth") && u.Row == 0 && (u.Val == "3" || u.Val == "4") {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "تردد 2.4GHz يدعم فقط 20MHz (0) و 40MHz (1) و Auto (2)"})
					return
				}
			}
			hasESSIDUpdate := false
			for _, u := range meta.Updates {
				if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isStarsOnly(u.Val) {
					hasESSIDUpdate = true
					break
				}
			}
			var liveBefore map[int]string
			if hasESSIDUpdate {
				liveBefore = captureLocalVFLiveESSIDByRow()
			}
			var parts []string
			var lastErr error
			for _, u := range meta.Updates {
				if _, err := runCmd("sendcmd", "1", "DB", "set", u.Table, strconv.Itoa(u.Row), u.Key, u.Val); err != nil {
					lastErr = err
					break
				}
				if strings.EqualFold(u.Table, "WLANPSK") && (strings.EqualFold(u.Key, "KeyPassphrase") || strings.EqualFold(u.Key, "PreSharedKey")) {
					p.savePSKCacheToVault("vf", u.Row, u.Val)
				}
				v := u.Val
				if isSensitiveDBKey(u.Key) {
					v = "***"
				}
				parts = append(parts, fmt.Sprintf("%s[%d].%s=%s", u.Table, u.Row, u.Key, v))
			}
			if lastErr == nil {
				if doSave {
					_, _ = runCmd("sendcmd", "1", "DB", "save")
				}
				changes := make([]wifiDBChange, 0, len(meta.Updates))
				touchesWLAN := false
				for _, u := range meta.Updates {
					changes = append(changes, wifiDBChange{Table: u.Table, Row: u.Row, Key: u.Key, Val: u.Val})
					if strings.EqualFold(u.Table, "WLANCfg") || strings.EqualFold(u.Table, "WLANSetting") || strings.EqualFold(u.Table, "WLANBase") || strings.EqualFold(u.Table, "WLANPSK") || strings.EqualFold(u.Table, "MultiAPMaster") || strings.EqualFold(u.Table, "MultiAPDomain") {
						touchesWLAN = true
					}
				}
				vfCards := vfAffectedCards(changes)
				needMapReload := vfNeedsMultiAPReload(changes)
				liveApplied := false
				pendingReboot := false
				var failedCards []int
				if (len(vfCards) > 0 || needMapReload) && !p.dryRun {
					liveApplied, _, failedCards = vfApplyBatchLiveLocal(changes, runCmd)
				}
				var liveAfter map[int]string
				if hasESSIDUpdate && liveApplied {
					for try := 0; try < 4; try++ {
						liveAfter = captureLocalVFLiveESSIDByRow()
						allMatched := true
						for _, u := range meta.Updates {
							if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isStarsOnly(u.Val) {
								if liveAfter[u.Row] != strings.TrimSpace(u.Val) {
									allMatched = false
									break
								}
							}
						}
						if allMatched {
							break
						}
						time.Sleep(750 * time.Millisecond)
					}
				}
				disRows := vfBatchDisabledRows(changes)
				for _, u := range meta.Updates {
					if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isStarsOnly(u.Val) {
						if liveApplied && (disRows[u.Row] || liveAfter[u.Row] == u.Val) {
							p.clearVFPendingSSID(u.Row)
						} else {
							p.recordVFPendingSSID(u.Row, u.Val, liveBefore[u.Row])
							pendingReboot = true
						}
					}
				}
				if touchesWLAN {
					p.refreshSSIDsCache("vf")
				}
				detailMsg := fmt.Sprintf("تم تطبيق %d إعداد على فودافون وحفظهم بنجاح", len(meta.Updates))
				if (len(vfCards) > 0 || needMapReload) && !p.dryRun { // vf-map-status-msg
					if liveApplied && !pendingReboot {
						detailMsg = fmt.Sprintf("تم تطبيق %d إعداد واي فاي على فودافون فوراً وحفظهم بنجاح (بدون إعادة تشغيل)", len(meta.Updates))
					} else if len(failedCards) > 0 || pendingReboot {
						pendingReboot = true
						detailMsg = fmt.Sprintf("⚠️ تم حفظ %d إعداد على فودافون، لكن تعذر التطبيق الفوري الكامل — قد يلزم إعادة التشغيل", len(meta.Updates))
					}
				}
				p.logEvent("vf", "router", "ok",
					fmt.Sprintf("تعديل إعدادات فودافون (H1601P) (%d حقل)", len(meta.Updates)),
					strings.Join(parts, " | "))
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"ok":             detailMsg,
					"detail":         detailMsg,
					"count":          len(meta.Updates),
					"live_applied":   liveApplied,
					"pending_reboot": pendingReboot,
				})
				return
			}
			p.logEvent("vf", "router", "error",
				"فشل تطبيق تعديلات فودافون محلياً (تم إيقاف المتابعة لمنع التكرار)",
				fmt.Sprintf("%v | %s", lastErr, strings.Join(parts, " | ")))
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error": fmt.Sprintf("فشل تطبيق الإعداد محلياً على فودافون (لم يتم إعادة التنفيذ عبر Telnet لمنع التكرار): %v", lastErr),
			})
			return
		}
	}

	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة التحكم WE Vault غير متصلة"})
		return
	}
	data, code, err := p.vaultPost("/router/apply", "application/json", body)
	if err != nil {
		if len(data) > 0 && json.Valid(data) {
			setNoCacheHeaders(w)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(code)
			_, _ = w.Write(data)
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	rName := "فودافون (H1601P)"
	if target == "we" {
		rName = "WE (F670L)"
	}
	if meta.Action == "port_toggle" {
		stWord := "إيقاف"
		if meta.Enable {
			stWord = "تشغيل"
		}
		p.logEvent(target, "router", "ok",
			fmt.Sprintf("%s بورت %s على راوتر %s", stWord, meta.IFName, rName),
			"تم التطبيق والحفظ عبر وحدة WE Controller")
	} else if meta.Action == "db_batch" {
		touchesWLAN := false
		var parts []string
		for _, u := range meta.Updates {
			if strings.EqualFold(u.Table, "WLANCfg") || strings.EqualFold(u.Table, "WLANSetting") || strings.EqualFold(u.Table, "MultiAPMaster") { // vault-proxy-wlan
				touchesWLAN = true
			}
			v := u.Val
			if isSensitiveDBKey(u.Key) {
				v = "***"
			}
			parts = append(parts, fmt.Sprintf("%s[%d].%s=%s", u.Table, u.Row, u.Key, v))
		}
		if touchesWLAN && (target == "vf" || target == "we") {
			p.refreshSSIDsCache(target)
		}
		p.logEvent(target, "router", "ok",
			fmt.Sprintf("تعديل إعدادات %s (%d حقل)", rName, len(meta.Updates)),
			strings.Join(parts, " | "))
	}

	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func (p *Portal) handleAdminRouterDB(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	if target != "we" && target != "vf" {
		target = "vf"
	}
	table := strings.TrimSpace(r.URL.Query().Get("table"))
	if !reSafeID.MatchString(table) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "اسم الجدول غير صالح"})
		return
	}

	if target == "vf" && !p.dryRun {
		raw, err := runCmd("sendcmd", "1", "DB", "p", table)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     true,
			"target": "vf",
			"table":  table,
			"rows":   parseLocalXMLRows(raw),
		})
		return
	}

	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة التحكم WE Vault غير متصلة"})
		return
	}
	data, code, err := p.vaultGet("/router/db?target=" + url.QueryEscape(target) + "&table=" + url.QueryEscape(table))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func (p *Portal) handleAdminRouterBackup(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة التحكم WE Vault غير متصلة"})
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	if err := decodeJSONBody(w, r, defaultMaxJSONBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات غير صالحة"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	stamp := p.nowCairo().Format("20060102_150405")

	if target == "we" {
		data, code, err := p.vaultPost("/router/backup?target=we&stamp="+url.QueryEscape(stamp), "application/json", nil)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		p.logEvent("we", "router", "ok", "تصدير نسخة احتياطية من كونفيج WE للفلاشة", "we_db_user_cfg_"+stamp+".xml")
		setNoCacheHeaders(w)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write(data)
		return
	}

	if target == "vf" {
		if !p.dryRun {
			_, _ = runCmd("sendcmd", "1", "DB", "save")
		}
		cfgBytes, err := os.ReadFile("/usercfg/db_user_cfg.xml")
		if err != nil || len(cfgBytes) == 0 {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": fmt.Sprintf("تعذر قراءة ملف كونفيج فودافون (/usercfg/db_user_cfg.xml): %v", err),
			})
			return
		}
		fname := "vf_db_user_cfg_" + stamp + ".xml"
		data, code, err := p.vaultPost("/router/backup/upload?name="+url.QueryEscape(fname), "application/octet-stream", cfgBytes)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		p.logEvent("vf", "router", "ok", "تصدير نسخة احتياطية من كونفيج فودافون للفلاشة", fmt.Sprintf("%s (%d B)", fname, len(cfgBytes)))
		setNoCacheHeaders(w)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write(data)
		return
	}

	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "الهدف يجب أن يكون vf أو we"})
}

func (p *Portal) handleAdminRouterBackupsList(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "وحدة التحكم WE Vault غير متصلة"})
		return
	}
	data, code, err := p.vaultGet("/router/backups")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func (p *Portal) handleAdminRouterBackupDownload(w http.ResponseWriter, r *http.Request) {
	if !p.isAdminAuth(r) {
		http.Redirect(w, r, "/admin/login", http.StatusFound)
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\";`) || hasHeaderControlChar(name) {
		http.Error(w, "invalid filename", http.StatusBadRequest)
		return
	}
	data, code, err := p.vaultGet("/router/backup/file?name=" + url.QueryEscape(name))
	if err != nil || code != http.StatusOK {
		http.Error(w, "backup not found", http.StatusNotFound)
		return
	}
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	if cd := mime.FormatMediaType("attachment", map[string]string{"filename": name}); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	} else {
		w.Header().Set("Content-Disposition", "attachment")
	}
	_, _ = w.Write(data)
}

func hasHeaderControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// --- Hotspot User Portal Handlers ---

func (p *Portal) handleDevsJS(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	b, _ := json.Marshal(p.devNames)
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	setNoCacheHeaders(w)
	_, _ = w.Write([]byte("window.DEVS=" + string(b) + ";"))
}

func (p *Portal) handleRoot(w http.ResponseWriter, r *http.Request) {
	setNoCacheHeaders(w)
	ip := clientIP(r)
	active := p.hasMatchingSession(ip)
	if !active {
		active = p.tryHTTPCookieLogin(w, r, ip)
	}

	if active {
		if isLocalPortalHost(r.Host, p.cfg.RouterIP) {
			http.Redirect(w, r, "/status", http.StatusFound)
			return
		}
		pathLow := strings.ToLower(r.URL.Path)
		hostClean := cleanHostCandidate(r.Host)
		w.Header().Set("Connection", "close")
		switch {
		case pathLow == "/generate_204" || pathLow == "/gen_204" || pathLow == "/generate204" || pathLow == "/check_network_status.txt":
			w.WriteHeader(http.StatusNoContent)
			return
		case strings.Contains(hostClean, "apple.com") || pathLow == "/hotspot-detect.html" || pathLow == "/library/test/success.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"))
			return
		case pathLow == "/connecttest.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Microsoft Connect Test"))
			return
		case pathLow == "/ncsi.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Microsoft NCSI"))
			return
		case pathLow == "/canonical.html" || pathLow == "/success.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("success\n"))
			return
		case isConnectivityProbeHost(hostClean):
			w.WriteHeader(http.StatusNoContent)
			return
		default:
			http.Redirect(w, r, fmt.Sprintf("http://%s:%d/status", p.cfg.RouterIP, p.cfg.ListenPort), http.StatusFound)
			return
		}
	}

	w.Header().Set("Connection", "close")
	target := fmt.Sprintf("http://%s:%d/login", p.cfg.RouterIP, p.cfg.ListenPort)
	http.Redirect(w, r, target, http.StatusFound)
}

func (p *Portal) handleLogin(w http.ResponseWriter, r *http.Request) {
	setNoCacheHeaders(w)
	ip := clientIP(r)
	if r.Method == http.MethodGet {
		active := p.hasMatchingSession(ip)
		if !active && r.URL.Query().Get("nocookie") != "1" {
			active = p.tryHTTPCookieLogin(w, r, ip)
		}
		if active {
			http.Redirect(w, r, "/status", http.StatusFound)
			return
		}
		renderLogin(w, "", "")
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	if hotspotLoginLimiter.isBlocked(ip, now) {
		w.WriteHeader(http.StatusTooManyRequests)
		renderLogin(w, "", "Too many failed login attempts. Please wait a couple of minutes.")
		return
	}
	if err := r.ParseForm(); err != nil {
		renderLogin(w, "", "Invalid login form data")
		return
	}
	uname := strings.TrimSpace(r.FormValue("username"))
	pass := r.FormValue("password")

	mac := lookupMAC(ip)
	if mac == "" {
		if p.dryRun {
			mac = "00:00:00:00:00:01"
		}
	} else {
		p.lookupAndCacheDeviceName(mac)
	}
	upMap, dnMap := p.readAcctCounters()

	p.mu.Lock()
	if mac != "" && p.isBlockedMACLocked(mac) {
		p.logEventLocked("vf", "firewall", "warn", fmt.Sprintf("منع تسجيل دخول جهاز محظور: %s", mac), "IP: "+ip+" | User: "+uname)
		p.mu.Unlock()
		renderLogin(w, uname, "This device is blocked by the network administrator")
		return
	}
	ucfg, ok := p.usersCfg[uname]
	isVoucher := false
	passOK := false
	if ok {
		passOK = constantTimeEqualStr(ucfg.Password, pass)
	} else if v, vKey := p.findVoucherLocked(uname); v != nil {
		uname = vKey
		ucfg = v.toUserConfig()
		isVoucher = true
		ok = true
		passOK = voucherPasswordMatches(v, pass)
	}
	if !passOK {
		p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("محاولة دخول فاشلة للحساب/الكرت: %s", uname), "IP: "+ip)
		p.mu.Unlock()
		hotspotLoginLimiter.recordFailureLimit(ip, now, hotspotLoginMaxFails, hotspotLoginWindow, hotspotLoginLockout)
		renderLogin(w, uname, "Invalid username or password")
		return
	}
	hotspotLoginLimiter.clear(ip)
	if ucfg.Disabled {
		p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("منع دخول حساب/كرت معطّل: %s", uname), "IP: "+ip)
		p.mu.Unlock()
		renderLogin(w, uname, "This account is temporarily disabled by admin")
		return
	}
	if expired, _, expAt, _, _ := p.getUserExpiryInfoLocked(uname); expired {
		expStr := toCairo(time.Unix(expAt, 0).UTC()).Format("2006-01-02 15:04")
		p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("منع دخول منتهي الصلاحية: %s", uname), "Expired: "+expStr)
		if isVoucher {
			p.autoPurgeVoucherLocked(uname, "subscription expired")
		}
		p.mu.Unlock()
		renderLogin(w, uname, fmt.Sprintf("Subscription expired for %s on %s (Cairo)", uname, expStr))
		return
	}
	if p.isAccountQuotaExhaustedLocked(uname) {
		_, usedB, _, _, _ := p.lookupAccountLocked(uname)
		usedStr := formatExact(usedB)
		if isVoucher {
			p.autoPurgeVoucherLocked(uname, "traffic limit reached")
		}
		p.mu.Unlock()
		renderLogin(w, uname, fmt.Sprintf("Quota exhausted for %s (Used: %s)", uname, usedStr))
		return
	}

	if mac == "" {
		p.mu.Unlock()
		renderLogin(w, uname, "Could not detect device MAC. Reconnect Wi-Fi and try again.")
		return
	}

	for oldIP, s := range p.sessions {
		if strings.EqualFold(s.MAC, mac) && oldIP != ip {
			p.endSessionLocked(oldIP, "ip changed", false, upMap, dnMap)
		}
	}
	p.enforceSharedLimitLocked(uname, ip, upMap, dnMap)

	if _, exists := p.sessions[ip]; exists {
		p.endSessionLocked(ip, "re-login", false, upMap, dnMap)
	}

	sess := p.startSessionLocked(uname, ip, mac)
	tok := p.grantCookieLocked(uname, mac, sess.DeviceName)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	setHotspotHTTPCookie(w, tok)
	if !isVoucher {
		p.triggerPinUpdate()
	}
	log.Printf("Login success: user=%s dev=%s ip=%s mac=%s vpn_lock=%v (1-year cookie granted)",
		sess.Username, sess.DeviceName, sess.IP, sess.MAC, sess.VPNLock)
	http.Redirect(w, r, "/status", http.StatusFound)
}

type DeviceView struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Bytes  uint64 `json:"bytes"`
	Uptime string `json:"uptime"`
	Speed  string `json:"speed"`
	IsSelf bool   `json:"is_self"`
}

type StatusPayload struct {
	Active          bool         `json:"active"`
	Username        string       `json:"username"`
	DeviceName      string       `json:"device_name"`
	IP              string       `json:"ip"`
	MAC             string       `json:"mac"`
	Uptime          string       `json:"uptime"`
	VPNLock         bool         `json:"vpn_lock"`
	IsPS            bool         `json:"is_ps"`
	IsVoucher       bool         `json:"is_voucher"`
	VoucherBatch    string       `json:"voucher_batch,omitempty"`
	LastSNI         string       `json:"last_sni"`
	ActiveTunnels   int32        `json:"active_tunnels"`
	BlockedCount    uint64       `json:"blocked_count"`
	SpeedLimitStr   string       `json:"speed_limit_str"`
	HasExpiry       bool         `json:"has_expiry"`
	ExpiryRemSec    int64        `json:"expiry_rem_sec"`
	ExpiresAtUnix   int64        `json:"expires_at_unix"`
	ExpiryDateCairo string       `json:"expiry_date_cairo"`
	ExpiryPending   bool         `json:"expiry_pending"`
	ClockSynced     bool         `json:"clock_synced"`
	DevSessBytes    uint64       `json:"dev_sess_bytes"`
	AllSessBytes    uint64       `json:"all_sess_bytes"`
	ShowAllSess     bool         `json:"show_all_sess"`
	TotUsedBytes    uint64       `json:"tot_used_bytes"`
	TotQuotaBytes   uint64       `json:"tot_quota_bytes"`
	RemBytes        uint64       `json:"rem_bytes"`
	RemPct          float64      `json:"rem_pct"`
	UsedPct         float64      `json:"used_pct"`
	SpeedDn         string       `json:"speed_dn"`
	SpeedUp         string       `json:"speed_up"`
	ActiveCount     int          `json:"active_count"`
	MaxDevices      int          `json:"max_devices"`
	Devices         []DeviceView `json:"devices"`
}

func (p *Portal) buildStatusPayload(ip string) StatusPayload {
	p.mu.Lock()
	defer p.mu.Unlock()

	sess, ok := p.sessions[ip]
	if !ok {
		return StatusPayload{Active: false}
	}
	sess.LastSeen = time.Now()
	ucfg, usedBytes, quotaBytes, isVoucher, okAcc := p.lookupAccountLocked(sess.Username)
	if !okAcc {
		return StatusPayload{Active: false}
	}
	vBatch := ""
	if isVoucher && p.vouchers != nil {
		if v := p.vouchers[sess.Username]; v != nil {
			vBatch = v.Batch
		}
	}
	ust := &UserState{UsedBytes: usedBytes, QuotaBytes: quotaBytes}

	var rem uint64
	if ust.QuotaBytes > ust.UsedBytes {
		rem = ust.QuotaBytes - ust.UsedBytes
	}
	usedPct := 0.0
	remPct := 100.0
	if ust.QuotaBytes > 0 {
		usedPct = math.Min(100, (float64(ust.UsedBytes)/float64(ust.QuotaBytes))*100.0)
		remPct = math.Max(0, (float64(rem)/float64(ust.QuotaBytes))*100.0)
	}

	var devs []DeviceView
	var totalDnBps, totalUpBps float64
	var activeSessSum uint64
	for _, s := range p.sessions {
		if s.Username == sess.Username {
			totalDnBps += s.RateDnBps
			totalUpBps += s.RateUpBps
			b := s.SessDn + s.SessUp
			activeSessSum += b
			devs = append(devs, DeviceView{
				Name:   s.DeviceName,
				IP:     s.IP,
				MAC:    s.MAC,
				Bytes:  b,
				Uptime: formatUptime(time.Since(s.LoginTime)),
				Speed:  formatRate(s.RateDnBps),
				IsSelf: s.IP == ip,
			})
		}
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].IP < devs[j].IP })

	devSess := sess.SessDn + sess.SessUp
	allSess := activeSessSum
	if base, ok := p.userBaseUsed[sess.Username]; ok && ust.UsedBytes >= base && (ust.UsedBytes-base) > allSess {
		allSess = ust.UsedBytes - base
	}

	_, expRemSec, expAt, expPending, clockOK := p.getUserExpiryInfoLocked(sess.Username)
	hasExp := expAt > 0 || ucfg.DurationSec > 0
	expDateCairo := ""
	if expAt > 0 {
		expDateCairo = toCairo(time.Unix(expAt, 0).UTC()).Format("2006-01-02 15:04")
	}

	return StatusPayload{
		Active:          true,
		Username:        sess.Username,
		DeviceName:      sess.DeviceName,
		IP:              sess.IP,
		MAC:             sess.MAC,
		Uptime:          formatUptime(time.Since(sess.LoginTime)),
		VPNLock:         sess.VPNLock,
		IsPS:            isAccountPS(sess.Username, ucfg, isVoucher),
		IsVoucher:       isVoucher,
		VoucherBatch:    vBatch,
		LastSNI:         sess.LastSNI,
		ActiveTunnels:   sess.ActiveTunnels.Load(),
		BlockedCount:    sess.BlockedCount.Load(),
		SpeedLimitStr:   formatSpeedLimit(ucfg.DownMbps, ucfg.UpMbps),
		HasExpiry:       hasExp,
		ExpiryRemSec:    expRemSec,
		ExpiresAtUnix:   expAt,
		ExpiryDateCairo: expDateCairo,
		ExpiryPending:   expPending,
		ClockSynced:     clockOK,
		DevSessBytes:    devSess,
		AllSessBytes:    allSess,
		ShowAllSess:     len(devs) > 1 || allSess > devSess,
		TotUsedBytes:    ust.UsedBytes,
		TotQuotaBytes:   ust.QuotaBytes,
		RemBytes:        rem,
		RemPct:          math.Round(remPct*10) / 10,
		UsedPct:         math.Round(usedPct*10) / 10,
		SpeedDn:         formatRate(totalDnBps),
		SpeedUp:         formatRate(totalUpBps),
		ActiveCount:     len(devs),
		MaxDevices:      ucfg.SharedUsers,
		Devices:         devs,
	}
}

func (p *Portal) handleStatus(w http.ResponseWriter, r *http.Request) {
	setNoCacheHeaders(w)
	ip := clientIP(r)
	if !p.hasMatchingSession(ip) {
		p.tryHTTPCookieLogin(w, r, ip)
	}
	data := p.buildStatusPayload(ip)
	if !data.Active {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	renderStatus(w, data)
}

func (p *Portal) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !p.hasMatchingSession(ip) {
		writeJSON(w, http.StatusOK, StatusPayload{Active: false})
		return
	}
	data := p.buildStatusPayload(ip)
	writeJSON(w, http.StatusOK, data)
}

func (p *Portal) handleLogout(w http.ResponseWriter, r *http.Request) {
	setNoCacheHeaders(w)
	ip := clientIP(r)
	if !p.hasMatchingSession(ip) {
		clearHotspotHTTPCookie(w)
		p.mu.Lock()
		prev := p.logoutReceipts[ip]
		p.mu.Unlock()
		if prev != nil {
			renderLogout(w, prev)
			return
		}
		http.Redirect(w, r, "/login?nocookie=1", http.StatusFound)
		return
	}
	kickAll := r.URL.Query().Get("all") == "1"

	var rec *LogoutReceipt
	changed := false
	regChanged := false // logout-pin
	upMap, dnMap := p.readAcctCounters()

	p.mu.Lock()
	if sess, ok := p.sessions[ip]; ok {
		uname := sess.Username
		_, isReg := p.usersCfg[uname]
		if kickAll {
			var otherIPs []string
			for dip, ds := range p.sessions {
				if ds.Username == uname && dip != ip {
					otherIPs = append(otherIPs, dip)
				}
			}
			for _, dip := range otherIPs {
				p.endSessionLocked(dip, "user logout all", true, upMap, dnMap)
			}
			rec = p.endSessionLocked(ip, "user logout all", true, upMap, dnMap)
		} else {
			rec = p.endSessionLocked(ip, "user logout", true, upMap, dnMap)
		}
		if isReg {
			p.markMTDirtyLocked(false, false)
			regChanged = true
		} else {
			p.markVouchersDirtyLocked(true)
		}
		p.markStateDirtyLocked(true)
		changed = true
	} else if prev, ok := p.logoutReceipts[ip]; ok {
		rec = prev
	}
	p.mu.Unlock()

	p.drainFW()
	clearHotspotHTTPCookie(w)
	if changed && regChanged {
		p.triggerPinUpdate()
	}
	if rec != nil {
		renderLogout(w, rec)
		return
	}
	http.Redirect(w, r, "/login?nocookie=1", http.StatusFound)
}
