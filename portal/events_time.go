// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxRamEvents   = 400
	eventsLogFile  = "events_log.json"
	ntpEpochOffset = 2208988800 // 1900 -> 1970 seconds
)

var (
	reRowXML   = regexp.MustCompile(`<Row\s+No="(\d+)">`)
	reDMXML    = regexp.MustCompile(`<DM\s+name="([^"]+)"\s+val="([^"]*)"`)
	reSafeID   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	reIWESSIDP = regexp.MustCompile(`ESSID:"([^"]*)"`)
)

type EventEntry struct {
	ID         int64   `json:"id"`
	Time       string  `json:"time"`
	Unix       int64   `json:"unix"`
	BootSec    float64 `json:"boot_sec"`
	TimeSynced bool    `json:"time_synced"`
	Backfilled bool    `json:"backfilled,omitempty"`
	Router     string  `json:"router"`   // "vf", "we", "sys"
	Category   string  `json:"category"` // "portal", "wifi", "router", "vault", "time", "telnet", "firewall"
	Level      string  `json:"level"`    // "info", "ok", "warn", "error"
	Message    string  `json:"message"`
	Detail     string  `json:"detail,omitempty"`
}

type WiFiClientSnap struct {
	Router      string `json:"router"` // "vf" | "we"
	AP          string `json:"ap"`
	Band        string `json:"band"`
	MAC         string `json:"mac"`
	IP          string `json:"ip"`
	DeviceName  string `json:"device_name"`
	RSSI        int    `json:"rssi"`
	SNR         int    `json:"snr"`
	TXRateKbps  int    `json:"tx_rate_kbps"`
	RXRateKbps  int    `json:"rx_rate_kbps"`
	Mode        string `json:"mode"`
	LinkTimeSec int    `json:"link_time_sec"`
	Beamforming bool   `json:"beamforming"`
}

// --- Built-in Africa/Cairo Timezone (EET UTC+2 / EEST UTC+3 per Egypt Law 24/2023) ---

func lastWeekdayOfMonth(year int, month time.Month, wd time.Weekday) int {
	t := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC)
	for t.Weekday() != wd {
		t = t.AddDate(0, 0, -1)
	}
	return t.Day()
}

func cairoLocationForUTC(utc time.Time) *time.Location {
	u := utc.UTC()
	y := u.Year()
	lastFriApr := lastWeekdayOfMonth(y, time.April, time.Friday)
	dstStart := time.Date(y, time.April, lastFriApr, 0, 0, 0, 0, time.UTC).Add(-2 * time.Hour)
	lastThuOct := lastWeekdayOfMonth(y, time.October, time.Thursday)
	dstEnd := time.Date(y, time.October, lastThuOct, 24, 0, 0, 0, time.UTC).Add(-3 * time.Hour)

	if !u.Before(dstStart) && u.Before(dstEnd) {
		return time.FixedZone("EEST", 3*3600)
	}
	return time.FixedZone("EET", 2*3600)
}

func toCairo(t time.Time) time.Time {
	u := t.UTC()
	return u.In(cairoLocationForUTC(u))
}

func readBootUptimeSec() float64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(raw))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func (p *Portal) nowUTCLocked() (time.Time, bool) {
	if p.timeSynced && !p.bootEpochUTC.IsZero() {
		up := readBootUptimeSec()
		if up > 0 {
			return p.bootEpochUTC.Add(time.Duration(up * float64(time.Second))), true
		}
	}
	now := time.Now().UTC()
	return now, false
}

func (p *Portal) nowCairoLocked() time.Time {
	u, _ := p.nowUTCLocked()
	return toCairo(u)
}

func (p *Portal) nowCairo() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.nowCairoLocked()
}

// --- Pure-Go SNTP + HTTP Date Time Client ---

func querySNTP(server string) (time.Time, error) {
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(server, "123"), 3*time.Second)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	req := make([]byte, 48)
	req[0] = 0x1B
	if _, err := conn.Write(req); err != nil {
		return time.Time{}, err
	}
	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	if err != nil || n < 48 {
		return time.Time{}, fmt.Errorf("short ntp response")
	}
	secs := binary.BigEndian.Uint32(resp[40:44])
	frac := binary.BigEndian.Uint32(resp[44:48])
	if secs < ntpEpochOffset {
		return time.Time{}, fmt.Errorf("invalid ntp timestamp")
	}
	unixSec := int64(secs) - ntpEpochOffset
	nsec := (int64(frac) * 1e9) >> 32
	t := time.Unix(unixSec, nsec).UTC()
	if t.Year() < 2024 {
		return time.Time{}, fmt.Errorf("unsane ntp year %d", t.Year())
	}
	return t, nil
}

func queryHTTPDate(cli *http.Client, targetURL string) (time.Time, error) {
	req, err := http.NewRequest(http.MethodHead, targetURL, nil)
	if err != nil {
		return time.Time{}, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	_ = resp.Body.Close()
	dateHdr := strings.TrimSpace(resp.Header.Get("Date"))
	if dateHdr == "" {
		return time.Time{}, fmt.Errorf("empty Date header")
	}
	t, err := http.ParseTime(dateHdr)
	if err != nil || t.Year() < 2024 {
		return time.Time{}, fmt.Errorf("invalid Date header %q", dateHdr)
	}
	return t.UTC(), nil
}

func (p *Portal) fetchAccurateUTC() (time.Time, string, error) {
	for _, srv := range []string{"time.google.com", "pool.ntp.org", "time.cloudflare.com", "216.239.35.0"} {
		if t, err := querySNTP(srv); err == nil {
			return t, "NTP (" + srv + ")", nil
		}
	}
	httpCli := newIPv4HTTPClient(4 * time.Second)
	for _, u := range []string{"http://clients3.google.com/generate_204", "http://1.1.1.1/", "https://api.telegram.org/"} {
		if t, err := queryHTTPDate(httpCli, u); err == nil {
			return t, "HTTP-Date", nil
		}
	}
	return time.Time{}, "", fmt.Errorf("all time sources failed")
}

func (p *Portal) syncWERouterClock(cairoTime time.Time) bool {
	if p.vaultURL == "" {
		return false
	}
	payload, _ := json.Marshal(map[string]string{
		"time": cairoTime.Format("2006-01-02 15:04:05"),
	})
	_, code, err := p.vaultPost("/time/sync", "application/json", payload)
	return err == nil && code == http.StatusOK
}

func (p *Portal) syncCairoTimeNow(forceLog bool) (bool, string) {
	utcNow, src, err := p.fetchAccurateUTC()
	if err != nil {
		return false, err.Error()
	}
	upSec := readBootUptimeSec()
	bootUTC := utcNow.Add(-time.Duration(upSec * float64(time.Second)))
	cairoNow := toCairo(utcNow)

	p.mu.Lock()
	wasSynced := p.timeSynced
	p.timeSynced = true
	p.timeSource = src
	p.bootEpochUTC = bootUTC
	p.lastTimeSync = utcNow

	backfilledCount := 0
	for i := range p.events {
		ev := &p.events[i]
		if !ev.TimeSynced && ev.BootSec > 0 && ev.BootSec <= upSec+2 {
			evUTC := bootUTC.Add(time.Duration(ev.BootSec * float64(time.Second)))
			ev.Time = toCairo(evUTC).Format("2006-01-02 15:04:05")
			ev.Unix = evUTC.Unix()
			ev.TimeSynced = true
			ev.Backfilled = true
			backfilledCount++
		}
	}
	if backfilledCount > 0 {
		p.eventsDirty = true
	}
	p.mu.Unlock()

	weSynced := p.syncWERouterClock(cairoNow)
	p.mu.Lock()
	p.weTimeSynced = weSynced
	if !wasSynced || backfilledCount > 0 || forceLog {
		weTxt := "لم تتم مزامنة WE"
		if weSynced {
			weTxt = "تم ضبط ساعة WE تلقائياً"
		}
		msg := fmt.Sprintf("تم ضبط توقيت القاهرة (%s) عبر %s", cairoNow.Format("2006-01-02 15:04:05"), src)
		det := weTxt
		if backfilledCount > 0 {
			det = fmt.Sprintf("تم تصحيح توقيت %d حدث سابق بأثر رجعي • %s", backfilledCount, weTxt)
		}
		p.logEventLocked("sys", "time", "ok", msg, det)
	}
	p.mu.Unlock()

	return true, fmt.Sprintf("توقيت القاهرة الآن: %s (%s)", cairoNow.Format("2006-01-02 15:04:05"), src)
}

func (p *Portal) timeSyncLoop() {
	for attempt := 0; attempt < 180; attempt++ {
		if ok, _ := p.syncCairoTimeNow(false); ok {
			break
		}
		time.Sleep(5 * time.Second)
	}
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	for range t.C {
		p.syncCairoTimeNow(false)
	}
}

// --- Unified MikroTik-Style Event Log ---

func (p *Portal) maxRamEventsLocked() int {
	return clampEventLogMaxRAM(p.cfg.EventLogMaxRAM)
}

func (p *Portal) trimEventsLocked() {
	p.events = trimEventEntriesCompact(p.events, p.maxRamEventsLocked())
}

func (p *Portal) logEvent(router, category, level, msg, detail string) {
	p.mu.Lock()
	p.logEventLocked(router, category, level, msg, detail)
	p.mu.Unlock()
}

func (p *Portal) logEventLocked(router, category, level, msg, detail string) {
	upSec := readBootUptimeSec()
	utcNow, synced := p.nowUTCLocked()
	cairoStr := toCairo(utcNow).Format("2006-01-02 15:04:05")
	if !synced && !isClockSane(utcNow) {
		cairoStr = fmt.Sprintf("BOOT+%ds", int(upSec))
	}

	p.nextEventID++
	ev := EventEntry{
		ID:         p.nextEventID,
		Time:       cairoStr,
		Unix:       utcNow.Unix(),
		BootSec:    math.Round(upSec*10) / 10,
		TimeSynced: synced,
		Router:     router,
		Category:   category,
		Level:      level,
		Message:    msg,
		Detail:     detail,
	}
	p.events = append(p.events, ev)
	p.trimEventsLocked()
	p.eventsDirty = true
}

func (p *Portal) loadEventsFromVault() {
	var raw []byte
	if p.vaultURL != "" {
		if b, code, err := p.vaultGet("/file?name=" + eventsLogFile); err == nil && code == http.StatusOK && len(b) > 0 {
			raw = b
		}
	}
	if len(raw) == 0 && p.cfg.StateDir != "" {
		if b, err := os.ReadFile(p.cfg.StateDir + "/" + eventsLogFile); err == nil && len(b) > 0 {
			raw = b
		}
	}
	if len(raw) == 0 {
		return
	}
	var saved []EventEntry
	if err := json.Unmarshal(raw, &saved); err != nil || len(saved) == 0 {
		return
	}
	p.mu.Lock()
	maxCap := p.maxRamEventsLocked()
	if len(saved) > maxCap {
		saved = saved[len(saved)-maxCap:]
	}
	var maxID int64
	for i := range saved {
		saved[i].BootSec = 0
		if saved[i].ID > maxID {
			maxID = saved[i].ID
		}
	}
	p.events = append(saved, p.events...)
	p.trimEventsLocked()
	if maxID >= p.nextEventID {
		p.nextEventID = maxID
		for i := range p.events {
			if p.events[i].ID <= maxID && p.events[i].BootSec > 0 {
				p.nextEventID++
				p.events[i].ID = p.nextEventID
			}
		}
	}
	p.mu.Unlock()
}

func (p *Portal) saveEventsToVault(force bool) error {
	p.eventsSaveMu.Lock()
	defer p.eventsSaveMu.Unlock()

	p.mu.Lock()
	if !force && !p.eventsDirty {
		p.mu.Unlock()
		return nil
	}
	snap := make([]EventEntry, len(p.events))
	copy(snap, p.events)
	p.eventsDirty = false
	stateDir := p.cfg.StateDir
	vaultURL := p.vaultURL
	p.mu.Unlock()

	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if stateDir != "" {
		_ = atomicWriteFile(stateDir+"/"+eventsLogFile, data, 0666)
	}
	if vaultURL != "" {
		if _, _, err := p.vaultPost("/file?name="+eventsLogFile, "application/json", data); err != nil {
			p.mu.Lock()
			p.eventsDirty = true
			p.mu.Unlock()
			return err
		}
	}
	return nil
}

func (p *Portal) eventLogSaveLoop() {
	t := time.NewTicker(1 * time.Minute)
	defer t.Stop()
	lastSaved := time.Now()
	for range t.C {
		p.mu.Lock()
		en := p.cfg.EventLogSaveEnabled == nil || *p.cfg.EventLogSaveEnabled
		mins := p.cfg.EventLogSaveMin
		dirty := p.eventsDirty
		p.mu.Unlock()

		if !en || mins <= 0 || !dirty {
			continue
		}
		if time.Since(lastSaved) >= time.Duration(mins)*time.Minute {
			if err := p.saveEventsToVault(false); err != nil {
				log.Printf("periodic event log save error: %v", err)
			} else {
				lastSaved = time.Now()
			}
		}
	}
}

// --- XML & Wi-Fi Helpers (Shared by Monitor & Local Vodafone Controller) ---

type localDBRow struct {
	No     int               `json:"no"`
	Fields map[string]string `json:"fields"`
	Order  []string          `json:"order"`
}

func parseLocalXMLRows(raw string) []localDBRow {
	var rows []localDBRow
	var cur *localDBRow
	for _, ln := range strings.Split(raw, "\n") {
		if m := reRowXML.FindStringSubmatch(ln); len(m) == 2 {
			no, _ := strconv.Atoi(m[1])
			cur = &localDBRow{No: no, Fields: make(map[string]string)}
			continue
		}
		if cur != nil && strings.Contains(ln, "</Row>") {
			rows = append(rows, *cur)
			cur = nil
			continue
		}
		if cur != nil {
			if m := reDMXML.FindStringSubmatch(ln); len(m) == 3 {
				k := m[1]
				v := html.UnescapeString(m[2])
				if _, ex := cur.Fields[k]; !ex {
					cur.Order = append(cur.Order, k)
				}
				cur.Fields[k] = v
			}
		}
	}
	return rows
}

func isStarsOnly(s string) bool {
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

func parseLocalIWESSIDs(raw string) map[string]string {
	res := make(map[string]string)
	for _, ln := range strings.Split(raw, "\n") {
		if m := reIWESSIDP.FindStringSubmatch(ln); len(m) == 2 {
			f := strings.Fields(ln)
			if len(f) > 0 {
				ifn := strings.TrimSpace(f[0])
				essid := strings.TrimSpace(m[1])
				if ifn != "" && essid != "" {
					res[ifn] = essid
				}
			}
		}
	}
	return res
}

func parseLocalWSCKey(raw string) string {
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		sep := strings.IndexAny(t, ":=")
		if sep <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(t[:sep]))
		v := strings.Trim(strings.TrimSpace(t[sep+1:]), `"`)
		if k == "key" || k == "network key" || k == "wpapsk" || k == "passphrase" || k == "keypassphrase" || k == "presharedkey" {
			if v != "" && !isStarsOnly(v) {
				return v
			}
		}
	}
	return ""
}

func readMT7916DatFile(path string, is5G bool) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		idx := strings.IndexByte(ln, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:idx])
		v := strings.TrimSpace(ln[idx+1:])
		switch k {
		case "Channel", "AutoChannelSelect", "HT_BW", "VHT_BW", "TxPower", "CountryCode":
			out[k] = v
		}
	}
	ht := out["HT_BW"]
	vht := out["VHT_BW"]
	if is5G {
		switch {
		case ht == "0":
			out["ActiveBWLabel"] = "20MHz"
		case ht == "1" && vht == "0":
			out["ActiveBWLabel"] = "40MHz"
		case ht == "1" && vht == "1":
			out["ActiveBWLabel"] = "80MHz"
		case ht == "1" && (vht == "2" || vht == "3"):
			out["ActiveBWLabel"] = "160MHz"
		default:
			out["ActiveBWLabel"] = "HT=" + ht + "/VHT=" + vht
		}
	} else {
		if ht == "1" {
			out["ActiveBWLabel"] = "40MHz"
		} else if ht == "0" {
			out["ActiveBWLabel"] = "20MHz"
		}
	}
	return out
}

func (p *Portal) readLocalVFAuthInfo() ([]map[string]interface{}, map[string]interface{}) {
	accounts := make([]map[string]interface{}, 0)
	telnetInfo := map[string]interface{}{}
	if p.dryRun {
		return accounts, telnetInfo
	}
	if raw, err := runCmd("sendcmd", "1", "DB", "p", "DevAuthInfo"); err == nil {
		for _, r := range parseLocalXMLRows(raw) {
			accounts = append(accounts, map[string]interface{}{
				"row":       r.No,
				"view_name": r.Fields["ViewName"],
				"app_id":    r.Fields["AppID"],
				"level":     r.Fields["Level"],
				"enable":    r.Fields["Enable"] == "1",
				"chg_pwd":   r.Fields["ChgPwd"] == "1",
			})
		}
	}
	if raw, err := runCmd("sendcmd", "1", "DB", "p", "TelnetCfg"); err == nil {
		if rows := parseLocalXMLRows(raw); len(rows) > 0 {
			f := rows[0].Fields
			telnetInfo["ts_enable"] = f["TS_Enable"] == "1"
			telnetInfo["lan_enable"] = f["Lan_Enable"] == "1"
			telnetInfo["ts_port"] = f["TS_Port"]
			telnetInfo["max_con"] = f["Max_Con_Num"]
		}
	}
	return accounts, telnetInfo
}

// --- Dual-Router Wi-Fi Signal (RSSI/SNR/Band) & Telnet Activity Monitor ---

func resolveESSID(dbVal, iwVal string) string {
	d := strings.TrimSpace(dbVal)
	if d != "" && !isStarsOnly(d) {
		return d
	}
	return strings.TrimSpace(iwVal)
}

func computeSSIDMismatch(dbVal, iwVal, resolved string) (liveESSID string, pendingReboot bool) {
	d := strings.TrimSpace(dbVal)
	live := strings.TrimSpace(iwVal)
	if live != "" && d != "" && !isStarsOnly(d) && resolved != live {
		return live, true
	}
	return live, false
}

func pickBetterWiFiClient(prev, cand WiFiClientSnap, exists bool) bool {
	if !exists {
		return true
	}
	if cand.RSSI == 0 && prev.RSSI != 0 {
		return false
	}
	if prev.RSSI == 0 && cand.RSSI != 0 {
		return true
	}
	return cand.RSSI > prev.RSSI
}

type PendingSSIDEntry struct {
	ESSID       string `json:"essid"`
	LiveAtApply string `json:"live_at_apply,omitempty"`
	UpdatedAt   int64  `json:"updated_at"`
}

func pendingSSIDKey(target string, row int) string {
	return fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(target)), row)
}

func mergeLocalMT7916SSIDs(iwMap map[string]string) map[string]string {
	if iwMap == nil {
		iwMap = make(map[string]string)
	}
	for _, spec := range []struct {
		path string
		is5G bool
	}{
		{"/var/tmp/mt7916.dbdc.b0.dat", false},
		{"/var/tmp/mt7916.dbdc.b1.dat", true},
	} {
		if raw, err := os.ReadFile(spec.path); err == nil {
			for ifn, name := range parseMT7916DatSSIDs(string(raw), spec.is5G) {
				if iwMap[ifn] == "" && name != "" {
					iwMap[ifn] = name
				}
			}
		}
	}
	return iwMap
}

func reconcileESSID(dbVal, iwVal string, entry PendingSSIDEntry, hasEntry bool) (essid, liveESSID string, pendingReboot, clearCache bool) {
	return reconcileESSIDPure(dbVal, iwVal, entry.ESSID, entry.LiveAtApply, entry.UpdatedAt, hasEntry, time.Now().Unix())
}

func (p *Portal) vaultSSIDCachePost(payload map[string]interface{}) {
	if p.vaultURL == "" {
		return
	}
	cli := p.probeClient
	if cli == nil {
		cli = p.vaultClient
	}
	if cli == nil {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, p.vaultURL+"/router/ssid_cache", bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	p.setVaultAuth(req)
	resp, err := cli.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (p *Portal) ensureVFSSIDCacheLoaded() {
	if p.vaultURL == "" {
		return
	}
	p.mu.Lock()
	loaded := p.ssidCacheLoaded
	p.mu.Unlock()
	if loaded {
		return
	}
	cli := p.probeClient
	if cli == nil {
		cli = p.vaultClient
	}
	if cli == nil {
		return
	}
	req, err := http.NewRequest(http.MethodGet, p.vaultURL+"/router/ssid_cache", nil)
	if err != nil {
		return
	}
	p.setVaultAuth(req)
	respHTTP, err := cli.Do(req)
	if err != nil {
		return
	}
	defer func() { _ = respHTTP.Body.Close() }()
	if respHTTP.StatusCode != http.StatusOK {
		return
	}
	var resp struct {
		OK    bool                        `json:"ok"`
		Cache map[string]PendingSSIDEntry `json:"cache"`
	}
	if err := json.NewDecoder(io.LimitReader(respHTTP.Body, 256<<10)).Decode(&resp); err != nil || !resp.OK {
		return
	}
	p.mu.Lock()
	if p.ssidCache == nil {
		p.ssidCache = make(map[string]PendingSSIDEntry)
	}
	for k, v := range resp.Cache {
		if _, exists := p.ssidCache[k]; !exists {
			p.ssidCache[k] = v
		}
	}
	p.ssidCacheLoaded = true
	p.mu.Unlock()
}

func (p *Portal) snapshotSSIDCache() map[string]PendingSSIDEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ssidCache) == 0 {
		return nil
	}
	cp := make(map[string]PendingSSIDEntry, len(p.ssidCache))
	for k, v := range p.ssidCache {
		cp[k] = v
	}
	return cp
}

func (p *Portal) recordVFPendingSSID(row int, essid, liveAtApply string) {
	e := strings.TrimSpace(essid)
	live := strings.TrimSpace(liveAtApply)
	if e == "" || isStarsOnly(e) {
		return
	}
	if live != "" && live == e {
		p.clearVFPendingSSID(row)
		return
	}
	key := pendingSSIDKey("vf", row)
	p.mu.Lock()
	if p.ssidCache == nil {
		p.ssidCache = make(map[string]PendingSSIDEntry)
	}
	p.ssidCache[key] = PendingSSIDEntry{
		ESSID:       e,
		LiveAtApply: live,
		UpdatedAt:   time.Now().Unix(),
	}
	p.mu.Unlock()
	p.vaultSSIDCachePost(map[string]interface{}{
		"action":        "set",
		"target":        "vf",
		"row":           row,
		"essid":         e,
		"live_at_apply": live,
	})
}

func (p *Portal) clearVFPendingSSID(row int) {
	key := pendingSSIDKey("vf", row)
	p.mu.Lock()
	delete(p.ssidCache, key)
	p.mu.Unlock()
	p.vaultSSIDCachePost(map[string]interface{}{
		"action": "delete",
		"target": "vf",
		"row":    row,
	})
}

func captureLocalVFLiveESSIDByRow() map[int]string {
	res := make(map[int]string)
	iwOut, _ := runCmd("iwconfig")
	iwMap := mergeLocalMT7916SSIDs(parseLocalIWESSIDs(iwOut))
	cfgOut, err := runCmd("sendcmd", "1", "DB", "p", "WLANCfg")
	if err != nil {
		return res
	}
	for _, r := range parseLocalXMLRows(cfgOut) {
		ifn := r.Fields["IfName"]
		if ifn != "" {
			if live, ok := iwMap[ifn]; ok {
				res[r.No] = live
			}
		}
	}
	return res
}

func (p *Portal) readLocalVFWiFiClients() ([]WiFiClientSnap, []string, bool) {
	if p.dryRun {
		return nil, nil, false
	}
	p.ensureVFSSIDCacheLoaded()
	ssidCache := p.snapshotSSIDCache()
	var clearRows []int

	iwOut, _ := runCmd("iwconfig")
	iwESSIDs := mergeLocalMT7916SSIDs(parseLocalIWESSIDs(iwOut))
	wssidRaw, _ := runCmd("wlandiagcli", "show", "ssidinfo")
	wssidMap := parseWlandDiagSSIDInfoVF(wssidRaw) // vf-clients

	ssidLabels := make([]string, 0)
	ssidsOK := false
	if cfgOut, err := runCmd("sendcmd", "1", "DB", "p", "WLANCfg"); err == nil {
		ssidsOK = true
		bm := make(map[string]string)
		for _, r := range parseLocalXMLRows(cfgOut) {
			vn := r.Fields["ViewName"]
			ifn := r.Fields["IfName"]
			if vn == "" {
				continue
			}
			band := "2.4GHz"
			if strings.Contains(ifn, "5g") {
				band = "5GHz"
			}
			bm[vn] = band
			dbESSID := r.Fields["ESSID"]
			if dbESSID == "" || isStarsOnly(dbESSID) {
				if realDB := wssidMap[vn]; realDB != "" {
					dbESSID = realDB
				}
			}
			entry, hasEntry := ssidCache[pendingSSIDKey("vf", r.No)]
			name, _, _, clearCache := reconcileESSID(dbESSID, iwESSIDs[ifn], entry, hasEntry)
			if clearCache {
				clearRows = append(clearRows, r.No)
			}
			if r.Fields["Enable"] == "1" && name != "" {
				ssidLabels = append(ssidLabels, fmt.Sprintf("%s: %s", band, name))
			}
		}
		p.mu.Lock()
		p.vfAPBands = bm
		p.mu.Unlock()
	}
	for _, row := range clearRows {
		p.clearVFPendingSSID(row)
	}

	out, err := runCmd("sendcmd", "1", "DB", "p", "WLANAD")
	if err != nil {
		return nil, ssidLabels, ssidsOK
	}

	p.mu.Lock()
	bandMap := make(map[string]string, len(p.vfAPBands))
	for k, v := range p.vfAPBands {
		bandMap[k] = v
	}
	p.mu.Unlock()

	var list []WiFiClientSnap
	for _, r := range parseLocalXMLRows(out) {
		mac := strings.ToUpper(strings.TrimSpace(r.Fields["MACAddr"]))
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		ap := r.Fields["WLANViewName"]
		band := bandMap[ap]
		if band == "" {
			if strings.Contains(ap, "AP5") || strings.Contains(ap, "AP6") {
				band = "5GHz"
			} else {
				band = "2.4GHz"
			}
		}
		rssi, _ := strconv.Atoi(r.Fields["RSSI"])
		snr, _ := strconv.Atoi(r.Fields["SNR"])
		txr, _ := strconv.Atoi(r.Fields["TXRate"])
		rxr, _ := strconv.Atoi(r.Fields["RXRate"])
		if txr == 0 {
			txr, _ = strconv.Atoi(r.Fields["AssocRate"])
		}
		lt, _ := strconv.Atoi(r.Fields["LinkTime"])
		list = append(list, WiFiClientSnap{
			Router:      "vf",
			AP:          ap,
			Band:        band,
			MAC:         mac,
			IP:          r.Fields["IPAddr"],
			RSSI:        rssi,
			SNR:         snr,
			TXRateKbps:  txr,
			RXRateKbps:  rxr,
			Mode:        r.Fields["CurrentMode"],
			LinkTimeSec: lt,
			Beamforming: r.Fields["BeamForming"] == "1",
		})
	}
	return list, ssidLabels, ssidsOK
}

func (p *Portal) readRemoteWEWiFiClientsWithClient(cli *http.Client) ([]WiFiClientSnap, []string, bool) {
	if p.vaultURL == "" {
		return nil, nil, false
	}
	if cli == nil {
		cli = p.vaultClient
	}
	req, err := http.NewRequest(http.MethodGet, p.vaultURL+"/router/wifi_clients", nil)
	if err != nil {
		return nil, nil, false
	}
	p.setVaultAuth(req)
	respHTTP, err := cli.Do(req)
	if err != nil {
		return nil, nil, false
	}
	defer func() { _ = respHTTP.Body.Close() }()
	if respHTTP.StatusCode != http.StatusOK {
		return nil, nil, false
	}
	var resp struct {
		OK      bool             `json:"ok"`
		Clients []WiFiClientSnap `json:"clients"`
		SSIDs   []string         `json:"ssids"`
		SSIDsOK *bool            `json:"ssids_ok"`
	}
	if err := json.NewDecoder(io.LimitReader(respHTTP.Body, 4<<20)).Decode(&resp); err != nil {
		return nil, nil, false
	}
	ssidsOK := false
	if resp.SSIDsOK != nil {
		ssidsOK = *resp.SSIDsOK
	} else if len(resp.SSIDs) > 0 {
		ssidsOK = true
	}
	if !resp.OK && !ssidsOK {
		return nil, nil, false
	}
	ssids := resp.SSIDs
	if ssids == nil {
		ssids = []string{}
	}
	return resp.Clients, ssids, ssidsOK
}

func (p *Portal) readRemoteWEWiFiClients() ([]WiFiClientSnap, []string, bool) {
	return p.readRemoteWEWiFiClientsWithClient(p.vaultClient)
}

func (p *Portal) refreshSSIDsCache(target string) {
	if target == "vf" {
		if p.dryRun {
			return
		}
		_, vfSSIDs, ok := p.readLocalVFWiFiClients()
		if ok {
			p.mu.Lock()
			p.vfSSIDNames = vfSSIDs
			p.mu.Unlock()
		}
		return
	}
	if target == "we" && p.vaultURL != "" {
		_, weSSIDs, ok := p.readRemoteWEWiFiClientsWithClient(p.probeClient)
		if ok {
			p.mu.Lock()
			p.weSSIDNames = weSSIDs
			p.mu.Unlock()
		}
	}
}

func formatSignalLabel(rssi int) string {
	if rssi == 0 {
		return "N/A"
	}
	if rssi >= -55 {
		return fmt.Sprintf("%d dBm (ممتاز)", rssi)
	}
	if rssi >= -67 {
		return fmt.Sprintf("%d dBm (جيد)", rssi)
	}
	if rssi >= -78 {
		return fmt.Sprintf("%d dBm (متوسط)", rssi)
	}
	return fmt.Sprintf("%d dBm (ضعيف)", rssi)
}

func parseProcHexIPPort(s string) (string, int) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) != 8 {
		return "", 0
	}
	ipVal, err1 := strconv.ParseUint(parts[0], 16, 32)
	portVal, err2 := strconv.ParseUint(parts[1], 16, 16)
	if err1 != nil || err2 != nil {
		return "", 0
	}
	ip := fmt.Sprintf("%d.%d.%d.%d", ipVal&0xFF, (ipVal>>8)&0xFF, (ipVal>>16)&0xFF, (ipVal>>24)&0xFF)
	return ip, int(portVal)
}

func (p *Portal) scanVFTelnetSessions() {
	if p.dryRun {
		return
	}
	raw, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return
	}
	vaultIP := p.vaultHostIP()
	cur := make(map[string]string)
	for i, ln := range strings.Split(string(raw), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 4 || f[3] != "01" {
			continue
		}
		_, lport := parseProcHexIPPort(f[1])
		if lport != 23 {
			continue
		}
		rip, rport := parseProcHexIPPort(f[2])
		if rip == "" || rip == "127.0.0.1" || (vaultIP != "" && rip == vaultIP) {
			continue
		}
		key := fmt.Sprintf("%s:%d", rip, rport)
		cur[key] = rip
	}

	p.mu.Lock()
	var newKeys []string
	for k := range cur {
		if !p.activeTelnet[k] {
			newKeys = append(newKeys, k)
		}
	}
	p.mu.Unlock()

	type newPeer struct {
		mac string
		dev string
	}
	resolved := make(map[string]newPeer, len(newKeys))
	for _, k := range newKeys {
		rip := cur[k]
		mac := lookupMAC(rip)
		dev := p.lookupAndCacheDeviceName(mac)
		if dev == "" {
			dev = rip
		}
		resolved[k] = newPeer{mac: mac, dev: dev}
	}

	p.mu.Lock()
	if p.activeTelnet == nil {
		p.activeTelnet = make(map[string]bool)
	}
	for k, rip := range cur {
		if !p.activeTelnet[k] {
			p.activeTelnet[k] = true
			rp := resolved[k]
			dev := rp.dev
			if dev == "" {
				dev = p.resolveDeviceNameLocked(rp.mac, rip)
			}
			p.logEventLocked("vf", "telnet", "warn",
				fmt.Sprintf("اتصال Telnet مباشر على فودافون من %s (%s)", dev, rip),
				fmt.Sprintf("Socket: %s | MAC: %s", k, rp.mac))
		}
	}
	for k := range p.activeTelnet {
		if _, still := cur[k]; !still {
			delete(p.activeTelnet, k)
			p.logEventLocked("vf", "telnet", "info",
				fmt.Sprintf("إغلاق جلسة Telnet على فودافون (%s)", k), "")
		}
	}
	p.mu.Unlock()
}

func (p *Portal) dualRouterMonitorLoop() {
	time.Sleep(4 * time.Second)
	t := time.NewTicker(12 * time.Second)
	defer t.Stop()

	initialized := false
	for {
		vfList, vfSSIDs, vfSSIDsOK := p.readLocalVFWiFiClients()
		weList, weSSIDs, weSSIDsOK := p.readRemoteWEWiFiClients()
		p.scanVFTelnetSessions()

		combined := make([]WiFiClientSnap, 0, len(vfList)+len(weList))
		combined = append(combined, vfList...)
		combined = append(combined, weList...)

		// Pre-resolve unknown MAC hostnames outside p.mu.Lock() so sendcmd never stalls HTTP/VPN.
		seenMAC := make(map[string]bool, len(combined))
		for _, c := range combined {
			mu := strings.ToUpper(strings.TrimSpace(c.MAC))
			if mu != "" && !seenMAC[mu] {
				seenMAC[mu] = true
				p.lookupAndCacheDeviceName(mu)
			}
		}

		p.mu.Lock()
		if vfSSIDsOK {
			p.vfSSIDNames = vfSSIDs
		}
		if weSSIDsOK {
			p.weSSIDNames = weSSIDs
		}
		if p.wifiClients == nil {
			p.wifiClients = make(map[string]WiFiClientSnap)
		}
		if p.wifiByMAC == nil {
			p.wifiByMAC = make(map[string]WiFiClientSnap)
		}

		nextMap := make(map[string]WiFiClientSnap, len(combined))
		nextByMAC := make(map[string]WiFiClientSnap, len(combined))
		for _, c := range combined {
			c.DeviceName = p.resolveDeviceNameLocked(c.MAC, c.IP)
			key := c.Router + "|" + c.MAC
			nextMap[key] = c
			prev, exists := nextByMAC[c.MAC]
			if pickBetterWiFiClient(prev, c, exists) {
				nextByMAC[c.MAC] = c
			}
		}

		if initialized {
			for key, c := range nextMap {
				if _, existed := p.wifiClients[key]; !existed {
					rLabel := "فودافون (H1601P)"
					otherKey := "we|" + c.MAC
					if c.Router == "we" {
						rLabel = "WE (F670L)"
						otherKey = "vf|" + c.MAC
					}
					action := "اتصال واي فاي"
					if _, wasOnOther := p.wifiClients[otherKey]; wasOnOther {
						action = "انتقال (Roaming) إلى"
					}
					rateMbps := float64(c.TXRateKbps) / 1000.0
					det := fmt.Sprintf("MAC: %s | IP: %s | Band: %s | Signal: %s | SNR: %ddB | Rate: %.0f Mbps (%s)",
						c.MAC, c.IP, c.Band, formatSignalLabel(c.RSSI), c.SNR, rateMbps, c.Mode)
					p.logEventLocked(c.Router, "wifi", "ok",
						fmt.Sprintf("%s %s: %s", action, rLabel, c.DeviceName), det)
				}
			}
			for key, old := range p.wifiClients {
				if _, still := nextMap[key]; !still {
					otherKey := "we|" + old.MAC
					if old.Router == "we" {
						otherKey = "vf|" + old.MAC
					}
					if _, moved := nextMap[otherKey]; moved {
						continue
					}
					rLabel := "فودافون"
					if old.Router == "we" {
						rLabel = "WE"
					}
					p.logEventLocked(old.Router, "wifi", "info",
						fmt.Sprintf("انفصال واي فاي %s: %s", rLabel, old.DeviceName),
						fmt.Sprintf("MAC: %s | آخر إشارة: %d dBm | Band: %s", old.MAC, old.RSSI, old.Band))
				}
			}
		}

		p.wifiClients = nextMap
		p.wifiByMAC = nextByMAC
		initialized = true
		p.mu.Unlock()

		<-t.C
	}
}

func (p *Portal) getSortedWiFiClientsLocked() []WiFiClientSnap {
	list := make([]WiFiClientSnap, 0, len(p.wifiClients))
	for _, c := range p.wifiClients {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Router != list[j].Router {
			return list[i].Router < list[j].Router
		}
		return list[i].RSSI > list[j].RSSI
	})
	return list
}

// --- Fast Local Vodafone H1601P V9 Controller (v7.0: DevInfo + MT7916 Live + LEDCfg) ---

func (p *Portal) fetchPSKCacheFromVault() map[string]string {
	out := make(map[string]string)
	if p.vaultURL == "" {
		return out
	}
	data, code, err := p.vaultGet("/router/psk_cache")
	if err != nil || code != http.StatusOK {
		return out
	}
	var resp struct {
		OK    bool              `json:"ok"`
		Cache map[string]string `json:"cache"`
	}
	if json.Unmarshal(data, &resp) == nil && resp.OK && resp.Cache != nil {
		return resp.Cache
	}
	return out
}

func (p *Portal) savePSKCacheToVault(target string, pskRow int, pass string) {
	if p.vaultURL == "" || pass == "" || isStarsOnly(pass) {
		return
	}
	b, _ := json.Marshal(map[string]interface{}{
		"target":  target,
		"psk_row": pskRow,
		"pass":    pass,
	})
	_, _, _ = p.vaultPost("/router/psk_cache", "application/json", b)
}

func detectLocalPeerIface(weIP string) string {
	return detectLocalPeerIfaceOn(weIP, "br0")
}

func detectLocalPeerIfaceOn(weIP, lanIface string) string {
	if strings.TrimSpace(lanIface) == "" {
		lanIface = "br0"
	}
	weMAC := strings.ToLower(strings.TrimSpace(lookupMAC(weIP)))
	if weMAC == "" {
		return ""
	}
	brShow, err1 := runCmd("brctl", "show")
	brMacs, err2 := runCmd("brctl", "showmacs", lanIface)
	if err1 != nil || err2 != nil {
		return ""
	}
	portToIf := make(map[int]string)
	inBr := false
	pno := 0
	for _, ln := range strings.Split(brShow, "\n") {
		f := strings.Fields(ln)
		if len(f) == 0 {
			continue
		}
		if f[0] == lanIface && len(f) >= 4 {
			inBr = true
			pno = 1
			portToIf[pno] = f[3]
			continue
		}
		if inBr {
			if len(f) == 1 && !strings.HasPrefix(ln, "bridge") {
				pno++
				portToIf[pno] = f[0]
			} else {
				inBr = false
			}
		}
	}
	for _, ln := range strings.Split(brMacs, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		if strings.EqualFold(f[1], weMAC) {
			if n, err := strconv.Atoi(f[0]); err == nil {
				if ifn, ok := portToIf[n]; ok {
					return ifn
				}
			}
		}
	}
	return ""
}

func (p *Portal) collectLocalVFStatus() map[string]interface{} {
	p.mu.Lock()
	routerIP := p.cfg.RouterIP
	lanIface := p.cfg.LanIface // vf-status-lan
	p.mu.Unlock()
	if lanIface == "" {
		lanIface = "br0"
	}

	ledOn, ledActive, ledTotal := p.readLocalVFLedStatus()
	res := map[string]interface{}{
		"ok":               true,
		"target":           "vf",
		"model":            "ZTE H1601P V9 (Vodafone Wi-Fi 6)",
		"ip":               routerIP,
		"uptime":           getSystemUptime(),
		"free_ram_mb":      getSystemMemFreeMB(),
		"hw":               collectLocalHardwareMetrics(p.cpuPercent),
		"system_time":      p.nowCairo().Format("2006-01-02 15:04:05"),
		"vf_auth_set":      true,
		"led_on":           ledOn,
		"led_active_count": ledActive,
		"led_total_count":  ledTotal,
		"led_persist_off":  false,
	}
	if b, err := os.ReadFile("/sys/class/net/" + lanIface + "/address"); err == nil {
		res["mac"] = strings.ToUpper(strings.TrimSpace(string(b)))
	}

	// Device Identity (SerialNumber, HardwareVer, SoftwareVer, BootVer, OUI)
	if devRaw, err := runCmd("sendcmd", "1", "DB", "p", "DevInfo"); err == nil {
		if rows := parseLocalXMLRows(devRaw); len(rows) > 0 {
			f := rows[0].Fields
			res["dev_info"] = map[string]string{
				"manufacturer": f["ManuFacturer"],
				"oui":          f["ManuFacturerOui"],
				"model":        f["ModelName"],
				"serial":       f["SerialNumber"],
				"hw_ver":       f["HardwareVer"],
				"sw_ver":       f["SoftwareVer"],
				"boot_ver":     f["BootVer"],
				"ver_date":     f["VerDate"],
				"hostname":     f["HostName"],
			}
		}
	}

	// Live MT7916 driver files for 100% verified active bandwidth/channel
	res["mt7916_live"] = map[string]interface{}{
		"2.4GHz": readMT7916DatFile("/var/tmp/mt7916.dbdc.b0.dat", false),
		"5GHz":   readMT7916DatFile("/var/tmp/mt7916.dbdc.b1.dat", true),
	}

	// TR-069 status on Vodafone
	if mgtRaw, err := runCmd("sendcmd", "1", "DB", "p", "MgtServer"); err == nil {
		if rows := parseLocalXMLRows(mgtRaw); len(rows) > 0 {
			f := rows[0].Fields
			en := f["Tr069Enable"] == "1"
			per := f["PeriodicInformEnable"] == "1"
			res["tr069"] = map[string]interface{}{
				"url":             f["URL"],
				"enable":          en,
				"periodic_enable": per,
				"disabled_safe":   !en && !per,
			}
		}
	}

	if svcRaw, err := runCmdTimeout(6*time.Second, "/bin/sh", "-c",
		`for t in FTPServerCfg UPnPCfg DMSCfg SambaCfg NatMode AntiArpMitm FWLevel; do echo "@@SVC:$t@@"; sendcmd 1 DB p $t; done`); err == nil || svcRaw != "" {
		if svcs := parseServicesSection(svcRaw); len(svcs) > 0 {
			res["services"] = svcs
		}
	}

	peerIf := ""
	if weIP := p.vaultHostIP(); weIP != "" {
		peerIf = detectLocalPeerIfaceOn(weIP, lanIface)
	}

	speedMap := make(map[string][2]uint64)
	if raw, err := os.ReadFile("/proc/laninfo/portspeed"); err == nil {
		for _, ln := range strings.Split(string(raw), "\n") {
			f := strings.Fields(ln)
			if len(f) < 3 {
				continue
			}
			var rx, tx uint64
			for _, tok := range f[1:] {
				if strings.HasPrefix(tok, "rx_bps:") {
					rx, _ = strconv.ParseUint(strings.TrimPrefix(tok, "rx_bps:"), 10, 64)
				} else if strings.HasPrefix(tok, "tx_bps:") {
					tx, _ = strconv.ParseUint(strings.TrimPrefix(tok, "tx_bps:"), 10, 64)
				}
			}
			speedMap[f[0]] = [2]uint64{rx, tx}
		}
	}

	swMap := collectLocalSwitchPortStatuses()
	ifProfiles := p.fetchIfaceProfilesFromVault("vf")
	ethRaw, _ := runCmd("sendcmd", "1", "DB", "p", "EthPortConfProduct")
	ports := make([]map[string]interface{}, 0)
	for _, r := range parseLocalXMLRows(ethRaw) {
		ifn := r.Fields["IFName"]
		if ifn == "" {
			continue
		}
		alias := r.Fields["AliasName"]
		if alias == "" {
			alias = strings.ToUpper(ifn)
		}
		adminEn := r.Fields["Enable"] == "1"
		stBytes, _ := os.ReadFile("/sys/class/net/" + ifn + "/operstate")
		crBytes, _ := os.ReadFile("/sys/class/net/" + ifn + "/carrier")
		macBytes, _ := os.ReadFile("/sys/class/net/" + ifn + "/address")
		mtuBytes, _ := os.ReadFile("/sys/class/net/" + ifn + "/mtu")
		sysUp := strings.TrimSpace(string(stBytes)) == "up" || strings.TrimSpace(string(crBytes)) == "1"
		portIdx := parseEthPortIndex(ifn, r.No)
		swSt := swMap[portIdx]
		linkUp := adminEn && ((swSt.Valid && swSt.LinkUp) || (!swSt.Valid && sysUp))
		isWAN := strings.Contains(strings.ToUpper(alias), "WAN") || r.Fields["UpStream"] == "1"
		isPeer := peerIf != "" && strings.EqualFold(ifn, peerIf)
		sp := speedMap[ifn]
		liveMAC := strings.ToUpper(strings.TrimSpace(string(macBytes)))
		if liveMAC == "" {
			liveMAC = strings.ToUpper(strings.TrimSpace(r.Fields["MACAddress"]))
		}
		mtuVal, _ := strconv.Atoi(strings.TrimSpace(string(mtuBytes)))
		cfgSpd, _ := strconv.Atoi(strings.TrimSpace(r.Fields["MaxBitRate"]))
		cfgDup, _ := strconv.Atoi(strings.TrimSpace(r.Fields["DuplexMode"]))
		ov, hasCustom := ifProfiles[ifn]
		if hasCustom && ov.Alias != "" {
			alias = ov.Alias
		}
		ports = append(ports, map[string]interface{}{
			"row":            r.No,
			"ifname":         ifn,
			"alias":          alias,
			"admin_enabled":  adminEn,
			"link_up":        linkUp,
			"rx_bps":         sp[0],
			"tx_bps":         sp[1],
			"speed_code":     swSt.SpeedCode,
			"speed_label":    swSt.SpeedLabel,
			"duplex_code":    swSt.DuplexCode,
			"duplex_label":   swSt.DuplexLabel,
			"cfg_speed":      cfgSpd,
			"cfg_duplex":     cfgDup,
			"auto_neg":       r.Fields["AutoNegEn"] == "1",
			"isolate":        r.Fields["PortIsolateEn"] == "1",
			"flow_ctrl":      r.Fields["FlowCtlEn"] == "1",
			"eee":            r.Fields["EEEEnable"] == "1",
			"mac":            liveMAC,
			"mtu":            mtuVal,
			"custom_saved":   hasCustom,
			"is_wan":         isWAN,
			"is_peer_link":   isPeer,
			"is_bridge_link": isWAN,
			"protected":      false,
		})
	}
	res["ports"] = ports

	wbaseRaw, _ := runCmd("sendcmd", "1", "DB", "p", "WLANBase")
	wifi6Keys := []string{"SUBeamform", "DownLinkOFDMA", "UPLinkOFDMA", "DownLinkMUMIMO", "UPLinkMUMIMO", "TWTSupport", "SpatialReuse", "MUMIMO", "VHTSubfer"}
	radios := make([]map[string]interface{}, 0)
	for _, r := range parseLocalXMLRows(wbaseRaw) {
		band := "2.4GHz"
		if r.Fields["Band"] == "1" {
			band = "5GHz"
		}
		w6 := make(map[string]string)
		hasW6 := false
		for _, k := range wifi6Keys {
			if val, ok := r.Fields[k]; ok {
				w6[k] = val
				if k == "DownLinkOFDMA" || k == "SUBeamform" || k == "TWTSupport" {
					hasW6 = true
				}
			}
		}
		radios = append(radios, map[string]interface{}{
			"row":            r.No,
			"view_name":      r.Fields["ViewName"],
			"band":           band,
			"radio_status":   r.Fields["RadioStatus"] == "1",
			"channel":        r.Fields["Channel"],
			"auto_channel":   r.Fields["AutoChannelEnabled"] == "1",
			"bandwidth":      r.Fields["BandWidth"],
			"tx_power":       r.Fields["TxPower"],
			"power_enhance":  r.Fields["PowerEnhance"] == "1",
			"standard":       r.Fields["Standard"],
			"sgi_enabled":    r.Fields["SGIEnabled"] == "1",
			"ssid_isolation": r.Fields["SSIDIsolationEnable"] == "1",
			"vendor":         r.Fields["Vendor"],
			"model":          r.Fields["Model"],
			"supports_wifi6": hasW6,
			"wifi6_fields":   w6,
		})
	}
	res["radios"] = radios

	pskRaw, _ := runCmd("sendcmd", "1", "DB", "p", "WLANPSK")
	type pskRec struct {
		row  int
		pass string
	}
	pskMap := make(map[string]pskRec)
	for _, r := range parseLocalXMLRows(pskRaw) {
		vn := r.Fields["WLANViewName"]
		pw := r.Fields["KeyPassphrase"]
		if pw == "" || isStarsOnly(pw) {
			pw = r.Fields["PreSharedKey"]
		}
		if vn != "" {
			pskMap[vn] = pskRec{row: r.No, pass: pw}
		}
	}

	p.ensureVFSSIDCacheLoaded()
	ssidCache := p.snapshotSSIDCache()
	var clearRows []int

	iwOut, _ := runCmd("iwconfig")
	iwESSIDs := mergeLocalMT7916SSIDs(parseLocalIWESSIDs(iwOut)) // status
	wssidRaw, _ := runCmd("wlandiagcli", "show", "ssidinfo")
	wssidMap := parseWlandDiagSSIDInfoVF(wssidRaw) // vf-status
	pskCache := p.fetchPSKCacheFromVault()

	wcfgRaw, _ := runCmd("sendcmd", "1", "DB", "p", "WLANCfg")
	wcfgRows := parseLocalXMLRows(wcfgRaw)
	if !p.dryRun && len(wssidMap) > 0 {
		var driftCands []vfSSIDDriftCandidate
		for _, r := range wcfgRows {
			ifn := r.Fields["IfName"]
			vn := r.Fields["ViewName"]
			en := r.Fields["Enable"] == "1"
			dbS := wssidMap[vn]
			if !en || dbS == "" || iwESSIDs[ifn] == "" || dbS == iwESSIDs[ifn] {
				continue
			}
			entry, hasEntry := ssidCache[pendingSSIDKey("vf", r.No)]
			hasPendMatch := hasEntry && strings.TrimSpace(entry.ESSID) == dbS
			driftCands = append(driftCands, vfSSIDDriftCandidate{
				Row:        r.No,
				ViewName:   vn,
				IfName:     ifn,
				Enable:     en,
				DBESSID:    dbS,
				LiveESSID:  iwESSIDs[ifn],
				HasPending: hasPendMatch,
			})
		}
		if len(driftCands) > 0 {
			if freshIW := vfAutoSyncDriftedSSIDsLocal(driftCands, runCmd); len(freshIW) > 0 {
				iwESSIDs = mergeLocalMT7916SSIDs(freshIW)
			}
		}
	}

	ssids := make([]map[string]interface{}, 0)
	for _, r := range wcfgRows {
		ifn := r.Fields["IfName"]
		vn := r.Fields["ViewName"]
		en := r.Fields["Enable"] == "1"
		band := "2.4GHz"
		if strings.Contains(ifn, "5g") {
			band = "5GHz"
		}
		isPrimary := ifn == "wlan0" || ifn == "wlan5g0"
		if !isPrimary && !en {
			continue
		}
		dbESSID := r.Fields["ESSID"]
		if dbESSID == "" || isStarsOnly(dbESSID) {
			if realDB := wssidMap[vn]; realDB != "" {
				dbESSID = realDB
			}
		}
		entry, hasEntry := ssidCache[pendingSSIDKey("vf", r.No)]
		essid, liveESSID, pendingReboot, clearCache := reconcileESSID(dbESSID, iwESSIDs[ifn], entry, hasEntry)
		if clearCache {
			clearRows = append(clearRows, r.No)
		}
		pk := pskMap[vn]
		pw := pk.pass
		masked := false
		if pw == "" || isStarsOnly(pw) {
			pw = ""
			if en && reSafeID.MatchString(ifn) {
				if wscOut, err := runCmd("iwpriv", ifn, "get_wsc_profile"); err == nil {
					if key := parseLocalWSCKey(wscOut); key != "" {
						pw = key
					}
				}
			}
			if pw == "" {
				if cached, ok := pskCache[fmt.Sprintf("vf|%d", pk.row)]; ok && cached != "" {
					pw = cached
				}
			}
			if pw == "" {
				masked = true
			}
		}
		ssids = append(ssids, map[string]interface{}{
			"row":            r.No,
			"view_name":      vn,
			"ifname":         ifn,
			"alias":          r.Fields["Alias"],
			"band":           band,
			"enable":         en,
			"essid":          essid,
			"live_essid":     liveESSID,
			"pending_reboot": pendingReboot,
			"hidden":         r.Fields["ESSIDHideEnable"] == "1",
			"max_users":      r.Fields["MaxUserNum"],
			"vap_isolation":  r.Fields["VapIsolationEnable"] == "1",
			"force_wifi5":    r.Fields["ForceWiFi5"],
			"psk_row":        pk.row,
			"password":       pw,
			"pass_masked":    masked,
		})
	}
	for _, row := range clearRows {
		p.clearVFPendingSSID(row)
	}
	res["ssids"] = ssids

	var hasDBS, dbsVal, hasEBS, ebsVal bool
	wsetRaw, _ := runCmd("sendcmd", "1", "DB", "p", "WLANSetting")
	for _, r := range parseLocalXMLRows(wsetRaw) {
		if v, ok := r.Fields["DualBandSync"]; ok {
			hasDBS = true
			dbsVal = (v == "1")
		}
	}
	mapmRaw, _ := runCmd("sendcmd", "1", "DB", "p", "MultiAPMaster")
	for _, r := range parseLocalXMLRows(mapmRaw) {
		if v, ok := r.Fields["EnBandSteer"]; ok {
			hasEBS = true
			ebsVal = (v == "1")
		}
	}
	if hasDBS || hasEBS {
		effective := dbsVal
		if hasDBS && hasEBS {
			effective = dbsVal && ebsVal
			res["band_steer_mismatch"] = (dbsVal != ebsVal)
		} else if hasEBS {
			effective = ebsVal
		}
		res["dual_band_sync"] = effective
		if hasEBS {
			res["band_steer_enable"] = ebsVal
		}
	}

	vfClients, _, _ := p.readLocalVFWiFiClients()
	for i := range vfClients {
		p.lookupAndCacheDeviceName(vfClients[i].MAC)
	}
	p.mu.Lock()
	for i := range vfClients {
		vfClients[i].DeviceName = p.resolveDeviceNameLocked(vfClients[i].MAC, vfClients[i].IP)
	}
	p.mu.Unlock()
	res["clients"] = vfClients

	pppRaw, _ := runCmd("sendcmd", "1", "DB", "p", "PPPIF")
	for _, r := range parseLocalXMLRows(pppRaw) {
		if r.Fields["Username"] != "" || r.No == 0 {
			res["pppoe"] = map[string]interface{}{
				"row":          r.No,
				"view_name":    r.Fields["ViewName"],
				"name":         r.Fields["Name"],
				"enable":       r.Fields["Enable"] == "1",
				"username":     r.Fields["Username"],
				"password":     r.Fields["Password"],
				"max_mru":      r.Fields["MaxMRUSize"],
				"conn_trigger": r.Fields["ConnectionTrigger"],
			}
			if r.Fields["Username"] != "" {
				break
			}
		}
	}

	dslRaw, _ := runCmd("sendcmd", "1", "DB", "p", "DSLLine")
	dslRows := parseLocalXMLRows(dslRaw)
	if len(dslRows) > 0 {
		r := dslRows[0]
		res["dsl"] = map[string]interface{}{
			"row":       r.No,
			"enable":    r.Fields["Enable"] == "1",
			"bitswap":   r.Fields["BitSwapEnable"] == "1",
			"sra":       r.Fields["SRAEnable"] == "1",
			"ginp_ds":   r.Fields["GINPDSEnable"] == "1",
			"ginp_us":   r.Fields["GINPUSEnable"] == "1",
			"vectoring": r.Fields["VectorEnable"] == "1",
		}
	}

	allTblRaw, _ := runCmd("sendcmd", "1", "DB", "all")
	seenTbl := make(map[string]bool)
	var tables []string
	for _, ln := range strings.Split(allTblRaw, "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 && reSafeID.MatchString(f[1]) && !seenTbl[f[1]] {
			seenTbl[f[1]] = true
			tables = append(tables, f[1])
		}
	}
	res["wan_full"] = p.collectLocalVFWANFull()
	res["interfaces"] = p.collectLocalVFInterfaces(ports, res["ssids"], speedMap, peerIf, ifProfiles)
	sort.Strings(tables)
	res["tables"] = tables
	return res
}
