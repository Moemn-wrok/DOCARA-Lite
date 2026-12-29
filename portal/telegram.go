// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var reTGBotToken = regexp.MustCompile(`/bot[^/\s"']+/`)

// redactTGError masks Telegram bot tokens in Go http.Client URL errors before logging or returning.
func redactTGError(err error) string {
	if err == nil {
		return ""
	}
	return reTGBotToken.ReplaceAllString(err.Error(), "/bot***REDACTED***/")
}

func sanitizeTGError(err error) error {
	if err == nil {
		return nil
	}
	msg := redactTGError(err)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func tgAPIBaseFor(token string) string {
	return "https://api.telegram.org/bot" + strings.TrimSpace(token)
}

func (p *Portal) isTelegramEnabledLocked() bool {
	return strings.TrimSpace(p.cfg.TelegramToken) != "" && p.cfg.TelegramChatID != 0
}

func (p *Portal) getTelegramCreds() (string, int64) {
	p.mu.Lock()
	tok := strings.TrimSpace(p.cfg.TelegramToken)
	cid := p.cfg.TelegramChatID
	p.mu.Unlock()
	return tok, cid
}

func (p *Portal) isTelegramEnabled() bool {
	tok, cid := p.getTelegramCreds()
	return tok != "" && cid != 0
}

func (p *Portal) triggerTelegramReload() {
	select {
	case p.tgReloadCh <- struct{}{}:
	default:
	}
	select {
	case p.tgAlertCh <- struct{}{}:
	default:
	}
	select {
	case p.tgPinCh <- struct{}{}:
	default:
	}
}

func (p *Portal) enqueueAlertLocked(msg string) {
	if !p.isTelegramEnabledLocked() || strings.TrimSpace(msg) == "" {
		return
	}
	if len(p.tgPending) >= 40 {
		p.tgPending = append(p.tgPending[1:], msg)
	} else {
		p.tgPending = append(p.tgPending, msg)
	}
	select {
	case p.tgAlertCh <- struct{}{}:
	default:
	}
}

func (p *Portal) triggerPinUpdate() {
	if !p.isTelegramEnabled() {
		return
	}
	select {
	case p.tgPinCh <- struct{}{}:
	default:
	}
}

func (p *Portal) sendTelegramWithCreds(token string, chatID int64, text, parseMode string) (int64, error) {
	token = strings.TrimSpace(token)
	if token == "" || chatID == 0 {
		return 0, fmt.Errorf("telegram disabled")
	}
	form := url.Values{}
	form.Set("chat_id", strconv.FormatInt(chatID, 10))
	form.Set("text", text)
	form.Set("disable_web_page_preview", "true")
	if parseMode != "" {
		form.Set("parse_mode", parseMode)
	}
	resp, err := p.tgClient.PostForm(tgAPIBaseFor(token)+"/sendMessage", form)
	if err != nil {
		return 0, sanitizeTGError(err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()

	var res struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return 0, err
	}
	if !res.OK {
		return 0, fmt.Errorf("telegram sendMessage error: %s", res.Description)
	}
	return res.Result.MessageID, nil
}

func (p *Portal) testTelegramCreds(token string, chatID int64) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" || !strings.Contains(token, ":") {
		return "", fmt.Errorf("صيغة توكن البوت غير صحيحة")
	}
	if chatID == 0 {
		return "", fmt.Errorf("الـ Chat ID مطلوب ولا يمكن أن يكون 0")
	}

	resp, err := p.tgClient.Get(tgAPIBaseFor(token) + "/getMe")
	if err != nil {
		return "", fmt.Errorf("فشل الاتصال بسيرفر تليجرام: %s", redactTGError(err))
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()

	var me struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			Username  string `json:"username"`
			FirstName string `json:"first_name"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &me); err != nil {
		return "", fmt.Errorf("استجابة غير صالحة من تليجرام")
	}
	if !me.OK {
		return "", fmt.Errorf("توكن البوت غير صالح: %s", me.Description)
	}

	botLabel := me.Result.FirstName
	if me.Result.Username != "" {
		botLabel = "@" + me.Result.Username
	}

	testText := fmt.Sprintf("✅ اختبار اتصال DOCARA-Lite %s ناجح!\nBot: %s\nChat ID: %d\n🕒 Cairo: %s",
		appVersion, botLabel, chatID, p.nowCairo().Format("2006-01-02 15:04:05"))
	if _, err := p.sendTelegramWithCreds(token, chatID, testText, ""); err != nil {
		return botLabel, fmt.Errorf("البوت (%s) يعمل لكن فشل الإرسال للـ Chat ID: %v", botLabel, err)
	}
	return botLabel, nil
}

func (p *Portal) sendTelegramRaw(text, parseMode string) (int64, error) {
	tok, cid := p.getTelegramCreds()
	return p.sendTelegramWithCreds(tok, cid, text, parseMode)
}

func (p *Portal) editTelegramHTML(msgID int64, text string) error {
	tok, cid := p.getTelegramCreds()
	if tok == "" || cid == 0 {
		return fmt.Errorf("telegram disabled")
	}
	form := url.Values{}
	form.Set("chat_id", strconv.FormatInt(cid, 10))
	form.Set("message_id", strconv.FormatInt(msgID, 10))
	form.Set("parse_mode", "HTML")
	form.Set("disable_web_page_preview", "true")
	form.Set("text", text)

	resp, err := p.tgClient.PostForm(tgAPIBaseFor(tok)+"/editMessageText", form)
	if err != nil {
		return sanitizeTGError(err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()

	var res struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return err
	}
	if !res.OK {
		if strings.Contains(strings.ToLower(res.Description), "message is not modified") {
			return nil
		}
		return fmt.Errorf("telegram editMessageText error: %s", res.Description)
	}
	return nil
}

func (p *Portal) pinTelegramMessage(msgID int64) {
	tok, cid := p.getTelegramCreds()
	if tok == "" || cid == 0 {
		return
	}
	form := url.Values{}
	form.Set("chat_id", strconv.FormatInt(cid, 10))
	form.Set("message_id", strconv.FormatInt(msgID, 10))
	form.Set("disable_notification", "true")

	resp, err := p.tgClient.PostForm(tgAPIBaseFor(tok)+"/pinChatMessage", form)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func (p *Portal) fetchPinnedMessage() (msgID int64, text string, ok bool) {
	tok, cid := p.getTelegramCreds()
	if tok == "" || cid == 0 {
		return 0, "", false
	}
	u := fmt.Sprintf("%s/getChat?chat_id=%d", tgAPIBaseFor(tok), cid)
	resp, err := p.tgClient.Get(u)
	if err != nil {
		return 0, "", false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()

	var res struct {
		OK     bool `json:"ok"`
		Result struct {
			PinnedMessage *struct {
				MessageID int64  `json:"message_id"`
				Text      string `json:"text"`
			} `json:"pinned_message"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &res); err != nil || !res.OK {
		return 0, "", false
	}
	if res.Result.PinnedMessage == nil {
		return 0, "", true
	}
	return res.Result.PinnedMessage.MessageID, res.Result.PinnedMessage.Text, true
}

// --- Boot Recovery from Telegram Pinned Backup (with sanity guard) ---

func (p *Portal) bootRecoverFromTelegram() {
	var pinID int64
	var pinText string
	var ok bool
	for attempt := 0; attempt < 3; attempt++ {
		pinID, pinText, ok = p.fetchPinnedMessage()
		if ok {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if !ok {
		return
	}

	upMap, dnMap := p.readAcctCounters()
	recovered := false
	p.mu.Lock()
	if pinID > 0 && (strings.Contains(pinText, "DOCARA:") || strings.Contains(pinText, "DOCARA_")) {
		if p.state.PinMsgID != pinID {
			p.state.PinMsgID = pinID
			p.stateDirty = true
		}
	}

	if strings.Contains(pinText, "DOCARA:") {
		if mp, err := parseMikrotikContent(pinText); err == nil && mp.Seq > 0 {
			saneCount := len(p.state.Users) == 0 || len(mp.Entries)*2 >= len(p.state.Users)
			if saneCount && mp.Seq > p.state.MikrotikSeq {
				oldSeq := p.state.MikrotikSeq
				added := p.importMikrotikLocked(mp, upMap, dnMap)
				p.logEventLocked("sys", "vault", "warn",
					fmt.Sprintf("استعادة أرصدة أحدث من التليجرام (SEQ %d > USB %d)", mp.Seq, oldSeq),
					fmt.Sprintf("حسابات مستعادة: %d | جديدة: %d", len(mp.Entries), added))
				p.markConfigDirtyLocked(false)
				p.markMTDirtyLocked(true, false)
				p.markStateDirtyLocked(false)
				p.enqueueAlertLocked(fmt.Sprintf(
					"Notice: Telegram backup (SEQ=%d) was newer than storage (SEQ=%d) at boot. Recovered from Telegram and synced storage.",
					mp.Seq, oldSeq,
				))
				log.Printf("Boot recovered newer balances from Telegram pinned message (SEQ=%d > %d)", mp.Seq, oldSeq)
				recovered = true
			}
		}
	}
	needFlush := recovered || p.stateDirty
	p.mu.Unlock()
	p.drainFW()

	if needFlush {
		p.flushDirtySync(false)
	}
}

// --- Instant Login & Logout Alert Builders (Dual Format + WiFi Signal + Calendar Expiry + Cairo Time) ---

func (p *Portal) buildLoginAlertLocked(sess *Session) string {
	ucfg, totUsed, totQuota, isVoucher, _ := p.lookupAccountLocked(sess.Username)
	mode := "Main Quota"
	if isVoucher {
		batchTag := ""
		if v, ok := p.vouchers[sess.Username]; ok && v != nil && v.Batch != "" {
			batchTag = " [" + v.Batch + "]"
		}
		subMode := "Main Quota"
		if ucfg.VPNLock {
			subMode = "PS Quota (VPN Locked)"
		}
		mode = "🎟️ Voucher" + batchTag + "\nQuota Mode: " + subMode
	} else if isPSUser(sess.Username, ucfg) {
		mode = "PS Quota (VPN Locked)"
	}

	speedLine := ""
	if ucfg.DownMbps > 0 || ucfg.UpMbps > 0 {
		dlStr := "Unlimited"
		ulStr := "Unlimited"
		if ucfg.DownMbps > 0 {
			dlStr = fmt.Sprintf("%.2f Mbps", ucfg.DownMbps)
		}
		if ucfg.UpMbps > 0 {
			ulStr = fmt.Sprintf("%.2f Mbps", ucfg.UpMbps)
		}
		speedLine = fmt.Sprintf("\nSpeed Limit: ↓ %s | ↑ %s", dlStr, ulStr)
	}

	expLine := ""
	_, expRemSec, expAt, _, _ := p.getUserExpiryInfoLocked(sess.Username)
	if expAt > 0 {
		expDate := toCairo(time.Unix(expAt, 0).UTC()).Format("2006-01-02 15:04")
		if expRemSec > 0 {
			expLine = fmt.Sprintf("\nExpires: %s (%s left)", expDate, formatDurationCompact(expRemSec))
		} else {
			expLine = fmt.Sprintf("\nExpires: %s", expDate)
		}
	}

	sigLine := ""
	if p.wifiByMAC != nil {
		if wc, ok := p.wifiByMAC[strings.ToUpper(sess.MAC)]; ok {
			rTag := "VF"
			if wc.Router == "we" {
				rTag = "WE"
			}
			sigLine = fmt.Sprintf("\nWiFi: %s %s (%d dBm)", rTag, wc.Band, wc.RSSI)
		}
	}

	var devCount int
	var earliest time.Time
	var activeSessBytes uint64
	for _, s := range p.sessions {
		if s.Username == sess.Username {
			devCount++
			activeSessBytes += s.SessDn + s.SessUp
			if earliest.IsZero() || s.LoginTime.Before(earliest) {
				earliest = s.LoginTime
			}
		}
	}
	if devCount == 0 {
		devCount = 1
	}

	var rem uint64
	if totQuota > totUsed {
		rem = totQuota - totUsed
	}

	allSess := activeSessBytes
	if base, ok := p.userBaseUsed[sess.Username]; ok && totUsed >= base && (totUsed-base) > allSess {
		allSess = totUsed - base
	}

	devInfo := "Active Devices: 1"
	if devCount > 1 || allSess > 0 {
		firstUp := "00:00:00"
		if !earliest.IsZero() {
			firstUp = formatUptime(time.Since(earliest))
		}
		devInfo = fmt.Sprintf("Active Devices: %d (1st Uptime: %s)\nAll Devices Session Used:\n%s",
			devCount, firstUp, formatF3(allSess))
	}

	quotaStr := formatF3(totQuota)
	remStr := formatF3(rem)
	if isVoucher && totQuota == 0 {
		quotaStr = "Unlimited (Time-Only)"
		remStr = "Unlimited (Time-Only)"
	}

	return fmt.Sprintf(
		"New Login [%s]\nUser: %s\nMode: %s%s%s\nIP: %s\nMAC: %s\nDevice: %s%s\n%s\nTotal Quota:\n%s\nTotal Used:\n%s\nRemaining Quota:\n%s",
		p.nowCairoLocked().Format("15:04:05"),
		sess.Username,
		mode,
		speedLine,
		expLine,
		sess.IP,
		sess.MAC,
		sess.DeviceName,
		sigLine,
		devInfo,
		quotaStr,
		formatF3(totUsed),
		remStr,
	)
}

func (p *Portal) buildLogoutAlertLocked(rec *LogoutReceipt, stillOnline int) string {
	allLine := ""
	if rec.ShowAllSess {
		allLine = fmt.Sprintf("\nAll Devices Session Total (Still Online: %d):\n%s",
			stillOnline, formatF3(rec.AllSessBytes))
	}
	loQuotaStr := formatF3(rec.TotQuotaBytes)
	loRemStr := formatF3(rec.RemBytes)
	if rec.TotQuotaBytes == 0 {
		loQuotaStr = "Unlimited (Time-Only)"
		loRemStr = "Unlimited (Time-Only)"
	}
	return fmt.Sprintf(
		"Logout Alert [%s]\nUser: %s\nIP: %s\nMAC: %s\nDevice: %s\nCause: %s\nSession Uptime: %s\nDevice Consumption:\n%s%s\nTotal Quota:\n%s\nTotal Used:\n%s\nRemaining Quota:\n%s",
		p.nowCairoLocked().Format("15:04:05"),
		rec.Username,
		rec.IP,
		rec.MAC,
		rec.DeviceName,
		rec.Cause,
		rec.Uptime,
		formatF3(rec.DevSessBytes),
		allLine,
		loQuotaStr,
		formatF3(rec.TotUsedBytes),
		loRemStr,
	)
}

// --- Live Pinned Dashboard Builder (v7.0 with Calendar Expiry + WiFi Signal + Cairo Time) ---

func (p *Portal) buildPinnedDashboardLocked(freeMB uint64, upStr string) (htmlText, stateSig, devSig string, nextSeq int64) {
	var ordered []string
	seen := make(map[string]bool)
	for _, uname := range p.state.UserOrder {
		if _, ok := p.state.Users[uname]; ok && !seen[uname] {
			ordered = append(ordered, uname)
			seen[uname] = true
		}
	}
	var rest []string
	for uname := range p.state.Users {
		if !seen[uname] {
			rest = append(rest, uname)
		}
	}
	sort.Strings(rest)
	ordered = append(ordered, rest...)

	var mainSB, psSB strings.Builder
	var devSigSB strings.Builder
	var mUsedSum, mRemSum uint64
	var mOnCnt, mTotCnt, mDevCnt int
	var pUsedSum, pRemSum uint64
	var pOnCnt, pTotCnt, pDevCnt int

	for _, uname := range ordered {
		ust, ok := p.state.Users[uname]
		if !ok {
			continue
		}
		ucfg := p.usersCfg[uname]
		psMode := isPSUser(uname, ucfg)

		var rem uint64
		if ust.QuotaBytes > ust.UsedBytes {
			rem = ust.QuotaBytes - ust.UsedBytes
		}
		var pct uint64
		if ust.QuotaBytes > 0 {
			pct = (ust.UsedBytes * 100) / ust.QuotaBytes
			if pct > 100 || rem == 0 {
				pct = 100
			}
		}

		expired, expRemSec, expAt, expPending, _ := p.getUserExpiryInfoLocked(uname)

		var uSessions []*Session
		var activeBytes uint64
		for _, s := range p.sessions {
			if s.Username == uname {
				uSessions = append(uSessions, s)
				activeBytes += s.SessDn + s.SessUp
			}
		}
		sort.Slice(uSessions, func(i, j int) bool { return uSessions[i].IP < uSessions[j].IP })
		dC := len(uSessions)

		devSigSB.WriteString(fmt.Sprintf("%s=%d/%v/%v/%v,", uname, dC, rem == 0, ucfg.Disabled, expired))

		spdBadge := ""
		if ucfg.DownMbps > 0 || ucfg.UpMbps > 0 {
			dS := "∞"
			uS := "∞"
			if ucfg.DownMbps > 0 {
				dS = fmt.Sprintf("%.1fM", ucfg.DownMbps)
			}
			if ucfg.UpMbps > 0 {
				uS = fmt.Sprintf("%.1fM", ucfg.UpMbps)
			}
			spdBadge = fmt.Sprintf(" [↓%s/↑%s]", dS, uS)
		}

		expTag := ""
		if expAt > 0 && !expired && expRemSec > 0 {
			expTag = fmt.Sprintf(" [⏳ %s]", formatDurationCompact(expRemSec))
		} else if expPending && ucfg.DurationSec > 0 {
			expTag = fmt.Sprintf(" [⏳ %s on 1st login]", formatDurationCompact(ucfg.DurationSec))
		}

		var uBlock strings.Builder
		if ucfg.Disabled && dC == 0 {
			uBlock.WriteString(fmt.Sprintf("\n⏸️ %s [Disabled - Used: %s | Rem: %s]",
				html.EscapeString(uname),
				html.EscapeString(formatFShort(ust.UsedBytes)),
				html.EscapeString(formatShort(rem)),
			))
		} else if expired && dC == 0 {
			expDt := toCairo(time.Unix(expAt, 0).UTC()).Format("2006-01-02 15:04")
			uBlock.WriteString(fmt.Sprintf("\n⌛ %s [Expired %s - Used: %s | Rem: %s]",
				html.EscapeString(uname),
				html.EscapeString(expDt),
				html.EscapeString(formatShort(ust.UsedBytes)),
				html.EscapeString(formatShort(rem)),
			))
		} else if dC > 0 {
			var devLines strings.Builder
			for _, s := range uSessions {
				dB := s.SessDn + s.SessUp
				sigTxt := ""
				if p.wifiByMAC != nil {
					if wc, ok := p.wifiByMAC[strings.ToUpper(s.MAC)]; ok {
						rTag := "VF"
						if wc.Router == "we" {
							rTag = "WE"
						}
						sigTxt = fmt.Sprintf(" [%s %s %ddBm]", rTag, wc.Band, wc.RSSI)
					}
				}
				devLines.WriteString(fmt.Sprintf("\n📱 %s%s:\n%s",
					html.EscapeString(s.DeviceName),
					html.EscapeString(sigTxt),
					html.EscapeString(formatF3(dB))))
				if s.VPNLock {
					sni := s.LastSNI
					if sni == "" {
						sni = "waiting..."
					}
					devLines.WriteString(fmt.Sprintf("\n  🔒 SNI: %s (T:%d B:%d)",
						html.EscapeString(sni), s.ActiveTunnels.Load(), s.BlockedCount.Load()))
				}
			}

			sessAll := activeBytes
			if base, ok := p.userBaseUsed[uname]; ok && ust.UsedBytes >= base && (ust.UsedBytes-base) > sessAll {
				sessAll = ust.UsedBytes - base
			}
			sessLine := ""
			if dC > 1 || sessAll > activeBytes {
				sessLine = fmt.Sprintf("\n- Session All Devs:\n%s", html.EscapeString(formatF3(sessAll)))
			}
			pTag := ""
			if ust.QuotaBytes > 0 {
				pTag = fmt.Sprintf(" | %d%%", pct)
			}
			uBlock.WriteString(fmt.Sprintf("\n🟢 %s [%d Dev%s]%s%s%s%s\n- Total Quota:\n%s\n- Total Used:\n%s\n- Remaining:\n%s",
				html.EscapeString(uname),
				dC,
				pTag,
				html.EscapeString(spdBadge),
				html.EscapeString(expTag),
				devLines.String(),
				sessLine,
				html.EscapeString(formatF3(ust.QuotaBytes)),
				html.EscapeString(formatF3(ust.UsedBytes)),
				html.EscapeString(formatF3(rem)),
			))
		} else if ust.QuotaBytes > 0 && rem == 0 {
			uBlock.WriteString(fmt.Sprintf("\n⛔ %s [100%% Exhausted - Used: %s]",
				html.EscapeString(uname), html.EscapeString(formatFShort(ust.UsedBytes))))
		} else if ust.QuotaBytes == 0 {
			uBlock.WriteString(fmt.Sprintf("\n⛔ %s [Locked | 0 B]", html.EscapeString(uname)))
		} else {
			uBlock.WriteString(fmt.Sprintf("\n🔴 %s [%d%%]%s%s\n- Total Quota:\n%s\n- Total Used:\n%s\n- Remaining:\n%s",
				html.EscapeString(uname),
				pct,
				html.EscapeString(spdBadge),
				html.EscapeString(expTag),
				html.EscapeString(formatF3(ust.QuotaBytes)),
				html.EscapeString(formatF3(ust.UsedBytes)),
				html.EscapeString(formatF3(rem)),
			))
		}

		if psMode {
			pTotCnt++
			pUsedSum += ust.UsedBytes
			pRemSum += rem
			if dC > 0 {
				pOnCnt++
				pDevCnt += dC
			}
			psSB.WriteString(uBlock.String())
		} else {
			mTotCnt++
			mUsedSum += ust.UsedBytes
			mRemSum += rem
			if dC > 0 {
				mOnCnt++
				mDevCnt += dC
			}
			mainSB.WriteString(uBlock.String())
		}
	}

	dataSig := p.buildMikrotikDataSigLocked()
	devSig = devSigSB.String()
	stateSig = dataSig + "|" + devSig

	prevDataSig := ""
	if p.lastPinSig != "" {
		prevDataSig = strings.SplitN(p.lastPinSig, "|", 2)[0]
	}
	nextSeq = p.state.MikrotikSeq
	if nextSeq <= 0 || (prevDataSig != "" && dataSig != prevDataSig) {
		nextSeq = p.state.MikrotikSeq + 1
	}
	syncLine := p.buildMikrotikLineLocked(nextSeq)

	mQuotaSum := mUsedSum + mRemSum
	pQuotaSum := pUsedSum + pRemSum
	gQuotaSum := mQuotaSum + pQuotaSum
	gUsedSum := mUsedSum + pUsedSum
	gRemSum := mRemSum + pRemSum

	syncTime := p.nowCairoLocked().Format("15:04:05")

	sysHdr := fmt.Sprintf(
		"\n========\n⚡ LIVE: 🔽 %s | 🔼 %s\n🖥️ SYS: CPU %d%% | RAM %dMB | ⏱️ Up: %s\n💾 Storage: %s [#%d] | ☁️ TG: %ds | ⏳ KA: %s\n🤖 Router Self: %s",
		html.EscapeString(formatRateBits(p.wanRxBps)),
		html.EscapeString(formatRateBits(p.wanTxBps)),
		p.cpuPercent,
		freeMB,
		html.EscapeString(upStr),
		html.EscapeString(p.usbStatus),
		nextSeq,
		p.cfg.PinIntervalSec,
		html.EscapeString(formatKeepaliveLabel(p.cfg.KeepaliveTimeoutSec)),
		html.EscapeString(formatF3(p.state.SysBytes)),
	)

	mainSec := fmt.Sprintf(
		"\n========\n🌐 MAIN QUOTA (%d/%d Online | %d Devs)\n========%s\n--------\n📊 MAIN QUOTA TOTALS:\n- Total Quota:\n%s\n- Total Used:\n%s\n- Total Remaining:\n%s",
		mOnCnt, mTotCnt, mDevCnt,
		mainSB.String(),
		html.EscapeString(formatF3(mQuotaSum)),
		html.EscapeString(formatF3(mUsedSum)),
		html.EscapeString(formatF3(mRemSum)),
	)

	psSec := fmt.Sprintf(
		"\n\n========\n🎮 PLAYSTATION QUOTA (%d/%d Online | %d Devs)\n========%s\n--------\n📊 PS QUOTA TOTALS:\n- Total Quota:\n%s\n- Total Used:\n%s\n- Total Remaining:\n%s",
		pOnCnt, pTotCnt, pDevCnt,
		psSB.String(),
		html.EscapeString(formatF3(pQuotaSum)),
		html.EscapeString(formatF3(pUsedSum)),
		html.EscapeString(formatF3(pRemSum)),
	)

	pingFooter := ""
	compactPing := ""
	if p.isPingEnabledLocked() {
		pingFooter = " | 🏓 Ping: " + html.EscapeString(p.pingStr)
		compactPing = " | 🏓 " + html.EscapeString(p.pingStr)
	}

	grandSec := fmt.Sprintf(
		"\n\n========\n🌍 ALL LINE GRAND TOTAL:\n- Total Quota:\n%s\n- Total Used:\n%s\n- Total Remaining:\n%s\n--------\n🔄 Last Sync: %s%s",
		html.EscapeString(formatF3(gQuotaSum)),
		html.EscapeString(formatF3(gUsedSum)),
		html.EscapeString(formatF3(gRemSum)),
		syncTime,
		pingFooter,
	)

	fullMsg := "<code>" + html.EscapeString(syncLine) + "</code>" + sysHdr + mainSec + psSec + grandSec
	if len(fullMsg) > 3950 {
		compactFooter := fmt.Sprintf("\n--------\n🔄 Sync: %s%s", syncTime, compactPing)
		fullMsg = "<code>" + html.EscapeString(syncLine) + "</code>" + sysHdr + mainSec + psSec + compactFooter
	}
	return fullMsg, stateSig, devSig, nextSeq
}

func (p *Portal) syncPinnedMessageNow(force bool) error {
	if !p.isTelegramEnabled() {
		return nil
	}

	p.mu.Lock()
	pingEn := p.isPingEnabledLocked()
	needPing := pingEn && (p.pingStr == "..." || p.pingStr == "N/A" || p.pingStr == "OFF" || time.Since(p.lastPingTime) >= time.Duration(p.cfg.PinIntervalSec)*time.Second)
	p.mu.Unlock()
	if needPing {
		res := p.probeRealPing()
		p.mu.Lock()
		if p.isPingEnabledLocked() {
			p.pingStr = res
			p.lastPingTime = time.Now()
		}
		p.mu.Unlock()
	}

	freeMB := getSystemMemFreeMB()
	upStr := getSystemUptime()
	p.mu.Lock()
	if !p.isTelegramEnabledLocked() {
		p.mu.Unlock()
		return nil
	}
	fullMsg, stateSig, devSig, nextSeq := p.buildPinnedDashboardLocked(freeMB, upStr)
	pinID := p.state.PinMsgID
	due := force || pinID == 0 || devSig != p.lastPinDevSig ||
		(stateSig != p.lastPinSig && time.Since(p.lastPinTime) >= time.Duration(p.cfg.PinIntervalSec)*time.Second) ||
		time.Since(p.lastPinTime) >= 5*time.Minute
	p.mu.Unlock()

	if !due {
		return nil
	}

	if pinID > 0 {
		err := p.editTelegramHTML(pinID, fullMsg)
		if err == nil {
			p.mu.Lock()
			if nextSeq > p.state.MikrotikSeq {
				p.state.MikrotikSeq = nextSeq
				p.markStateDirtyLocked(false)
			}
			p.lastPinSig = stateSig
			p.lastPinDevSig = devSig
			p.lastPinTime = time.Now()
			p.pinFailCnt = 0
			p.mu.Unlock()
			return nil
		}

		lowErr := strings.ToLower(err.Error())
		if strings.Contains(lowErr, "message to edit not found") || strings.Contains(lowErr, "message_id_invalid") {
			pinID = 0
		} else {
			log.Printf("edit pinned message error: %s", redactTGError(err))
			p.mu.Lock()
			p.pinFailCnt++
			fails := p.pinFailCnt
			p.mu.Unlock()

			if fails >= 3 {
				if newID, _, ok := p.fetchPinnedMessage(); ok {
					p.mu.Lock()
					p.pinFailCnt = 0
					p.state.PinMsgID = newID
					p.markStateDirtyLocked(false)
					p.mu.Unlock()
				}
			}
			return err
		}
	}

	newID, err := p.sendTelegramRaw(fullMsg, "HTML")
	if err != nil {
		log.Printf("create pinned message error: %s", redactTGError(err))
		return sanitizeTGError(err)
	}
	p.pinTelegramMessage(newID)
	p.mu.Lock()
	p.state.PinMsgID = newID
	if nextSeq > p.state.MikrotikSeq {
		p.state.MikrotikSeq = nextSeq
	}
	p.lastPinSig = stateSig
	p.lastPinDevSig = devSig
	p.lastPinTime = time.Now()
	p.pinFailCnt = 0
	p.markStateDirtyLocked(true)
	p.mu.Unlock()
	return nil
}

// --- Background Telegram Workers ---

func (p *Portal) telegramAlertLoop() {
	for {
		p.mu.Lock()
		enabled := p.isTelegramEnabledLocked()
		hasItems := len(p.tgPending) > 0
		p.mu.Unlock()

		if !enabled || !hasItems {
			<-p.tgAlertCh
			continue
		}

		for {
			p.mu.Lock()
			if !p.isTelegramEnabledLocked() || len(p.tgPending) == 0 {
				p.mu.Unlock()
				break
			}
			msg := p.tgPending[0]
			p.mu.Unlock()

			if _, err := p.sendTelegramRaw(msg, ""); err != nil {
				log.Printf("telegram alert retry in 5s: %s", redactTGError(err))
				time.Sleep(5 * time.Second)
				break
			}

			p.mu.Lock()
			if len(p.tgPending) > 0 && p.tgPending[0] == msg {
				p.tgPending = p.tgPending[1:]
			}
			p.mu.Unlock()
			time.Sleep(350 * time.Millisecond)
		}
	}
}

func (p *Portal) telegramPinLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		forced := false
		select {
		case <-p.tgPinCh:
			forced = true
		case <-p.tgReloadCh:
			forced = true
		case <-ticker.C:
		}
		_ = p.syncPinnedMessageNow(forced)
	}
}

func (p *Portal) buildStatusReport() string {
	freeMB := getSystemMemFreeMB()
	p.mu.Lock()
	defer p.mu.Unlock()

	var names []string
	seen := make(map[string]bool)
	for _, n := range p.state.UserOrder {
		if _, ok := p.state.Users[n]; ok {
			names = append(names, n)
			seen[n] = true
		}
	}
	var rest []string
	for k := range p.state.Users {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	names = append(names, rest...)

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("DOCARA-Lite %s (SEQ=%d | KA=%s | %s)\n",
		appVersion, p.state.MikrotikSeq, formatKeepaliveLabel(p.cfg.KeepaliveTimeoutSec), p.usbStatus))
	pingPart := ""
	if p.isPingEnabledLocked() {
		pingPart = " | 🏓 " + p.pingStr
	}
	sb.WriteString(fmt.Sprintf("🕒 Cairo: %s%s | CPU %d%% | RAM %dMB\n",
		p.nowCairoLocked().Format("2006-01-02 15:04:05"), pingPart, p.cpuPercent, freeMB))
	sb.WriteString("========================\n")
	for _, n := range names {
		u := p.state.Users[n]
		ucfg := p.usersCfg[n]
		var rem uint64
		if u.QuotaBytes > u.UsedBytes {
			rem = u.QuotaBytes - u.UsedBytes
		}
		online := 0
		for _, s := range p.sessions {
			if s.Username == n {
				online++
			}
		}
		expired, expRemSec, expAt, expPending, _ := p.getUserExpiryInfoLocked(n)
		mark := "OFF"
		if ucfg.Disabled {
			mark = "DISABLED"
		} else if expired {
			mark = "EXPIRED"
		} else if online > 0 {
			mark = fmt.Sprintf("ON:%d", online)
		}
		tag := ""
		if isPSUser(n, ucfg) {
			tag = " [VPN]"
		}
		expLine := ""
		if expAt > 0 {
			dt := toCairo(time.Unix(expAt, 0).UTC()).Format("2006-01-02 15:04")
			if expired {
				expLine = fmt.Sprintf("\n  Exp:  EXPIRED (%s)", dt)
			} else if expRemSec > 0 {
				expLine = fmt.Sprintf("\n  Exp:  %s (%s)", dt, formatDurationCompact(expRemSec))
			}
		} else if expPending && ucfg.DurationSec > 0 {
			expLine = fmt.Sprintf("\n  Exp:  %s (starts 1st login)", formatDurationCompact(ucfg.DurationSec))
		}
		sb.WriteString(fmt.Sprintf("%s%s [%s]\n  Used: %s\n  Rem:  %s / %s%s\n",
			n, tag, mark, formatExact(u.UsedBytes), formatExact(rem), formatShort(u.QuotaBytes), expLine))
	}
	return sb.String()
}

func (p *Portal) buildDevicesReport() string {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.sessions) == 0 {
		return "لا توجد أجهزة متصلة حالياً."
	}
	var list []*Session
	for _, s := range p.sessions {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Username == list[j].Username {
			return list[i].IP < list[j].IP
		}
		return list[i].Username < list[j].Username
	})

	now := time.Now()
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("الأجهزة المتصلة (%d) | Keepalive: %s\n------------------------\n",
		len(list), formatKeepaliveLabel(p.cfg.KeepaliveTimeoutSec)))
	for _, s := range list {
		vpnInfo := ""
		if s.VPNLock {
			sni := s.LastSNI
			if sni == "" {
				sni = "none"
			}
			vpnInfo = fmt.Sprintf(" | VPN:%s (T:%d B:%d)", sni, s.ActiveTunnels.Load(), s.BlockedCount.Load())
		}
		lastSeen := s.LastSeen
		if lastSeen.IsZero() {
			lastSeen = s.LoginTime
		}
		idleSec := int(now.Sub(lastSeen).Seconds())
		if idleSec < 0 {
			idleSec = 0
		}
		sb.WriteString(fmt.Sprintf("%s (%s) | %s | %s%s\n  Session: %s | ↓ %s | Up: %s | Idle: %s\n",
			s.Username, s.DeviceName, s.IP, s.MAC, vpnInfo,
			formatShort(s.SessDn+s.SessUp), formatRate(s.RateDnBps),
			formatUptime(now.Sub(s.LoginTime)), formatIdleSec(idleSec)))
	}
	return sb.String()
}

func (p *Portal) telegramPollLoop() {
	type tgResp struct {
		OK     bool `json:"ok"`
		Result []struct {
			UpdateID int64 `json:"update_id"`
			Message  *struct {
				Date int64 `json:"date"`
				Chat struct {
					ID int64 `json:"id"`
				} `json:"chat"`
				Text string `json:"text"`
			} `json:"message"`
		} `json:"result"`
	}

	var activeTok string
	var activeCID int64
	bootCutoff := time.Now().Unix() - 15
	skipUnsyncedBacklog := false

	for {
		tok, cid := p.getTelegramCreds()
		if tok == "" || cid == 0 {
			activeTok = ""
			activeCID = 0
			select {
			case <-p.tgReloadCh:
			case <-time.After(5 * time.Second):
			}
			continue
		}

		if tok != activeTok || cid != activeCID {
			activeTok = tok
			activeCID = cid
			p.mu.Lock()
			nowU, synced := p.nowUTCLocked()
			bootCutoff = nowU.Unix() - 5
			skipUnsyncedBacklog = !synced && bootCutoff <= 1700000000
			p.tgOffset = 0
			p.mu.Unlock()
		}

		p.mu.Lock()
		curOffset := p.tgOffset
		p.mu.Unlock()

		u := fmt.Sprintf("%s/getUpdates?timeout=15&offset=%d", tgAPIBaseFor(tok), curOffset)
		resp, err := p.tgClient.Get(u)
		if err != nil {
			select {
			case <-p.tgReloadCh:
			case <-time.After(5 * time.Second):
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()

		nowTok, nowCID := p.getTelegramCreds()
		if nowTok != tok || nowCID != cid {
			continue
		}

		var tr tgResp
		if err := json.Unmarshal(body, &tr); err != nil || !tr.OK {
			select {
			case <-p.tgReloadCh:
			case <-time.After(5 * time.Second):
			}
			continue
		}
		if skipUnsyncedBacklog {
			// Advance past pre-reboot queued commands when the router clock is still at 1970
			skipUnsyncedBacklog = false
			for _, upd := range tr.Result {
				p.mu.Lock()
				p.tgOffset = upd.UpdateID + 1
				p.mu.Unlock()
			}
			continue
		}
		for _, upd := range tr.Result {
			p.mu.Lock()
			p.tgOffset = upd.UpdateID + 1
			p.mu.Unlock()
			if upd.Message == nil || upd.Message.Chat.ID != cid {
				continue
			}
			if bootCutoff > 1700000000 && upd.Message.Date > 0 && upd.Message.Date < bootCutoff {
				continue
			}
			p.handleTelegramCmd(strings.TrimSpace(upd.Message.Text))
		}
	}
}

func (p *Portal) handleTelegramCmd(cmd string) {
	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		return
	}
	baseCmd := strings.ToLower(strings.Split(parts[0], "@")[0])
	switch baseCmd {
	case "/status":
		_, _ = p.sendTelegramRaw(p.buildStatusReport(), "")
	case "/devices", "/online":
		_, _ = p.sendTelegramRaw(p.buildDevicesReport(), "")
	case "/wifi":
		p.mu.Lock()
		list := p.getSortedWiFiClientsLocked()
		p.mu.Unlock()
		if len(list) == 0 {
			_, _ = p.sendTelegramRaw("لم يتم رصد أجهزة واي فاي حالياً.", "")
			return
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("📶 أجهزة الواي فاي على الراوترين (%d):\n", len(list)))
		for _, c := range list {
			rName := "VF"
			if c.Router == "we" {
				rName = "WE"
			}
			sb.WriteString(fmt.Sprintf("• [%s %s] %s (%s) | %d dBm | %.0fM\n",
				rName, c.Band, c.DeviceName, c.IP, c.RSSI, float64(c.TXRateKbps)/1000.0))
		}
		_, _ = p.sendTelegramRaw(sb.String(), "")
	case "/events":
		p.mu.Lock()
		n := len(p.events)
		start := n - 12
		if start < 0 {
			start = 0
		}
		var sb strings.Builder
		sb.WriteString("📜 آخر الأحداث (توقيت القاهرة):\n")
		for i := n - 1; i >= start; i-- {
			ev := p.events[i]
			tPart := ev.Time
			if len(tPart) >= 19 {
				tPart = tPart[11:19]
			}
			sb.WriteString(fmt.Sprintf("• [%s][%s] %s\n", tPart, strings.ToUpper(ev.Router), ev.Message))
		}
		p.mu.Unlock()
		_, _ = p.sendTelegramRaw(sb.String(), "")
	case "/pin":
		if err := p.syncPinnedMessageNow(true); err != nil {
			_, _ = p.sendTelegramRaw("❌ فشل التحديث: "+err.Error(), "")
		} else {
			_, _ = p.sendTelegramRaw("✅ تم تحديث الرسالة المثبتة فوراً.", "")
		}
	case "/sync":
		p.mu.Lock()
		p.markMTDirtyLocked(true, false)
		p.markStateDirtyLocked(false)
		p.mu.Unlock()
		p.flushDirtySync(false)
		p.mu.Lock()
		seq := p.state.MikrotikSeq
		failed := p.mtDirty || p.stateDirty
		p.mu.Unlock()
		p.triggerPinUpdate()
		if failed {
			_, _ = p.sendTelegramRaw("Sync failed on Vault/USB. Try /heal to repair USB.", "")
		} else {
			_, _ = p.sendTelegramRaw(fmt.Sprintf("Synced docara_a.txt & docara_b.txt (SEQ=%d)", seq), "")
		}
	case "/heal":
		msg, err := p.vaultHeal()
		if err != nil {
			_, _ = p.sendTelegramRaw("Vault Heal Error: "+err.Error(), "")
			return
		}
		p.flushDirtySync(false)
		p.triggerPinUpdate()
		_, _ = p.sendTelegramRaw("✅ "+msg, "")
	case "/ping":
		if len(parts) == 1 {
			p.mu.Lock()
			en := p.isPingEnabledLocked()
			cur := p.pingStr
			p.mu.Unlock()
			st := "مفعّل ✓ (" + cur + ")"
			if !en {
				st = "معطّل (OFF)"
			}
			_, _ = p.sendTelegramRaw("🏓 حالة بينج التليجرام: "+st+"\nUsage: /ping on | /ping off", "")
			return
		}
		mode := strings.ToLower(parts[1])
		if mode != "on" && mode != "off" {
			_, _ = p.sendTelegramRaw("Usage: /ping on | /ping off", "")
			return
		}
		en := mode == "on"
		p.mu.Lock()
		p.cfg.TelegramPingEnabled = boolPtr(en)
		if !en {
			p.pingStr = "OFF"
		} else {
			p.pingStr = "..."
			p.lastPingTime = time.Time{}
		}
		p.logEventLocked("vf", "portal", "ok", "تغيير حالة بينج التليجرام عبر البوت: "+strings.ToUpper(mode), "")
		p.markConfigDirtyLocked(true)
		p.mu.Unlock()
		p.wakePingLoop()
		p.triggerPinUpdate()
		if en {
			_, _ = p.sendTelegramRaw("🏓 تم تشغيل بينج التليجرام بدقة عالية ✓ (سيظهر في التحديث التالي للمثبتة)", "")
		} else {
			_, _ = p.sendTelegramRaw("🏓 تم إيقاف قياس وإظهار البينج في رسائل التليجرام بالكامل ✓", "")
		}
	case "/leds":
		vfOn, vfActive, vfTotal := p.readLocalVFLedStatus()
		vfTxt := fmt.Sprintf("مطفية بالكامل (%d/%d)", vfActive, vfTotal)
		if vfOn {
			vfTxt = fmt.Sprintf("منوّرة (%d/%d لمبة نشطة)", vfActive, vfTotal)
		}
		_, _ = p.sendTelegramRaw(fmt.Sprintf(
			"💡 حالة لمبات الراوترين (قراءة هاردوير حية):\n• Vodafone H1601P: %s (التحكم بالزرار الفعلي فقط)\n• WE F670L: الإطفاء البرمجي معطّل لحماية خط الفايبر (LOS)",
			vfTxt), "")
	case "/extend":
		if len(parts) < 3 || len(parts) > 4 {
			_, _ = p.sendTelegramRaw("Usage:\n/extend <user> <days> [hours]\n/extend <user> clear", "")
			return
		}
		uname := parts[1]
		arg := strings.ToLower(parts[2])
		p.mu.Lock()
		ucfg, okC := p.usersCfg[uname]
		ust, okS := p.state.Users[uname]
		if !okC || !okS {
			p.mu.Unlock()
			_, _ = p.sendTelegramRaw("User not found: "+uname, "")
			return
		}
		if arg == "clear" || arg == "0" {
			ucfg.DurationSec = 0
			ucfg.StartOnFirstLogin = false
			p.usersCfg[uname] = ucfg
			ust.ExpiresAt = 0
			ust.TimeActivatedAt = 0
			p.markConfigDirtyLocked(false)
			p.markStateDirtyLocked(true)
			p.mu.Unlock()
			p.triggerPinUpdate()
			_, _ = p.sendTelegramRaw("⏳ Cleared time limit for "+uname+" (unlimited duration)", "")
			return
		}
		days, err1 := strconv.ParseFloat(parts[2], 64)
		hours := 0.0
		var err2 error
		if len(parts) == 4 {
			hours, err2 = strconv.ParseFloat(parts[3], 64)
		}
		if err1 != nil || err2 != nil || !isFinite(days) || !isFinite(hours) || math.Abs(days) > 36500 || math.Abs(hours) > 876000 {
			p.mu.Unlock()
			_, _ = p.sendTelegramRaw("Invalid days/hours number", "")
			return
		}
		now, clockOK := p.isClockValidForExpiryLocked()
		if !clockOK {
			p.mu.Unlock()
			_, _ = p.sendTelegramRaw("Clock not synced yet — wait for NTP sync", "")
			return
		}
		addSec := int64(math.Round(days*86400.0 + hours*3600.0))
		base := ust.ExpiresAt
		if base < now.Unix() {
			base = now.Unix()
		}
		ust.ExpiresAt = base + addSec
		if ust.TimeActivatedAt == 0 {
			ust.TimeActivatedAt = now.Unix()
		}
		if ucfg.DurationSec == 0 && addSec > 0 {
			ucfg.DurationSec = addSec
			p.usersCfg[uname] = ucfg
		}
		expCairo := toCairo(time.Unix(ust.ExpiresAt, 0).UTC()).Format("2006-01-02 15:04")
		p.markConfigDirtyLocked(false)
		p.markStateDirtyLocked(true)
		p.mu.Unlock()
		p.triggerPinUpdate()
		_, _ = p.sendTelegramRaw(fmt.Sprintf("⏳ Extended %s -> expires %s (Cairo)", uname, expCairo), "")
	case "/keepalive":
		if len(parts) == 1 {
			p.mu.Lock()
			ka := p.cfg.KeepaliveTimeoutSec
			p.mu.Unlock()
			_, _ = p.sendTelegramRaw(fmt.Sprintf("Current Keepalive Timeout: %s\nUsage: /keepalive <seconds> (0 or off = disable, 5..86400)",
				formatKeepaliveLabel(ka)), "")
			return
		}
		if len(parts) != 2 {
			_, _ = p.sendTelegramRaw("Usage: /keepalive <seconds> (0 or off = disable, 5..86400)", "")
			return
		}
		arg := strings.ToLower(strings.TrimSpace(parts[1]))
		var sec int
		if arg == "off" || arg == "0" {
			sec = 0
		} else {
			v, err := strconv.Atoi(arg)
			if err != nil || v < 5 || v > 86400 {
				_, _ = p.sendTelegramRaw("Invalid keepalive value. Use 0/off or 5..86400 seconds.", "")
				return
			}
			sec = v
		}
		p.mu.Lock()
		oldKA := p.cfg.KeepaliveTimeoutSec
		p.cfg.KeepaliveTimeoutSec = sec
		if sec > 0 && (oldKA == 0 || sec < oldKA) {
			now := time.Now()
			for _, s := range p.sessions {
				s.LastSeen = now
				s.LastProbe = now
			}
		}
		p.markConfigDirtyLocked(true)
		p.mu.Unlock()
		p.triggerPinUpdate()
		_, _ = p.sendTelegramRaw(fmt.Sprintf("Keepalive Timeout updated -> %s", formatKeepaliveLabel(sec)), "")
	case "/disable", "/enable":
		if len(parts) != 2 {
			_, _ = p.sendTelegramRaw("Usage: "+baseCmd+" <user>", "")
			return
		}
		uname := parts[1]
		dis := baseCmd == "/disable"
		var upMap, dnMap map[string]uint64
		if dis {
			upMap, dnMap = p.readAcctCounters()
		}
		p.mu.Lock()
		ucfg, ok := p.usersCfg[uname]
		if !ok {
			p.mu.Unlock()
			_, _ = p.sendTelegramRaw("User not found: "+uname, "")
			return
		}
		ucfg.Disabled = dis
		p.usersCfg[uname] = ucfg
		kicked := 0
		if dis {
			var ips []string
			for ip, s := range p.sessions {
				if s.Username == uname {
					ips = append(ips, ip)
				}
			}
			for _, ip := range ips {
				p.endSessionLocked(ip, "user disabled", true, upMap, dnMap)
				kicked++
			}
			p.logEventLocked("vf", "portal", "warn", fmt.Sprintf("تعطيل الحساب عبر تليجرام: %s", uname), fmt.Sprintf("فصل %d جهاز", kicked))
		} else {
			p.logEventLocked("vf", "portal", "ok", fmt.Sprintf("تشغيل الحساب عبر تليجرام: %s", uname), "")
		}
		p.markConfigDirtyLocked(false)
		p.markStateDirtyLocked(true)
		p.mu.Unlock()
		p.drainFW()
		p.triggerPinUpdate()
		if dis {
			_, _ = p.sendTelegramRaw(fmt.Sprintf("⏸️ تم تعطيل الحساب %s (فصل %d جهاز).", uname, kicked), "")
		} else {
			_, _ = p.sendTelegramRaw(fmt.Sprintf("▶️ تم إعادة تشغيل الحساب %s.", uname), "")
		}
	case "/add":
		if len(parts) != 3 {
			_, _ = p.sendTelegramRaw("Usage: /add <user> <gb>", "")
			return
		}
		gb, err := strconv.ParseFloat(parts[2], 64)
		if err != nil || !isFinite(gb) || math.Abs(gb) > maxQuotaGB {
			_, _ = p.sendTelegramRaw("Invalid GB number", "")
			return
		}
		var newQuota uint64
		var quotaOverflow bool
		upMap, dnMap := p.readAcctCounters()
		p.mu.Lock()
		u, ok := p.state.Users[parts[1]]
		if ok {
			nq, validQ := safeAddQuotaBytes(u.QuotaBytes, gb)
			if !validQ {
				quotaOverflow = true
			} else {
				u.QuotaBytes = nq
				newQuota = u.QuotaBytes
			}
			if !quotaOverflow {
				if ucfg, ex := p.usersCfg[parts[1]]; ex {
					ucfg.QuotaGB = math.Round((float64(u.QuotaBytes)/float64(gbBytes))*1000) / 1000
					p.usersCfg[parts[1]] = ucfg
					p.markConfigDirtyLocked(false)
				}
				p.syncUserBudgetLocked(parts[1])
				if u.UsedBytes >= u.QuotaBytes {
					var kickIPs []string
					for ip, s := range p.sessions {
						if s.Username == parts[1] {
							kickIPs = append(kickIPs, ip)
						}
					}
					for _, ip := range kickIPs {
						p.endSessionLocked(ip, "traffic limit reached", true, upMap, dnMap)
					}
				}
				p.logEventLocked("vf", "portal", "ok", fmt.Sprintf("تعديل باقة %s عبر تليجرام (%+.2f GB)", parts[1], gb), "")
				p.markMTDirtyLocked(false, false)
				p.markStateDirtyLocked(true)
			}
		}
		p.mu.Unlock()
		p.drainFW()
		if quotaOverflow {
			_, _ = p.sendTelegramRaw("Quota value out of safe bounds", "")
			return
		}
		if !ok {
			_, _ = p.sendTelegramRaw("User not found: "+parts[1], "")
			return
		}
		p.triggerPinUpdate()
		_, _ = p.sendTelegramRaw(fmt.Sprintf("Updated %s quota: %s", parts[1], formatExact(newQuota)), "")
	case "/reset":
		if len(parts) != 2 {
			_, _ = p.sendTelegramRaw("Usage: /reset <user>", "")
			return
		}
		p.mu.Lock()
		u, ok := p.state.Users[parts[1]]
		if ok {
			u.UsedBytes = 0
			u.UsedUpBytes = 0
			u.UsedDnBytes = 0
			delete(p.userBaseUsed, parts[1])
			p.syncUserBudgetLocked(parts[1])
			p.logEventLocked("vf", "portal", "ok", fmt.Sprintf("تصفير استهلاك %s عبر تليجرام", parts[1]), "")
			p.markMTDirtyLocked(true, false)
			p.markStateDirtyLocked(true)
		}
		p.mu.Unlock()
		if !ok {
			_, _ = p.sendTelegramRaw("User not found: "+parts[1], "")
			return
		}
		p.triggerPinUpdate()
		_, _ = p.sendTelegramRaw("Reset usage for "+parts[1], "")
	case "/kick":
		if len(parts) != 2 {
			_, _ = p.sendTelegramRaw("Usage: /kick <user|ip>", "")
			return
		}
		tgt := parts[1]
		count := 0
		upMap, dnMap := p.readAcctCounters()
		p.mu.Lock()
		cookiesCleared := false
		if _, ok := p.sessions[tgt]; ok {
			if p.endSessionLocked(tgt, "telegram kick", true, upMap, dnMap) != nil {
				count = 1
				cookiesCleared = true
			}
		} else {
			var ips []string
			for ip, s := range p.sessions {
				if s.Username == tgt {
					ips = append(ips, ip)
				}
			}
			for _, ip := range ips {
				p.endSessionLocked(ip, "telegram kick", true, upMap, dnMap)
				count++
			}
			before := len(p.state.Cookies)
			p.eraseCookiesByUserLocked(tgt)
			cookiesCleared = count > 0 || len(p.state.Cookies) < before
		}
		p.markStateDirtyLocked(true)
		p.mu.Unlock()
		p.drainFW()
		if count > 0 {
			p.triggerPinUpdate()
		}
		suffix := ""
		if cookiesCleared {
			suffix = " (cookies cleared)"
		}
		_, _ = p.sendTelegramRaw(fmt.Sprintf("Kicked %d device(s) for %s%s", count, tgt, suffix), "")
	case "/vpnlock":
		if len(parts) != 3 {
			_, _ = p.sendTelegramRaw("Usage: /vpnlock <user> on|off", "")
			return
		}
		mode := strings.ToLower(parts[2])
		if mode != "on" && mode != "off" {
			_, _ = p.sendTelegramRaw("Usage: /vpnlock <user> on|off", "")
			return
		}
		enable := mode == "on"
		upMap, dnMap := p.readAcctCounters()
		p.mu.Lock()
		ucfg, ok := p.usersCfg[parts[1]]
		if ok {
			ucfg.VPNLock = enable
			p.usersCfg[parts[1]] = ucfg
			p.applyUserVPNLockLiveLocked(parts[1], enable, upMap, dnMap)
			p.markConfigDirtyLocked(true)
		}
		p.mu.Unlock()
		p.drainFW()
		if !ok {
			_, _ = p.sendTelegramRaw("User not found: "+parts[1], "")
			return
		}
		p.triggerPinUpdate()
		_, _ = p.sendTelegramRaw(fmt.Sprintf("VPN SNI Lock for %s -> %v", parts[1], enable), "")
	case "/speed":
		if len(parts) != 4 {
			_, _ = p.sendTelegramRaw("Usage: /speed <user> <down_mbps> <up_mbps> (0 = unlimited)", "")
			return
		}
		dn, err1 := strconv.ParseFloat(parts[2], 64)
		up, err2 := strconv.ParseFloat(parts[3], 64)
		if err1 != nil || err2 != nil || dn < 0 || up < 0 {
			_, _ = p.sendTelegramRaw("Invalid speed values", "")
			return
		}
		upMap, dnMap := p.readAcctCounters()
		p.mu.Lock()
		ucfg, ok := p.usersCfg[parts[1]]
		if ok {
			ucfg.DownMbps = dn
			ucfg.UpMbps = up
			p.usersCfg[parts[1]] = ucfg
			p.syncUserQoSLocked(parts[1], upMap, dnMap)
			p.markConfigDirtyLocked(true)
		}
		p.mu.Unlock()
		p.drainFW()
		if !ok {
			_, _ = p.sendTelegramRaw("User not found: "+parts[1], "")
			return
		}
		p.triggerPinUpdate()
		_, _ = p.sendTelegramRaw(fmt.Sprintf("Speed limit for %s -> Down: %.2f Mbps | Up: %.2f Mbps", parts[1], dn, up), "")
	default:
		_, _ = p.sendTelegramRaw(
			"🤖 أوامر DOCARA-Lite "+appVersion+":\n"+
				"/status — ملخص الأرصدة والصلاحية والنظام\n"+
				"/devices أو /online — الأجهزة المتصلة حالياً\n"+
				"/wifi — أجهزة الواي فاي على الراوترين بقوة الإشارة\n"+
				"/events — آخر 12 حدث بتوقيت القاهرة\n"+
				"/pin — تحديث الرسالة المثبتة فوراً\n"+
				"/sync — مزامنة ملفي A/B على الخزنة\n"+
				"/heal — إصلاح الفلاشة عبر WE\n"+
				"/ping <on|off> — تشغيل أو إيقاف البينج في تليجرام\n"+
				"/leds — قراءة حالة لمبات فودافون الحية\n"+
				"/extend <user> <days> [hrs] — تمديد الصلاحية الزمنية\n"+
				"/keepalive <sec|off> — ضبط مهلة الخمول\n"+
				"/disable <user> — تعطيل حساب مؤقتاً\n"+
				"/enable <user> — إعادة تشغيل حساب\n"+
				"/add <user> <gb> — زيادة أو خصم جيجابايت\n"+
				"/reset <user> — تصفير استهلاك حساب\n"+
				"/kick <user|ip> — فصل جهاز أو حساب\n"+
				"/vpnlock <user> on|off — قفل VPN SNI\n"+
				"/speed <user> <dn> <up> — تحديد السرعة", "")
	}
}
