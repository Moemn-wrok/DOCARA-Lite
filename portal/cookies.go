// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	hotspotCookieTTL  = 365 * 24 * time.Hour
	hotspotHTTPCookie = "docara_hs_cookie"
)

type HotspotCookie struct {
	Token      string    `json:"token"`
	MAC        string    `json:"mac"`
	Username   string    `json:"username"`
	DeviceName string    `json:"device_name"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func isClockSane(t time.Time) bool {
	return t.Year() >= 2024
}

func computeCookieExpiry(now time.Time, prev time.Time) time.Time {
	if isClockSane(now) {
		exp := now.Add(hotspotCookieTTL)
		if prev.After(exp) {
			return prev
		}
		return exp
	}
	if isClockSane(prev) {
		return prev
	}
	return time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
}

func newHotspotToken() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		log.Printf("crypto/rand.Read failed generating hotspot token: %v", err)
		return ""
	}
	return hex.EncodeToString(b)
}

func inSameSubnet24(ipStr, routerIPStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	rip := net.ParseIP(strings.TrimSpace(routerIPStr)).To4()
	if ip == nil || rip == nil {
		return false
	}
	if ip[3] == 0 || ip[3] == 255 {
		return false
	}
	return ip[0] == rip[0] && ip[1] == rip[1] && ip[2] == rip[2]
}

func (p *Portal) ensureCookieMapLocked() {
	if p.state.Cookies == nil {
		p.state.Cookies = make(map[string]*HotspotCookie)
	}
}

func (p *Portal) grantCookieLocked(uname, mac, devName string) string {
	p.ensureCookieMapLocked()
	m := strings.ToUpper(strings.TrimSpace(mac))
	if m == "" {
		return ""
	}
	now, _ := p.nowUTCLocked()
	tok := newHotspotToken()
	var prevExp time.Time
	if old, ok := p.state.Cookies[m]; ok && old != nil {
		prevExp = old.ExpiresAt
		if old.Username == uname && old.Token != "" {
			tok = old.Token
		}
	}
	if tok == "" {
		return ""
	}
	p.state.Cookies[m] = &HotspotCookie{
		Token:      tok,
		MAC:        m,
		Username:   uname,
		DeviceName: devName,
		CreatedAt:  now,
		ExpiresAt:  computeCookieExpiry(now, prevExp),
	}
	p.stateDirty = true
	return tok
}

func (p *Portal) eraseCookieByMACLocked(mac string) {
	if p.state.Cookies == nil {
		return
	}
	m := strings.ToUpper(strings.TrimSpace(mac))
	if _, ok := p.state.Cookies[m]; ok {
		delete(p.state.Cookies, m)
		p.stateDirty = true
	}
}

func (p *Portal) eraseCookiesByUserLocked(uname string) {
	if p.state.Cookies == nil {
		return
	}
	for m, ck := range p.state.Cookies {
		if ck == nil || ck.Username == uname {
			delete(p.state.Cookies, m)
			p.stateDirty = true
		}
	}
}

func (p *Portal) isBypassMACLocked(mac string) bool {
	m := strings.ToUpper(strings.TrimSpace(mac))
	for _, b := range p.cfg.BypassMACs {
		if strings.EqualFold(strings.TrimSpace(b), m) {
			return true
		}
	}
	return false
}

func (p *Portal) enforceSharedLimitLocked(uname, excludeIP string, upMap, dnMap map[string]uint64) {
	ucfg, _, _, _, ok := p.lookupAccountLocked(uname)
	if !ok || ucfg.SharedUsers <= 0 {
		return
	}
	var userSessions []*Session
	for _, s := range p.sessions {
		if s.Username == uname && s.IP != excludeIP {
			userSessions = append(userSessions, s)
		}
	}
	if len(userSessions) >= ucfg.SharedUsers {
		sort.Slice(userSessions, func(i, j int) bool {
			return userSessions[i].LoginTime.Before(userSessions[j].LoginTime)
		})
		for i := 0; i <= len(userSessions)-ucfg.SharedUsers; i++ {
			old := userSessions[i]
			p.endSessionLocked(old.IP, "shared-users limit", true, upMap, dnMap)
		}
	}
}

func setHotspotHTTPCookie(w http.ResponseWriter, token string) {
	if token == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     hotspotHTTPCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(hotspotCookieTTL.Seconds()),
	})
}

func clearHotspotHTTPCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     hotspotHTTPCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
}

func (p *Portal) tryHTTPCookieLogin(w http.ResponseWriter, r *http.Request, ip string) bool {
	c, err := r.Cookie(hotspotHTTPCookie)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	tok := strings.TrimSpace(c.Value)

	mac := lookupMAC(ip)
	if mac == "" {
		if p.dryRun {
			mac = "00:00:00:00:00:01"
		} else {
			return false
		}
	}
	macUp := strings.ToUpper(strings.TrimSpace(mac))
	p.lookupAndCacheDeviceName(macUp)
	upMap, dnMap := p.readAcctCounters()

	p.mu.Lock()
	if sess, active := p.sessions[ip]; active {
		sess.LastSeen = time.Now()
		p.mu.Unlock()
		return true
	}
	if p.isBypassMACLocked(macUp) {
		p.mu.Unlock()
		return false
	}

	var matched *HotspotCookie
	var matchedKey string
	now, _ := p.nowUTCLocked()
	saneClock := isClockSane(now)
	for m, ck := range p.state.Cookies {
		if ck == nil {
			delete(p.state.Cookies, m)
			p.stateDirty = true
			continue
		}
		if saneClock && !ck.ExpiresAt.IsZero() && now.After(ck.ExpiresAt) {
			delete(p.state.Cookies, m)
			p.stateDirty = true
			continue
		}
		if ck.Token != "" && subtle.ConstantTimeCompare([]byte(ck.Token), []byte(tok)) == 1 {
			matched = ck
			matchedKey = m
		}
	}
	if matched == nil {
		p.mu.Unlock()
		clearHotspotHTTPCookie(w)
		return false
	}

	if p.isBlockedMACLocked(macUp) {
		p.mu.Unlock()
		return false
	}
	uname := matched.Username
	ucfg, _, _, isVoucher, ok := p.lookupAccountLocked(uname)
	if !ok {
		p.eraseCookiesByUserLocked(uname)
		p.markStateDirtyLocked(false)
		p.mu.Unlock()
		clearHotspotHTTPCookie(w)
		return false
	}
	if ucfg.Disabled {
		p.mu.Unlock()
		return false
	}
	if p.isAccountQuotaExhaustedLocked(uname) {
		p.mu.Unlock()
		return false
	}
	if expired, _, _, _, _ := p.getUserExpiryInfoLocked(uname); expired {
		p.mu.Unlock()
		return false
	}

	if matchedKey != "" && !strings.EqualFold(matchedKey, macUp) {
		delete(p.state.Cookies, matchedKey)
		p.stateDirty = true
	}

	for oldIP, s := range p.sessions {
		if strings.EqualFold(s.MAC, macUp) && oldIP != ip {
			p.endSessionLocked(oldIP, "ip changed", false, upMap, dnMap)
		}
	}
	p.enforceSharedLimitLocked(uname, ip, upMap, dnMap)
	sess := p.startSessionLocked(uname, ip, macUp)
	newTok := p.grantCookieLocked(uname, macUp, sess.DeviceName)
	p.markStateDirtyLocked(true)
	p.mu.Unlock()

	p.drainFW()
	setHotspotHTTPCookie(w, newTok)
	if !isVoucher {
		p.triggerPinUpdate()
	}
	log.Printf("HTTP-Cookie auto-login: user=%s dev=%s ip=%s mac=%s", sess.Username, sess.DeviceName, sess.IP, sess.MAC)
	return true
}

func (p *Portal) keepaliveLoop() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()

	type probeTarget struct {
		ip   string
		mac  string
		sess *Session
	}
	type probeResult struct {
		ip    string
		mac   string
		sess  *Session
		alive bool
	}

	for range t.C {
		if p.dryRun {
			continue
		}

		now := time.Now()
		p.mu.Lock()
		kaSec := p.cfg.KeepaliveTimeoutSec
		if kaSec <= 0 {
			p.mu.Unlock()
			continue
		}
		routerIP := p.cfg.RouterIP
		lanIface := p.cfg.LanIface
		kaDur := time.Duration(kaSec) * time.Second
		probeInt := kaDur / 3
		if probeInt > 5*time.Second {
			probeInt = 5 * time.Second
		}
		if probeInt < 2*time.Second {
			probeInt = 2 * time.Second
		}

		var targets []probeTarget
		for ip, s := range p.sessions {
			if s.LastSeen.IsZero() {
				s.LastSeen = s.LoginTime
			}
			if now.Sub(s.LastSeen) >= probeInt && now.Sub(s.LastProbe) >= probeInt {
				s.LastProbe = now
				targets = append(targets, probeTarget{ip: ip, mac: s.MAC, sess: s})
			}
		}
		p.mu.Unlock()

		if len(targets) == 0 {
			continue
		}

		results := make([]probeResult, len(targets))
		var wg sync.WaitGroup
		for i, tgt := range targets {
			wg.Add(1)
			go func(idx int, pt probeTarget) {
				defer wg.Done()
				ok := p.probeHostAlive(pt.ip, pt.mac, routerIP, lanIface)
				results[idx] = probeResult{ip: pt.ip, mac: pt.mac, sess: pt.sess, alive: ok}
			}(i, tgt)
		}
		wg.Wait()

		var flushedIPs []string
		changed := false
		regChanged := false // keepalive-pin
		needCounters := false
		for _, res := range results {
			if !res.alive {
				needCounters = true
				break
			}
		}
		var upMap, dnMap map[string]uint64
		if needCounters {
			upMap, dnMap = p.readAcctCounters()
		}

		p.mu.Lock()
		curKaSec := p.cfg.KeepaliveTimeoutSec
		curKaDur := time.Duration(curKaSec) * time.Second
		checkTime := time.Now()

		for _, res := range results {
			curSess, ok := p.sessions[res.ip]
			if !ok || curSess != res.sess {
				continue
			}
			if res.alive {
				curSess.LastSeen = checkTime
				continue
			}
			if curKaSec > 0 && checkTime.Sub(curSess.LastSeen) >= curKaDur {
				idleSec := int(checkTime.Sub(curSess.LastSeen).Seconds())
				uname := curSess.Username
				devName := curSess.DeviceName
				if _, isReg := p.usersCfg[uname]; isReg { // keepalive-pin
					regChanged = true
				} else {
					p.markVouchersDirtyLocked(false)
				}
				p.endSessionLocked(res.ip, "keepalive timeout", true, upMap, dnMap)
				flushedIPs = append(flushedIPs, res.ip)
				changed = true
				log.Printf("Keepalive timeout: user=%s dev=%s ip=%s mac=%s (offline %ds)",
					uname, devName, res.ip, res.mac, idleSec)
			}
		}
		if changed {
			if regChanged {
				p.markMTDirtyLocked(false, false)
			}
			p.markStateDirtyLocked(true)
		}
		p.mu.Unlock()

		p.drainFW()
		for _, ip := range flushedIPs {
			flushARP(ip, lanIface)
		}
		if regChanged {
			p.triggerPinUpdate()
		}
	}
}

func (p *Portal) macCookieAutoLoginLoop() {
	time.Sleep(5 * time.Second)
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()

	for range t.C {
		if p.dryRun {
			continue
		}
		data, err := os.ReadFile("/proc/net/arp")
		if err != nil {
			continue
		}

		type arpEntry struct {
			ip  string
			mac string
		}
		var activeARP []arpEntry
		macIPs := make(map[string]map[string]bool)

		p.mu.Lock()
		lanIface := p.cfg.LanIface
		routerIP := p.cfg.RouterIP
		kaEnabled := p.cfg.KeepaliveTimeoutSec > 0
		p.mu.Unlock()

		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 6 || f[2] != "0x2" || f[3] == "00:00:00:00:00:00" {
				continue
			}
			if lanIface != "" && f[5] != lanIface {
				continue
			}
			if f[0] == routerIP || !inSameSubnet24(f[0], routerIP) {
				continue
			}
			m := strings.ToUpper(f[3])
			activeARP = append(activeARP, arpEntry{ip: f[0], mac: m})
			if macIPs[m] == nil {
				macIPs[m] = make(map[string]bool)
			}
			macIPs[m][f[0]] = true
		}
		if len(activeARP) == 0 {
			continue
		}

		var candidates []arpEntry
		p.mu.Lock()
		now, _ := p.nowUTCLocked()
		saneClock := isClockSane(now)
		handledMAC := make(map[string]bool)

		if len(p.state.Cookies) > 0 {
			for _, ae := range activeARP {
				if handledMAC[ae.mac] {
					continue
				}
				if _, active := p.sessions[ae.ip]; active {
					handledMAC[ae.mac] = true
					continue
				}
				alreadyAlive := false
				for _, s := range p.sessions {
					if strings.EqualFold(s.MAC, ae.mac) && macIPs[ae.mac][s.IP] {
						alreadyAlive = true
						break
					}
				}
				if alreadyAlive {
					handledMAC[ae.mac] = true
					continue
				}
				if p.isBypassMACLocked(ae.mac) {
					handledMAC[ae.mac] = true
					continue
				}
				ck, ok := p.state.Cookies[ae.mac]
				if !ok || ck == nil {
					if ok {
						delete(p.state.Cookies, ae.mac)
						p.stateDirty = true
					}
					handledMAC[ae.mac] = true
					continue
				}
				if saneClock && !ck.ExpiresAt.IsZero() && now.After(ck.ExpiresAt) {
					delete(p.state.Cookies, ae.mac)
					p.stateDirty = true
					handledMAC[ae.mac] = true
					continue
				}
				ucfg, _, _, _, exists := p.lookupAccountLocked(ck.Username) // arp1
				if !exists {
					delete(p.state.Cookies, ae.mac)
					p.stateDirty = true
					handledMAC[ae.mac] = true
					continue
				}
				if ucfg.Disabled {
					handledMAC[ae.mac] = true
					continue
				}
				if p.isAccountQuotaExhaustedLocked(ck.Username) {
					handledMAC[ae.mac] = true
					continue
				}
				if expired, _, _, _, _ := p.getUserExpiryInfoLocked(ck.Username); expired {
					handledMAC[ae.mac] = true
					continue
				}
				candidates = append(candidates, ae)
				handledMAC[ae.mac] = true
			}
		}
		p.mu.Unlock()

		if len(candidates) == 0 {
			continue
		}

		var verified []arpEntry
		if kaEnabled {
			aliveFlags := make([]bool, len(candidates))
			var wg sync.WaitGroup
			for i, ae := range candidates {
				wg.Add(1)
				go func(idx int, ent arpEntry) {
					defer wg.Done()
					aliveFlags[idx] = p.probeHostAlive(ent.ip, ent.mac, routerIP, lanIface)
				}(i, ae)
			}
			wg.Wait()
			for i, ae := range candidates {
				if aliveFlags[i] {
					verified = append(verified, ae)
				} else {
					flushARP(ae.ip, lanIface)
				}
			}
		} else {
			verified = candidates
		}

		if len(verified) == 0 {
			continue
		}

		for _, ae := range verified {
			p.lookupAndCacheDeviceName(ae.mac)
		}
		upMap, dnMap := p.readAcctCounters()

		loggedInAny := false
		regLoggedIn := false // maccookie-pin
		p.mu.Lock()
		now, _ = p.nowUTCLocked()
		saneClock = isClockSane(now)
		for _, ae := range verified {
			if _, active := p.sessions[ae.ip]; active {
				continue
			}
			if p.isBypassMACLocked(ae.mac) || p.isBlockedMACLocked(ae.mac) {
				continue
			}
			ck, ok := p.state.Cookies[ae.mac]
			if !ok || ck == nil || (saneClock && !ck.ExpiresAt.IsZero() && now.After(ck.ExpiresAt)) {
				continue
			}
			ucfg, _, _, _, exists := p.lookupAccountLocked(ck.Username) // arp2
			if !exists || ucfg.Disabled {
				continue
			}
			if p.isAccountQuotaExhaustedLocked(ck.Username) {
				continue
			}
			if expired, _, _, _, _ := p.getUserExpiryInfoLocked(ck.Username); expired {
				continue
			}

			for oldIP, s := range p.sessions {
				if strings.EqualFold(s.MAC, ae.mac) && oldIP != ae.ip {
					p.endSessionLocked(oldIP, "ip changed", false, upMap, dnMap)
				}
			}
			p.enforceSharedLimitLocked(ck.Username, ae.ip, upMap, dnMap)
			sess := p.startSessionLocked(ck.Username, ae.ip, ae.mac)
			ck.ExpiresAt = computeCookieExpiry(now, ck.ExpiresAt)
			ck.DeviceName = sess.DeviceName
			loggedInAny = true
			if _, isReg := p.usersCfg[ck.Username]; isReg { // maccookie-pin
				regLoggedIn = true
			}
			log.Printf("MAC-Cookie auto-login: user=%s dev=%s ip=%s mac=%s",
				sess.Username, sess.DeviceName, sess.IP, sess.MAC)
		}
		if loggedInAny {
			p.markStateDirtyLocked(true)
		}
		p.mu.Unlock()

		p.drainFW()
		if regLoggedIn {
			p.triggerPinUpdate()
		}
	}
}
