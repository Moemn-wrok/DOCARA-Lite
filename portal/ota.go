// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

func (p *Portal) handleAPIVersion(w http.ResponseWriter, r *http.Request) {
	mode := "single"
	if p.vaultURL != "" {
		mode = "dual"
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"version": appVersion,
		"mode":    mode,
		"pid":     os.Getpid(),
		"author":  "Dr. Ahmed Reda Abdella",
		"license": "GPL-3.0",
		"repo":    "https://github.com/DrAhmedReda/DOCARA-Lite",
	})
}

func (p *Portal) handleAdminOTAStatus(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "وحدة الخزنة (Vault) غير متصلة — لا يمكن استخدام التحديث الهوائي OTA"})
		return
	}
	data, code, err := p.vaultGet("/ota/status")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": "تعذر الاتصال بالخزنة لقراءة حالة التحديثات: " + err.Error()})
		return
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"ok":    false,
			"error": "نسخة docara_vault الحالية على راوتر WE أقدم من v7.1 ولا تدعم التحديث عبر اللوحة بعد — قم برفع docara_vault v7.1 أولاً.",
		})
		return
	}
	payload["portal_version"] = appVersion
	payload["portal_pid"] = os.Getpid()
	payload["vault_url"] = p.vaultURL
	writeJSON(w, code, payload)
}

func (p *Portal) handleAdminOTAUpload(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !checkSameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "طلب غير مسموح من مصدر خارجي (CSRF)"})
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "وحدة الخزنة (Vault) غير متصلة"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	if target != "portal" && target != "vault" && target != "watchdog" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "هدف غير معروف (portal | vault | watchdog)"})
		return
	}

	maxBytes := int64(32 << 20)
	if target == "watchdog" {
		maxBytes = 256 << 10
	}
	dstURL := p.vaultURL + "/ota/upload?target=" + url.QueryEscape(target)
	proxyReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, dstURL, io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	proxyReq.Header.Set("Content-Type", "application/octet-stream")
	p.setVaultAuth(proxyReq)
	if r.ContentLength > 0 && r.ContentLength <= maxBytes {
		proxyReq.ContentLength = r.ContentLength
	}

	cli := p.otaClient
	if cli == nil {
		cli = p.vaultClient
	}
	resp, err := cli.Do(proxyReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": "فشل تمرير الملف إلى خزنة WE: " + err.Error()})
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		var res struct {
			OK     bool   `json:"ok"`
			Name   string `json:"name"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		}
		if json.Unmarshal(body, &res) == nil && res.OK {
			shortHash := res.SHA256
			if len(shortHash) > 12 {
				shortHash = shortHash[:12]
			}
			p.logEvent("sys", "vault", "ok",
				fmt.Sprintf("تجهيز وفحص ملف تحديث OTA: %s", res.Name),
				fmt.Sprintf("Size: %.2f MB | SHA256: %s", float64(res.Size)/(1024*1024), shortHash))
		}
	}

	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func (p *Portal) handleAdminOTAClear(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "وحدة الخزنة غير متصلة"})
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	data, code, err := p.vaultPost("/ota/clear", "application/json", body)
	if err != nil && len(data) == 0 {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func (p *Portal) executeOTAAction(w http.ResponseWriter, r *http.Request, endpoint, actionLabel string) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	if p.vaultURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "وحدة الخزنة غير متصلة"})
		return
	}
	reqBody, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))

	p.logEvent("sys", "vault", "warn", actionLabel+" — تم حفظ جميع الأرصدة والإعدادات قبل التبديل", "")
	p.flushDirtySync(true)
	_ = p.saveEventsToVault(true)

	data, code, err := p.vaultPost(endpoint, "application/json", reqBody)
	if err != nil {
		if len(data) > 0 && json.Valid(data) {
			setNoCacheHeaders(w)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(code)
			_, _ = w.Write(data)
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": "فشل إطلاق التحديث على خزنة WE: " + err.Error()})
		return
	}

	var res struct {
		OK            bool     `json:"ok"`
		RestartPortal bool     `json:"restart_portal"`
		Applying      []string `json:"applying"`
	}
	_ = json.Unmarshal(data, &res)

	w.Header().Set("Connection", "close")
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	// Wait 2.0s so docara_ota_apply.sh stops watchdog.sh first, then exit cleanly
	if res.OK && res.RestartPortal {
		go func() {
			time.Sleep(2000 * time.Millisecond)
			log.Printf("OTA requested graceful Portal restart (applying=%v) -> sending SIGTERM to self", res.Applying)
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		}()
	}
}

func (p *Portal) handleAdminOTAApply(w http.ResponseWriter, r *http.Request) {
	p.executeOTAAction(w, r, "/ota/apply", "بدء تطبيق تحديث النظام (OTA)")
}

func (p *Portal) handleAdminOTARollback(w http.ResponseWriter, r *http.Request) {
	p.executeOTAAction(w, r, "/ota/rollback", "بدء استرجاع النسخة السابقة (Rollback)")
}
