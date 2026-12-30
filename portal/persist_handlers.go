// DOCARA-Lite — Adaptive Persistence HTTP API & CLI Helpers
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func resolvePersistVaultURL(cfgPath, vaultFlag string) string {
	if v := strings.TrimSpace(vaultFlag); v != "" {
		return v
	}
	b, err := os.ReadFile(strings.TrimSpace(cfgPath))
	if err != nil {
		return ""
	}
	var partial struct {
		VaultURL string `json:"vault_url"`
	}
	if err := json.Unmarshal(b, &partial); err == nil {
		return strings.TrimSpace(partial.VaultURL)
	}
	return ""
}

func (p *Portal) refreshPersistenceStatus() PersistenceStatus {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()

	p.mu.Lock()
	cfgPath := p.cfgPath
	vaultURL := p.vaultURL
	p.mu.Unlock()

	st := probeLocalPersistence(cfgPath, vaultURL)

	p.mu.Lock()
	p.persist = st
	p.mu.Unlock()
	return st
}

func (p *Portal) handleAdminPersistStatus(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	st := p.refreshPersistenceStatus()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":          true,
		"persistence": st,
	})
}

func decodePersistActionReq(w http.ResponseWriter, r *http.Request) (bool, error) {
	var req struct {
		AllowRootfs bool `json:"allow_rootfs"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return req.AllowRootfs, nil
}

func (p *Portal) handleAdminPersistInstall(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	allowRootfs, err := decodePersistActionReq(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات الطلب غير صالحة"})
		return
	}

	p.persistMu.Lock()
	defer p.persistMu.Unlock()

	p.mu.Lock()
	cfgPath := p.cfgPath
	vaultURL := p.vaultURL
	p.mu.Unlock()

	res := installLocalPersistence(cfgPath, vaultURL, allowRootfs)

	p.mu.Lock()
	p.persist = res.Status
	p.mu.Unlock()

	if res.OK {
		p.logEvent("vf", "persist", "ok", "تثبيت الاستمرارية التلقائية بعد الريستارت",
			fmt.Sprintf("mode=%s target=%s changed=%v", res.Status.Mode, res.Status.TargetPath, res.Changed))
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":          true,
			"message":     res.Message,
			"result":      res,
			"persistence": res.Status,
		})
		return
	}
	p.logEvent("vf", "persist", "warn", "تعذّر تثبيت الاستمرارية التلقائية", res.Message)
	writeJSON(w, http.StatusBadRequest, map[string]interface{}{
		"ok":          false,
		"error":       res.Message,
		"result":      res,
		"persistence": res.Status,
	})
}

func (p *Portal) handleAdminPersistUninstall(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdminPost(w, r, true) {
		return
	}
	allowRootfs, err := decodePersistActionReq(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "بيانات الطلب غير صالحة"})
		return
	}

	p.persistMu.Lock()
	defer p.persistMu.Unlock()

	p.mu.Lock()
	cfgPath := p.cfgPath
	vaultURL := p.vaultURL
	p.mu.Unlock()

	res := uninstallLocalPersistence(cfgPath, vaultURL, allowRootfs)

	p.mu.Lock()
	p.persist = res.Status
	p.mu.Unlock()

	if res.OK {
		p.logEvent("vf", "persist", "ok", "إزالة الاستمرارية التلقائية (DOCARA-Lite)",
			fmt.Sprintf("mode=%s target=%s", res.Status.Mode, res.Status.TargetPath))
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":          true,
			"message":     res.Message,
			"result":      res,
			"persistence": res.Status,
		})
		return
	}
	p.logEvent("vf", "persist", "warn", "تعذّرت إزالة الاستمرارية التلقائية", res.Message)
	writeJSON(w, http.StatusBadRequest, map[string]interface{}{
		"ok":          false,
		"error":       res.Message,
		"result":      res,
		"persistence": res.Status,
	})
}

func (p *Portal) handleAdminPersistAutoWake(w http.ResponseWriter, r *http.Request) {
	if !p.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	p.mu.Lock()
	routerIP := p.cfg.RouterIP
	listenPort := p.cfg.ListenPort
	p.mu.Unlock()

	osType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("os")))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	switch osType {
	case "linux", "termux", "sh":
		body := generateAutoWakeSH(routerIP, listenPort)
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="docara_autowake.sh"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	default:
		body := generateAutoWakePS1(routerIP, listenPort, "")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="docara_autowake.ps1"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}
}
