package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

var vaultRebootInFlight atomic.Bool

func (rc *RouterController) handleWANCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action   string `json:"action"` // "get" | "set"
		PPPRow   int    `json:"ppp_row"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "set":
		if req.PPPRow < 0 || req.PPPRow > 16 {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "رقم صف PPP غير صالح"})
			return
		}
		if u := strings.TrimSpace(req.Username); u != "" && !isMaskedStars(u) {
			rc.setCachedWiFiPass("vf_wan_u", req.PPPRow, u)
		}
		if req.Password != "" && !isMaskedStars(req.Password) {
			rc.setCachedWiFiPass("vf_wan_p", req.PPPRow, req.Password)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	default:
		out := make(map[string]string)
		rc.mu.Lock()
		for k, v := range rc.auth.WiFiPassCache {
			if strings.HasPrefix(k, "vf_wan_u|") || strings.HasPrefix(k, "vf_wan_p|") {
				out[k] = v
			}
		}
		rc.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "cache": out})
	}
}

func (rc *RouterController) handleReboot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target string `json:"target"` // "we" | "vf"
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target != "we" && target != "vf" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "الهدف يجب أن يكون we أو vf"})
		return
	}

	if !vaultRebootInFlight.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]interface{}{"ok": false, "error": "أمر إعادة التشغيل قيد التنفيذ بالفعل"})
		return
	}
	keepLocked := false
	defer func() {
		if !keepLocked {
			vaultRebootInFlight.Store(false)
		}
	}()

	if target == "we" {
		_, _ = rc.weExecTimeout("sendcmd 1 DB save; sync", 10*time.Second)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     true,
			"target": "we",
			"detail": "تم حفظ إعدادات WE وجدولة إعادة التشغيل خلال ثانيتين",
		})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		keepLocked = true
		go func() {
			defer vaultRebootInFlight.Store(false)
			time.Sleep(2 * time.Second)
			log.Printf("Router WE rebooting now via /router/reboot")
			_, _ = rc.weExecTimeout("sync; /sbin/reboot || reboot", 8*time.Second)
		}()
		return
	}

	// VF fallback over Telnet
	_, _ = rc.execTarget("vf", "sendcmd 1 DB save; sync", 10*time.Second)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":     true,
		"target": "vf",
		"detail": "تم جدولة إعادة تشغيل فودافون",
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	keepLocked = true
	go func() {
		defer vaultRebootInFlight.Store(false)
		time.Sleep(2 * time.Second)
		_, _ = rc.execTarget("vf", "sync; /sbin/reboot || reboot", 8*time.Second)
	}()
}
