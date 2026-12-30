// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	routerAuthFile    = "routers_auth.json"
	watchdogCredsFile = "/userconfig/vf_creds.env"
	backupsSubDir     = "backups"
	defaultVFHost     = "10.0.0.1"
	defaultVFUser     = "admin"
	maxBackupBytes    = 4 << 20
)

var (
	reIdentSafe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	reRowTag    = regexp.MustCompile(`<Row\s+No="(\d+)">`)
	reDMTag     = regexp.MustCompile(`<DM\s+name="([^"]+)"\s+val="([^"]*)"`)
	reIWESSID   = regexp.MustCompile(`ESSID:"([^"]*)"`)
	reSetmacLn  = regexp.MustCompile(`^\s*([A-Za-z0-9_]+)\[ID:\s*(\d+)\]\s+is\s+(.*)$`)
)

type PendingSSIDEntry struct {
	ESSID       string `json:"essid"`
	LiveAtApply string `json:"live_at_apply,omitempty"`
	UpdatedAt   int64  `json:"updated_at"`
}

type RouterAuthConfig struct {
	VFHost        string                      `json:"vf_host"`
	VFUser        string                      `json:"vf_user"`
	VFPass        string                      `json:"vf_pass"`
	WELedOff      bool                        `json:"we_led_off"`
	VFLedOff      bool                        `json:"vf_led_off"`
	WiFiPassCache map[string]string           `json:"wifi_pass_cache,omitempty"` // key: "we|row" or "vf|row"
	SSIDCache     map[string]PendingSSIDEntry `json:"ssid_cache,omitempty"`      // key: "<target>:<row>"
}

type RouterPortInfo struct {
	Row          int    `json:"row"`
	IFName       string `json:"ifname"`
	Alias        string `json:"alias"`
	AdminEnabled bool   `json:"admin_enabled"`
	LinkUp       bool   `json:"link_up"`
	RxBps        uint64 `json:"rx_bps"`
	TxBps        uint64 `json:"tx_bps"`
	IsWAN        bool   `json:"is_wan"`
	IsPeerLink   bool   `json:"is_peer_link"`
	IsBridgeLink bool   `json:"is_bridge_link"`
	Protected    bool   `json:"protected"`
	SpeedCode    int    `json:"speed_code"`
	SpeedLabel   string `json:"speed_label"`
	DuplexCode   int    `json:"duplex_code"`
	DuplexLabel  string `json:"duplex_label"`
	CfgSpeed     int    `json:"cfg_speed"`
	CfgDuplex    int    `json:"cfg_duplex"`
	AutoNeg      bool   `json:"auto_neg"`
	Isolate      bool   `json:"isolate"`
	FlowCtrl     bool   `json:"flow_ctrl"`
	EEE          bool   `json:"eee"`
	MAC          string `json:"mac"`
	MTU          int    `json:"mtu"`
	CustomSaved  bool   `json:"custom_saved"`
}

type RouterRadioInfo struct {
	Row                int               `json:"row"`
	ViewName           string            `json:"view_name"`
	Band               string            `json:"band"` // "2.4GHz" | "5GHz"
	RadioStatus        bool              `json:"radio_status"`
	Channel            string            `json:"channel"`
	AutoChannelEnabled bool              `json:"auto_channel"`
	BandWidth          string            `json:"bandwidth"`
	TxPower            string            `json:"tx_power"`
	PowerEnhance       bool              `json:"power_enhance"`
	Standard           string            `json:"standard"`
	SGIEnabled         bool              `json:"sgi_enabled"`
	SSIDIsolation      bool              `json:"ssid_isolation"`
	Vendor             string            `json:"vendor"`
	Model              string            `json:"model"`
	SupportsWiFi6      bool              `json:"supports_wifi6"`
	WiFi6Fields        map[string]string `json:"wifi6_fields"`
}

type RouterSSIDInfo struct {
	Row           int    `json:"row"`
	ViewName      string `json:"view_name"`
	IFName        string `json:"ifname"`
	Alias         string `json:"alias"`
	Band          string `json:"band"`
	Enable        bool   `json:"enable"`
	ESSID         string `json:"essid"`
	LiveESSID     string `json:"live_essid,omitempty"`
	PendingReboot bool   `json:"pending_reboot,omitempty"`
	Hidden        bool   `json:"hidden"`
	MaxUsers      string `json:"max_users"`
	VapIsolation  bool   `json:"vap_isolation"`
	ForceWiFi5    string `json:"force_wifi5,omitempty"`
	PSKRow        int    `json:"psk_row"`
	Password      string `json:"password"`
	PassMasked    bool   `json:"pass_masked"`
}

type WiFiClientInfo struct {
	Router      string `json:"router"` // "vf" | "we"
	AP          string `json:"ap"`
	Band        string `json:"band"`
	MAC         string `json:"mac"`
	IP          string `json:"ip"`
	RSSI        int    `json:"rssi"`
	SNR         int    `json:"snr"`
	TXRateKbps  int    `json:"tx_rate_kbps"`
	RXRateKbps  int    `json:"rx_rate_kbps"`
	Mode        string `json:"mode"`
	LinkTimeSec int    `json:"link_time_sec"`
	Beamforming bool   `json:"beamforming"`
}

type RouterPPPoEInfo struct {
	Row               int    `json:"row"`
	ViewName          string `json:"view_name"`
	Name              string `json:"name"`
	Enable            bool   `json:"enable"`
	Username          string `json:"username"`
	Password          string `json:"password"`
	MaxMRUSize        string `json:"max_mru"`
	ConnectionTrigger string `json:"conn_trigger"`
}

type RouterDSLInfo struct {
	Row       int  `json:"row"`
	Enable    bool `json:"enable"`
	BitSwap   bool `json:"bitswap"`
	SRA       bool `json:"sra"`
	GINPDS    bool `json:"ginp_ds"`
	GINPUS    bool `json:"ginp_us"`
	Vectoring bool `json:"vectoring"`
}

type DBRow struct {
	No     int               `json:"no"`
	Fields map[string]string `json:"fields"`
	Order  []string          `json:"order"`
}

type RouterStatusPayload struct {
	OK                bool              `json:"ok"`
	Target            string            `json:"target"`
	Model             string            `json:"model"`
	IP                string            `json:"ip"`
	MAC               string            `json:"mac"`
	Uptime            string            `json:"uptime"`
	FreeRAMMB         uint64            `json:"free_ram_mb"`
	SystemTime        string            `json:"system_time"`
	VFAuthSet         bool              `json:"vf_auth_set"`
	LEDOn             *bool             `json:"led_on,omitempty"`
	LEDPersist        bool              `json:"led_persist_off"`
	Error             string            `json:"error,omitempty"`
	Ports             []RouterPortInfo  `json:"ports"`
	Radios            []RouterRadioInfo `json:"radios"`
	SSIDs             []RouterSSIDInfo  `json:"ssids"`
	DualBandSync      *bool             `json:"dual_band_sync,omitempty"`
	BandSteerEnable   *bool             `json:"band_steer_enable,omitempty"`
	BandSteerMismatch bool              `json:"band_steer_mismatch,omitempty"`
	Clients           []WiFiClientInfo  `json:"clients"`
	PPPoE             *RouterPPPoEInfo  `json:"pppoe,omitempty"`
	DSL               *RouterDSLInfo    `json:"dsl,omitempty"`
	Tables            []string          `json:"tables"`
	HW                *HardwareMetrics  `json:"hw,omitempty"`
	Interfaces        []InterfaceInfo   `json:"interfaces,omitempty"`
	Services          map[string]bool   `json:"services,omitempty"`
}

type RouterController struct {
	vault    *Vault
	lanIface string
	mu       sync.Mutex
	vfMu     sync.Mutex
	auth     RouterAuthConfig
}

func NewRouterController(v *Vault, lanIface string) *RouterController {
	if strings.TrimSpace(lanIface) == "" {
		lanIface = "br0"
	}
	return &RouterController{
		vault:    v,
		lanIface: lanIface,
		auth: RouterAuthConfig{
			VFHost:        defaultVFHost,
			VFUser:        defaultVFUser,
			WiFiPassCache: make(map[string]string),
			SSIDCache:     make(map[string]PendingSSIDEntry),
		},
	}
}

func (rc *RouterController) LoadAuth() {
	raw, err := rc.vault.readFileRaw(routerAuthFile)
	if err != nil || len(raw) == 0 {
		return
	}
	var cfg RouterAuthConfig
	if err := json.Unmarshal(raw, &cfg); err == nil {
		rc.mu.Lock()
		if strings.TrimSpace(cfg.VFHost) != "" {
			rc.auth.VFHost = strings.TrimSpace(cfg.VFHost)
		}
		if strings.TrimSpace(cfg.VFUser) != "" {
			rc.auth.VFUser = strings.TrimSpace(cfg.VFUser)
		}
		rc.auth.VFPass = cfg.VFPass
		rc.auth.WELedOff = cfg.WELedOff
		rc.auth.VFLedOff = cfg.VFLedOff
		if cfg.WiFiPassCache != nil {
			rc.auth.WiFiPassCache = cfg.WiFiPassCache
		} else if rc.auth.WiFiPassCache == nil {
			rc.auth.WiFiPassCache = make(map[string]string)
		}
		if cfg.SSIDCache != nil {
			rc.auth.SSIDCache = cfg.SSIDCache
		} else if rc.auth.SSIDCache == nil {
			rc.auth.SSIDCache = make(map[string]PendingSSIDEntry)
		}
		rc.mu.Unlock()
	}
}

func (rc *RouterController) saveAuthLocked() error {
	if rc.auth.WiFiPassCache == nil {
		rc.auth.WiFiPassCache = make(map[string]string)
	}
	if rc.auth.SSIDCache == nil {
		rc.auth.SSIDCache = make(map[string]PendingSSIDEntry)
	}
	b, _ := json.MarshalIndent(rc.auth, "", "  ")
	if err := rc.vault.writeFileWithHeal(routerAuthFile, b); err != nil {
		return err
	}
	rc.syncWatchdogCredsLocked()
	return nil
}

func hasControlNewline(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// Writes /userconfig/vf_creds.env only when creds change so watchdog.sh stays in sync without flash wear
func (rc *RouterController) syncWatchdogCredsLocked() {
	if strings.TrimSpace(rc.auth.VFPass) == "" {
		return
	}
	host := strings.TrimSpace(rc.auth.VFHost)
	if host == "" {
		host = defaultVFHost
	}
	user := strings.TrimSpace(rc.auth.VFUser)
	if user == "" {
		user = defaultVFUser
	}
	if hasControlNewline(host) || hasControlNewline(user) || hasControlNewline(rc.auth.VFPass) {
		return
	}
	content := fmt.Sprintf("VF_IP=%s\nVF_USER=%s\nVF_PASS=%s\n",
		shellQuote(host), shellQuote(user), shellQuote(rc.auth.VFPass))
	if existing, err := os.ReadFile(watchdogCredsFile); err == nil && string(existing) == content {
		return
	}
	_ = os.WriteFile(watchdogCredsFile, []byte(content), 0600)
}

func (rc *RouterController) getAuth() RouterAuthConfig {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	cp := rc.auth
	cp.WiFiPassCache = make(map[string]string, len(rc.auth.WiFiPassCache))
	for k, v := range rc.auth.WiFiPassCache {
		cp.WiFiPassCache[k] = v
	}
	cp.SSIDCache = make(map[string]PendingSSIDEntry, len(rc.auth.SSIDCache))
	for k, v := range rc.auth.SSIDCache {
		cp.SSIDCache[k] = v
	}
	return cp
}

func pendingSSIDKeyVault(target string, row int) string {
	return fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(target)), row)
}

func (rc *RouterController) setPendingSSID(target string, row int, essid, liveAtApply string) {
	e := strings.TrimSpace(essid)
	live := strings.TrimSpace(liveAtApply)
	if e == "" || isMaskedStars(e) {
		return
	}
	if live != "" && live == e {
		rc.deletePendingSSID(target, row)
		return
	}
	key := pendingSSIDKeyVault(target, row)
	rc.mu.Lock()
	if rc.auth.SSIDCache == nil {
		rc.auth.SSIDCache = make(map[string]PendingSSIDEntry)
	}
	prev, exists := rc.auth.SSIDCache[key]
	if !exists || prev.ESSID != e || prev.LiveAtApply != live {
		rc.auth.SSIDCache[key] = PendingSSIDEntry{
			ESSID:       e,
			LiveAtApply: live,
			UpdatedAt:   time.Now().Unix(),
		}
		_ = rc.saveAuthLocked()
	}
	rc.mu.Unlock()
}

func (rc *RouterController) deletePendingSSID(target string, row int) {
	key := pendingSSIDKeyVault(target, row)
	rc.mu.Lock()
	if _, ok := rc.auth.SSIDCache[key]; ok {
		delete(rc.auth.SSIDCache, key)
		_ = rc.saveAuthLocked()
	}
	rc.mu.Unlock()
}

func reconcileESSIDVault(dbVal, iwVal string, entry PendingSSIDEntry, hasEntry bool) (essid, liveESSID string, pendingReboot, clearCache bool) {
	d := strings.TrimSpace(dbVal)
	live := strings.TrimSpace(iwVal)
	want := strings.TrimSpace(entry.ESSID)
	liveAt := strings.TrimSpace(entry.LiveAtApply)

	if d != "" && !isMaskedStars(d) {
		if live == "" || d == live {
			return d, live, false, hasEntry
		}
		if hasEntry && want == d {
			return d, live, true, false
		}
		// Otherwise the live radio changed externally (e.g., Router Web UI): trust live and clear stale cache.
		return live, live, false, hasEntry
	}
	if hasEntry {
		if want != "" && !isMaskedStars(want) {
			if live != "" && live == want {
				return live, live, false, true
			}
			if live != "" && liveAt != "" && live != liveAt {
				return live, live, false, true
			}
			if live != "" && liveAt == "" && entry.UpdatedAt > 0 && time.Now().Unix()-entry.UpdatedAt > 15 {
				return live, live, false, true
			}
			return want, live, (live != "" && want != live), false
		}
		return live, live, false, true
	}
	return live, live, false, false
}

func (rc *RouterController) captureLiveESSIDByRow(target string) map[int]string {
	res := make(map[int]string)
	raw, err := rc.execTarget(target, `iwconfig; echo "@@SEC:WCFG@@"; sendcmd 1 DB p WLANCfg`, 10*time.Second)
	if err != nil || raw == "" {
		return res
	}
	parts := strings.SplitN(raw, "@@SEC:WCFG@@", 2)
	if len(parts) != 2 {
		return res
	}
	iwMap := parseIWConfigESSIDs(parts[0])
	for _, r := range parseSendcmdXML(parts[1]) {
		ifn := r.Fields["IfName"]
		if ifn != "" {
			if live, ok := iwMap[ifn]; ok {
				res[r.No] = live
			}
		}
	}
	return res
}

func (rc *RouterController) setCachedWiFiPass(target string, pskRow int, pass string) {
	if pass == "" || isMaskedStars(pass) {
		return
	}
	key := fmt.Sprintf("%s|%d", target, pskRow)
	rc.mu.Lock()
	if rc.auth.WiFiPassCache == nil {
		rc.auth.WiFiPassCache = make(map[string]string)
	}
	if rc.auth.WiFiPassCache[key] != pass {
		rc.auth.WiFiPassCache[key] = pass
		_ = rc.saveAuthLocked()
	}
	rc.mu.Unlock()
}

func isMaskedStars(s string) bool {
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

// --- v7.1 Hardware LED Reality Notice ---
// On WE F670L, the kernel ignores ioctl alloff (0xad), and raw tso GPIO toggles disrupt the GPON laser (LOS).
// Software LED enforcement on WE is intentionally disabled to protect fiber stability.

// --- Pure-Go Telnet Execution & Live Login Test Engine ---

func stripTelnetIAC(conn net.Conn, raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	i := 0
	for i < len(raw) {
		b := raw[i]
		if b != 0xFF {
			if b != 0x00 {
				out = append(out, b)
			}
			i++
			continue
		}
		if i+1 >= len(raw) {
			break
		}
		cmd := raw[i+1]
		switch cmd {
		case 0xFF:
			out = append(out, 0xFF)
			i += 2
		case 0xFA:
			j := i + 2
			for j+1 < len(raw) {
				if raw[j] == 0xFF && raw[j+1] == 0xF0 {
					j += 2
					break
				}
				j++
			}
			i = j
		case 0xFB, 0xFC, 0xFD, 0xFE:
			if i+2 < len(raw) {
				opt := raw[i+2]
				if cmd == 0xFD {
					_, _ = conn.Write([]byte{0xFF, 0xFC, opt})
				} else if cmd == 0xFB {
					_, _ = conn.Write([]byte{0xFF, 0xFE, opt})
				}
				i += 3
			} else {
				i += 2
			}
		default:
			i += 2
		}
	}
	return out
}

func readUntilAny(conn net.Conn, markers []string, timeout time.Duration) (string, string, error) {
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	var acc bytes.Buffer
	buf := make([]byte, 4096)

	for {
		s := acc.String()
		low := strings.ToLower(s)
		for _, m := range markers {
			if strings.Contains(low, strings.ToLower(m)) {
				return s, m, nil
			}
		}
		if time.Now().After(deadline) {
			return s, "", errors.New("telnet read timeout")
		}
		n, err := conn.Read(buf)
		if n > 0 {
			clean := stripTelnetIAC(conn, buf[:n])
			acc.Write(clean)
			if acc.Len() > 512*1024 {
				return acc.String(), "", errors.New("telnet output too large")
			}
		}
		if err != nil {
			s = acc.String()
			low = strings.ToLower(s)
			for _, m := range markers {
				if strings.Contains(low, strings.ToLower(m)) {
					return s, m, nil
				}
			}
			return s, "", err
		}
	}
}

func testTelnetLogin(host, port, user, pass string, timeout time.Duration) error {
	if hasControlNewline(host) || hasControlNewline(port) || hasControlNewline(user) || hasControlNewline(pass) {
		return errors.New("بيانات الدخول تحتوي على محارف أسطر أو تحكم غير مسموحة")
	}
	if port == "" {
		port = "23"
	}
	if timeout < 4*time.Second {
		timeout = 6 * time.Second
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort(host, port), 4*time.Second)
	if err != nil {
		return fmt.Errorf("تعذر فتح تلنت (%s:%s): %v", host, port, err)
	}
	defer func() {
		_, _ = conn.Write([]byte("exit\n"))
		_ = conn.Close()
	}()

	if _, _, err := readUntilAny(conn, []string{"login:", "username:"}, timeout); err != nil {
		return fmt.Errorf("انتهت مهلة انتظار شاشة الدخول: %v", err)
	}
	_, _ = conn.Write([]byte(user + "\n"))

	if _, _, err := readUntilAny(conn, []string{"password:"}, timeout); err != nil {
		return fmt.Errorf("انتهت مهلة انتظار كلمة المرور: %v", err)
	}
	_, _ = conn.Write([]byte(pass + "\n"))

	out, matched, err := readUntilAny(conn, []string{"/ $", "/ #", "$ ", "# ", "incorrect", "failed", "login:"}, timeout)
	if err != nil {
		return fmt.Errorf("فشل اختبار الدخول: %v", err)
	}
	lowMatch := strings.ToLower(matched)
	lowOut := strings.ToLower(out)
	if lowMatch == "incorrect" || lowMatch == "failed" || lowMatch == "login:" || strings.Contains(lowOut, "incorrect") {
		return errors.New("اسم المستخدم أو كلمة المرور غير صحيحة (Login incorrect)")
	}
	return nil
}

func (rc *RouterController) vfExec(cmd string, timeout time.Duration) (string, error) {
	auth := rc.getAuth()
	return rc.vfExecWithCreds(auth.VFHost, auth.VFUser, auth.VFPass, cmd, timeout)
}

func (rc *RouterController) vfExecWithCreds(host, user, pass, cmd string, timeout time.Duration) (string, error) {
	if strings.TrimSpace(pass) == "" {
		return "", errors.New("لم يتم حفظ كلمة مرور تلنت راوتر فودافون بعد — أدخلها مرة واحدة في إعدادات التحكم بالراوترين")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = defaultVFHost
	}
	user = strings.TrimSpace(user)
	if user == "" {
		user = defaultVFUser
	}
	if hasControlNewline(host) || hasControlNewline(user) || hasControlNewline(pass) {
		return "", errors.New("بيانات دخول تلنت راوتر فودافون تحتوي على محارف غير مسموحة")
	}
	if timeout < 8*time.Second {
		timeout = 18 * time.Second
	}

	rc.vfMu.Lock()
	defer rc.vfMu.Unlock()

	conn, err := net.DialTimeout("tcp4", net.JoinHostPort(host, "23"), 4*time.Second)
	if err != nil {
		return "", fmt.Errorf("تعذر فتح تلنت راوتر فودافون (%s:23): %v", host, err)
	}
	defer func() {
		_, _ = conn.Write([]byte("exit\n"))
		_ = conn.Close()
	}()

	if _, _, err := readUntilAny(conn, []string{"login:", "username:"}, 5*time.Second); err != nil {
		return "", fmt.Errorf("انتهت مهلة انتظار شاشة الدخول على فودافون: %v", err)
	}
	_, _ = conn.Write([]byte(user + "\n"))

	if _, _, err := readUntilAny(conn, []string{"password:"}, 5*time.Second); err != nil {
		return "", fmt.Errorf("انتهت مهلة انتظار كلمة المرور على فودافون: %v", err)
	}
	_, _ = conn.Write([]byte(pass + "\n"))

	out, matched, err := readUntilAny(conn, []string{"/ $", "/ #", "$ ", "# ", "incorrect", "failed", "login:"}, 6*time.Second)
	if err != nil {
		return "", fmt.Errorf("فشل تسجيل الدخول على فودافون: %v", err)
	}
	lowMatch := strings.ToLower(matched)
	lowOut := strings.ToLower(out)
	if lowMatch == "incorrect" || lowMatch == "failed" || lowMatch == "login:" || strings.Contains(lowOut, "login incorrect") {
		return "", errors.New("بيانات دخول تلنت راوتر فودافون غير صحيحة")
	}

	cleanCmd := strings.TrimSpace(cmd)
	wrapped := "echo \"__DC\"\"_S__\"\n" + cleanCmd + "\necho \"__DC\"\"_E__\"\n"
	if _, err := conn.Write([]byte(wrapped)); err != nil {
		return "", err
	}

	rawOut, _, err := readUntilAny(conn, []string{"__DC_E__"}, timeout)
	if err != nil {
		return "", fmt.Errorf("انتهت مهلة تنفيذ الأمر على فودافون: %v", err)
	}

	rawOut = strings.ReplaceAll(rawOut, "\r\n", "\n")
	rawOut = strings.ReplaceAll(rawOut, "\r", "\n")
	sIdx := strings.Index(rawOut, "__DC_S__")
	eIdx := strings.LastIndex(rawOut, "__DC_E__")
	if sIdx >= 0 && eIdx > sIdx {
		body := rawOut[sIdx+len("__DC_S__") : eIdx]
		return strings.TrimSpace(body), nil
	}
	return strings.TrimSpace(rawOut), nil
}

func (rc *RouterController) weExecTimeout(cmd string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	out, err := c.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return strings.TrimSpace(string(out)), fmt.Errorf("we command timed out after %v", timeout)
	}
	return strings.TrimSpace(string(out)), err
}

func (rc *RouterController) weExec(cmd string) (string, error) {
	return rc.weExecTimeout(cmd, 20*time.Second)
}

func (rc *RouterController) execTarget(target, cmd string, timeout time.Duration) (string, error) {
	if target == "we" {
		return rc.weExecTimeout(cmd, timeout)
	}
	return rc.vfExec(cmd, timeout)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isValidCredString(s string) bool {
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

// --- XML, Wi-Fi Driver, Setmac & Optical SFF-8472 Parsers ---

func parseSendcmdXML(raw string) []DBRow {
	var rows []DBRow
	var cur *DBRow
	for _, ln := range strings.Split(raw, "\n") {
		if m := reRowTag.FindStringSubmatch(ln); len(m) == 2 {
			no, _ := strconv.Atoi(m[1])
			cur = &DBRow{
				No:     no,
				Fields: make(map[string]string),
			}
			continue
		}
		if cur != nil && strings.Contains(ln, "</Row>") {
			rows = append(rows, *cur)
			cur = nil
			continue
		}
		if cur != nil {
			if m := reDMTag.FindStringSubmatch(ln); len(m) == 3 {
				k := m[1]
				v := html.UnescapeString(m[2])
				if _, exists := cur.Fields[k]; !exists {
					cur.Order = append(cur.Order, k)
				}
				cur.Fields[k] = v
			}
		}
	}
	return rows
}

func resolveESSIDVault(dbVal, iwVal string) string {
	d := strings.TrimSpace(dbVal)
	if d != "" && !isMaskedStars(d) {
		return d
	}
	return strings.TrimSpace(iwVal)
}

func computeSSIDMismatchVault(dbVal, iwVal, resolved string) (liveESSID string, pendingReboot bool) {
	d := strings.TrimSpace(dbVal)
	live := strings.TrimSpace(iwVal)
	if live != "" && d != "" && !isMaskedStars(d) && resolved != live {
		return live, true
	}
	return live, false
}

func parseIWConfigESSIDs(raw string) map[string]string {
	res := make(map[string]string)
	for _, ln := range strings.Split(raw, "\n") {
		if m := reIWESSID.FindStringSubmatch(ln); len(m) == 2 {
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

func parseWSCProfileKey(raw string) string {
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		sepIdx := strings.IndexAny(t, ":=")
		if sepIdx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(t[:sepIdx]))
		v := strings.TrimSpace(t[sepIdx+1:])
		v = strings.Trim(v, `"`)
		if k == "key" || k == "network key" || k == "wpapsk" || k == "passphrase" || k == "keypassphrase" || k == "presharedkey" {
			if v != "" && !isMaskedStars(v) {
				return v
			}
		}
	}
	return ""
}

func sanitizeShellIface(iface string) string {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return "br0"
	}
	for i := 0; i < len(iface); i++ {
		c := iface[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return "br0"
		}
	}
	return iface
}

func parseBridgePortsOrder(brctlShow string) map[int]string {
	return parseBridgePortsOrderOn(brctlShow, "br0")
}

func parseBridgePortsOrderOn(brctlShow, lanIface string) map[int]string {
	lanIface = sanitizeShellIface(lanIface)
	res := make(map[int]string)
	inBr := false
	portNo := 0
	for _, ln := range strings.Split(brctlShow, "\n") {
		f := strings.Fields(ln)
		if len(f) == 0 {
			continue
		}
		if f[0] == lanIface && len(f) >= 4 {
			inBr = true
			portNo = 1
			res[portNo] = f[3]
			continue
		}
		if inBr {
			if len(f) == 1 && !strings.HasPrefix(ln, "bridge") {
				portNo++
				res[portNo] = f[0]
			} else {
				inBr = false
			}
		}
	}
	return res
}

func findPeerInterfaceFromBridge(brctlShow, brctlMacs string, peerMACs []string) string {
	return findPeerInterfaceFromBridgeOn(brctlShow, brctlMacs, "br0", peerMACs)
}

func findPeerInterfaceFromBridgeOn(brctlShow, brctlMacs, lanIface string, peerMACs []string) string {
	if len(peerMACs) == 0 {
		return ""
	}
	portToIf := parseBridgePortsOrderOn(brctlShow, lanIface)
	want := make(map[string]bool)
	for _, m := range peerMACs {
		mu := strings.ToLower(strings.TrimSpace(m))
		if mu != "" {
			want[mu] = true
		}
	}
	for _, ln := range strings.Split(brctlMacs, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		mac := strings.ToLower(f[1])
		if want[mac] {
			if pno, err := strconv.Atoi(f[0]); err == nil {
				if ifn, ok := portToIf[pno]; ok {
					return ifn
				}
			}
		}
	}
	return ""
}

func getLocalIfaceMAC(iface string) string {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/address")
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(b)))
}

func getLocalIfaceIPv4(iface string) string {
	if strings.TrimSpace(iface) == "" {
		iface = "br0"
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return ""
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if v4 := ipn.IP.To4(); v4 != nil {
				return v4.String()
			}
		}
	}
	return ""
}

func parseMemFreeMB(meminfo string) uint64 {
	var availKB, freeKB, cachedKB uint64
	for _, ln := range strings.Split(meminfo, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemAvailable:":
			availKB = v
		case "MemFree:":
			freeKB = v
		case "Cached:":
			cachedKB = v
		}
	}
	if availKB > 0 {
		return availKB / 1024
	}
	return (freeKB + cachedKB) / 1024
}

func formatUptimeSecStr(uptimeRaw string) string {
	f := strings.Fields(uptimeRaw)
	if len(f) == 0 {
		return "00:00:00"
	}
	secF, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return "00:00:00"
	}
	sec := int64(secF)
	days := sec / 86400
	sec %= 86400
	h := sec / 3600
	sec %= 3600
	m := sec / 60
	s := sec % 60
	if days > 0 {
		return fmt.Sprintf("%dd %02d:%02d:%02d", days, h, m, s)
	}
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

func splitSections(raw string) map[string]string {
	res := make(map[string]string)
	var curKey string
	var curBuf strings.Builder
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "@@SEC:") && strings.HasSuffix(t, "@@") {
			if curKey != "" {
				res[curKey] = curBuf.String()
			}
			curKey = strings.TrimSuffix(strings.TrimPrefix(t, "@@SEC:"), "@@")
			curBuf.Reset()
			continue
		}
		if curKey != "" {
			curBuf.WriteString(ln)
			curBuf.WriteByte('\n')
		}
	}
	if curKey != "" {
		res[curKey] = curBuf.String()
	}
	return res
}

func parsePortSpeedMap(raw string) map[string][2]uint64 {
	res := make(map[string][2]uint64)
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 3 {
			continue
		}
		ifn := f[0]
		var rx, tx uint64
		for _, tok := range f[1:] {
			if strings.HasPrefix(tok, "rx_bps:") {
				rx, _ = strconv.ParseUint(strings.TrimPrefix(tok, "rx_bps:"), 10, 64)
			} else if strings.HasPrefix(tok, "tx_bps:") {
				tx, _ = strconv.ParseUint(strings.TrimPrefix(tok, "tx_bps:"), 10, 64)
			}
		}
		res[ifn] = [2]uint64{rx, tx}
	}
	return res
}

func parsePortLinkMap(raw string) map[string]bool {
	res := make(map[string]bool)
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		ifn := f[0]
		state := strings.ToLower(f[1])
		carrier := ""
		if len(f) >= 3 {
			carrier = f[2]
		}
		res[ifn] = (state == "up" || carrier == "1")
	}
	return res
}

func parseWLANClients(target, wlanADRaw string, apBandMap map[string]string) []WiFiClientInfo {
	rows := parseSendcmdXML(wlanADRaw)
	out := make([]WiFiClientInfo, 0, len(rows))
	for _, r := range rows {
		mac := strings.ToUpper(strings.TrimSpace(r.Fields["MACAddr"]))
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		ap := r.Fields["WLANViewName"]
		band := apBandMap[ap]
		if band == "" {
			if strings.Contains(ap, "AP5") || strings.Contains(ap, "AP6") || strings.Contains(ap, "AP7") || strings.Contains(ap, "AP8") {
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
		bf := r.Fields["BeamForming"] == "1" || r.Fields["BeamFormingSupported"] == "1"
		out = append(out, WiFiClientInfo{
			Router:      target,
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
			Beamforming: bf,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RSSI > out[j].RSSI
	})
	return out
}

type SetmacItem struct {
	Key     string `json:"key"`
	ID      string `json:"id"`
	IsSet   bool   `json:"is_set"`
	RawHex  string `json:"raw_hex"`
	Compact string `json:"compact_hex"`
	ASCII   string `json:"ascii"`
	Display string `json:"display"`
}

func parseSetmacShow(raw string) map[string]SetmacItem {
	res := make(map[string]SetmacItem)
	for _, ln := range strings.Split(raw, "\n") {
		m := reSetmacLn.FindStringSubmatch(ln)
		if len(m) != 4 {
			continue
		}
		key := strings.TrimSpace(m[1])
		id := strings.TrimSpace(m[2])
		rest := strings.TrimSpace(m[3])
		item := SetmacItem{Key: key, ID: id}
		if strings.HasPrefix(rest, "set to ") {
			hexSpaced := strings.TrimSpace(strings.TrimPrefix(rest, "set to "))
			tokens := strings.Fields(hexSpaced)
			compact := strings.ToUpper(strings.Join(tokens, ""))
			b, err := hex.DecodeString(compact)
			if err == nil && len(b) > 0 {
				item.IsSet = true
				item.RawHex = strings.ToUpper(strings.Join(tokens, " "))
				item.Compact = compact
				isMacKey := strings.HasPrefix(key, "MAC") || key == "PONMAC"
				if isMacKey && len(b) == 6 {
					macStr := strings.ToUpper(net.HardwareAddr(b).String())
					item.ASCII = macStr
					item.Display = macStr
				} else {
					printable := true
					for _, c := range b {
						if c < 0x20 || c > 0x7e {
							printable = false
							break
						}
					}
					if printable {
						item.ASCII = string(b)
						item.Display = item.ASCII
					} else {
						item.Display = compact
					}
				}
			}
		}
		res[key] = item
	}
	return res
}

type OpticalDiag struct {
	RawTemp         int     `json:"raw_temp"`
	TempC           float64 `json:"temp_c"`
	RawVoltage      int     `json:"raw_voltage"`
	VoltageV        float64 `json:"voltage_v"`
	RawBias         int     `json:"raw_bias"`
	BiasMA          float64 `json:"bias_ma"`
	RawTXPower      int     `json:"raw_tx_power"`
	TXPowerDBm      float64 `json:"tx_power_dbm"`
	TXValid         bool    `json:"tx_valid"`
	RawRXPower      int     `json:"raw_rx_power"`
	RXPowerDBm      float64 `json:"rx_power_dbm"`
	RXValid         bool    `json:"rx_valid"`
	RXStatus        string  `json:"rx_status"` // "good" | "warn" | "critical" | "high" | "los"
	RXStatusLabel   string  `json:"rx_status_label"`
	VendorName      string  `json:"vendor_name"`
	VendorPN        string  `json:"vendor_pn"`
	VendorRev       string  `json:"vendor_rev"`
	VendorSN        string  `json:"vendor_sn"`
	DateCode        string  `json:"date_code"`
	DiagMonitorType string  `json:"diag_monitor_type"`
}

func parseOpticalPara(paraRaw, xcvrRaw string) OpticalDiag {
	od := OpticalDiag{
		RXStatus:      "los",
		RXStatusLabel: "لا توجد إشارة (LOS)",
	}
	for _, ln := range strings.Split(paraRaw, "\n") {
		t := strings.TrimSpace(ln)
		if !strings.Contains(t, "=") {
			continue
		}
		parts := strings.SplitN(t, "=", 2)
		k := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.ToLower(parts[0]), "optical")))
		v, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil {
			continue
		}
		switch k {
		case "temp":
			od.RawTemp = v
			od.TempC = math.Round((float64(int16(v))/256.0)*100) / 100
		case "supplyvoltage":
			od.RawVoltage = v
			od.VoltageV = math.Round((float64(v)/10000.0)*100) / 100
		case "txbiascurrent":
			od.RawBias = v
			od.BiasMA = math.Round(((float64(v)*2.0)/1000.0)*100) / 100
		case "txpower":
			od.RawTXPower = v
			if v > 0 {
				od.TXValid = true
				od.TXPowerDBm = math.Round((10.0*math.Log10(float64(v)*0.0001))*100) / 100
			}
		case "rxpower":
			od.RawRXPower = v
			if v > 0 {
				od.RXValid = true
				dbm := 10.0 * math.Log10(float64(v)*0.0001)
				od.RXPowerDBm = math.Round(dbm*100) / 100
				switch {
				case dbm > -8.0:
					od.RXStatus = "high"
					od.RXStatusLabel = "قوة استقبال زائدة عن الطبيعي (> -8 dBm)"
				case dbm >= -25.0:
					od.RXStatus = "good"
					od.RXStatusLabel = "ممتازة (المدى المثالي -8 إلى -25 dBm)"
				case dbm >= -27.0:
					od.RXStatus = "warn"
					od.RXStatusLabel = "ضعيفة نسبياً (-25 إلى -27 dBm) — راجع سلك الفايبر"
				default:
					od.RXStatus = "critical"
					od.RXStatusLabel = "حرجة (< -27 dBm) — خطر تقطيع الفايبر"
				}
			}
		}
	}

	for _, ln := range strings.Split(xcvrRaw, "\n") {
		t := strings.TrimSpace(ln)
		idx := strings.Index(t, " is ")
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(t[:idx])
		v := strings.TrimSpace(t[idx+4:])
		switch k {
		case "VendorName":
			od.VendorName = v
		case "VendorPN":
			od.VendorPN = v
		case "VendorRev":
			od.VendorRev = v
		case "VendorSN":
			od.VendorSN = v
		case "DateCde":
			od.DateCode = v
		case "DiagnosticMonitoringType":
			od.DiagMonitorType = v
		}
	}
	return od
}

// --- Full Router Status Collector (WE local + VF Telnet fallback) ---

func (rc *RouterController) collectStatus(target string) RouterStatusPayload {
	auth := rc.getAuth()
	res := RouterStatusPayload{
		Target:    target,
		VFAuthSet: strings.TrimSpace(auth.VFPass) != "",
		Ports:     []RouterPortInfo{},
		Radios:    []RouterRadioInfo{},
		SSIDs:     []RouterSSIDInfo{},
		Clients:   []WiFiClientInfo{},
		Tables:    []string{},
	}
	if target == "we" {
		res.Model = "ZTE F670L (WE GPON ONT & Vault)"
		res.IP = getLocalIfaceIPv4(rc.lanIface)
		res.LEDPersist = false
	} else {
		res.Model = "ZTE H1601P V9 (Vodafone Wi-Fi 6)"
		res.IP = auth.VFHost
		if res.IP == "" {
			res.IP = defaultVFHost
		}
		res.LEDPersist = auth.VFLedOff
	}

	LANBr := sanitizeShellIface(rc.lanIface)
	script := fmt.Sprintf("LAN=%s\n", LANBr) + strings.TrimSpace(`
echo "@@SEC:UPTIME@@"; cat /proc/uptime
echo "@@SEC:MEM@@"; cat /proc/meminfo
echo "@@SEC:DATE@@"; date "+%Y-%m-%d %H:%M:%S"
echo "@@SEC:BRMAC@@"; cat /sys/class/net/$LAN/address
echo "@@SEC:LINKS@@"; for p in eth0 eth1 eth2 eth3; do [ -d "/sys/class/net/$p" ] && echo "$p $(cat /sys/class/net/$p/operstate) $(cat /sys/class/net/$p/carrier)"; done
echo "@@SEC:PORTSPEED@@"; [ -r /proc/laninfo/portspeed ] && cat /proc/laninfo/portspeed
echo "@@SEC:BRSHOW@@"; brctl show
echo "@@SEC:BRMACS@@"; brctl showmacs "$LAN"
echo "@@SEC:IWCFG@@"; iwconfig
echo "@@SEC:ETH@@"; sendcmd 1 DB p EthPortConfProduct
echo "@@SEC:PBIND@@"; sendcmd 1 DB p PortBinding
echo "@@SEC:WBASE@@"; sendcmd 1 DB p WLANBase
echo "@@SEC:WCFG@@"; sendcmd 1 DB p WLANCfg
echo "@@SEC:WPSK@@"; sendcmd 1 DB p WLANPSK
echo "@@SEC:WSET@@"; sendcmd 1 DB p WLANSetting
echo "@@SEC:WAD@@"; sendcmd 1 DB p WLANAD
echo "@@SEC:PPP@@"; sendcmd 1 DB p PPPIF
echo "@@SEC:DSL@@"; sendcmd 1 DB p DSLLine
echo "@@SEC:CPUINFO@@"; cat /proc/cpuinfo
echo "@@SEC:CPUSTAT@@"; awk 'NR==1' /proc/stat
echo "@@SEC:TEMP@@"; if [ -r /proc/tempsensor ]; then echo "SRC=/proc/tempsensor"; cat /proc/tempsensor; elif [ -r /sys/class/thermal/thermal_zone0/temp ]; then echo "SRC=/sys/class/thermal/thermal_zone0/temp"; cat /sys/class/thermal/thermal_zone0/temp; elif [ -r /proc/dmu/temperature ]; then echo "SRC=/proc/dmu/temperature"; cat /proc/dmu/temperature; fi
echo "@@SEC:CPUFREQ@@"; [ -r /proc/cpufreq ] && cat /proc/cpufreq
echo "@@SEC:CPUUSAGE@@"; [ -r /proc/cpuusage ] && cat /proc/cpuusage
echo "@@SEC:BOOTREC@@"; [ -r /proc/zte/bbx/BootRecord ] && cat /proc/zte/bbx/BootRecord
echo "@@SEC:WFTEMP2G@@"; [ -d /sys/class/net/wlan0 ] && [ -x /sbin/iwpriv ] && /sbin/iwpriv wlan0 stat
echo "@@SEC:WFTEMP5G@@"; if [ -d /sys/class/net/wlan5g0 ] && [ -x /sbin/iwpriv ]; then /sbin/iwpriv wlan5g0 stat; elif [ -d /sys/class/net/wlan5 ] && [ -x /sbin/iwpriv ]; then /sbin/iwpriv wlan5 stat; fi
echo "@@SEC:SERVICES@@"; for t in FTPServerCfg UPnPCfg DMSCfg SambaCfg NatMode AntiArpMitm FWLevel; do echo "@@SVC:$t@@"; sendcmd 1 DB p $t; done
echo "@@SEC:SWST@@"; for i in 0 1 2 3; do echo "PORT=$i"; sendcmd 1 switch_mgr getPortStatus $i; done
echo "@@SEC:NETDEV@@"; cat /proc/net/dev
echo "@@SEC:IFMETA@@"; E=/tmp/doc_if.err; [ -w /dev/null ] && E=/dev/null; for d in /sys/class/net/*; do n=${d##*/}; echo "$n|$(cat $d/address 2>$E)|$(cat $d/mtu 2>$E)|$(cat $d/flags 2>$E)|$(cat $d/operstate 2>$E)|$(cat $d/carrier 2>$E)"; done; [ "$E" != "/dev/null" ] && rm -f "$E"
echo "@@SEC:TABLES@@"; sendcmd 1 DB all
`)
	if target == "we" { // we-ssidinfo
		script += "\necho \"@@SEC:WSSID@@\"; wlandiagcli show ssidinfo 2>/dev/null"
	} else if target == "vf" {
		script += "\necho \"@@SEC:MAPM@@\"; sendcmd 1 DB p MultiAPMaster\necho \"@@SEC:WSSID@@\"; wlandiagcli show ssidinfo"
	}
	raw, err := rc.execTarget(target, script, 18*time.Second)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	sec := splitSections(raw)
	res.Uptime = formatUptimeSecStr(sec["UPTIME"])
	res.FreeRAMMB = parseMemFreeMB(sec["MEM"])
	res.SystemTime = strings.TrimSpace(sec["DATE"])
	res.MAC = strings.ToUpper(strings.TrimSpace(sec["BRMAC"]))

	// Identify peer router MAC(s) dynamically
	var peerMACs []string
	if target == "vf" {
		if m := getLocalIfaceMAC(rc.lanIface); m != "" {
			peerMACs = append(peerMACs, m)
		}
	} else {
		arpMap := readARPMap(rc.lanIface)
		vfIP := auth.VFHost
		if vfIP == "" {
			vfIP = defaultVFHost
		}
		if m, ok := arpMap[vfIP]; ok && m != "" {
			peerMACs = append(peerMACs, m)
			if len(m) >= 2 && strings.HasPrefix(strings.ToLower(m), "74:") {
				peerMACs = append(peerMACs, "76:"+m[3:])
			}
		}
	}
	peerIf := findPeerInterfaceFromBridgeOn(sec["BRSHOW"], sec["BRMACS"], LANBr, peerMACs)

	// Detect isolated Bridge Port on WE (LAN1 / eth0 via PortBinding BRPORT2 <-> BRPORT17)
	hasBridgeOnLAN1 := false
	if target == "we" {
		for _, pb := range parseSendcmdXML(sec["PBIND"]) {
			if strings.Contains(pb.Fields["LANViewName"], "BRPORT2") {
				hasBridgeOnLAN1 = true
				break
			}
		}
	}

	linkMap := parsePortLinkMap(sec["LINKS"])
	speedMap := parsePortSpeedMap(sec["PORTSPEED"])
	// Collect real hardware metrics (CPU, cores, BogoMIPS, RAM breakdown, /proc/tempsensor)
	hw := &HardwareMetrics{PowerSensorSupported: false}
	hw.SoC, hw.CPUModel, hw.CPUArch, hw.CPUCores, hw.CPUBogoMIPS, hw.CPUEstMHz = parseVaultCPUInfo(sec["CPUINFO"])
	hw.CPUPercent = computeVaultCPUPercent(target, sec["CPUSTAT"])
	hw.RAMTotalMB, hw.RAMAvailMB, hw.RAMUsedMB, hw.RAMUsedPct = parseVaultMemInfoMB(sec["MEM"])
	if tc, ok := parseVaultTempSensor(sec["TEMP"]); ok {
		hw.TempC = tc
		hw.TempValid = true
		tempSrc := "/proc/tempsensor"
		for _, tl := range strings.Split(sec["TEMP"], "\n") {
			if strings.HasPrefix(strings.TrimSpace(tl), "SRC=") {
				tempSrc = strings.TrimPrefix(strings.TrimSpace(tl), "SRC=")
				break
			}
		}
		hw.TempSource = tempSrc
	}
	if mhz := parseVaultCPUFreqMHz(sec["CPUFREQ"]); mhz > 0 {
		hw.CPUFreqMHz = mhz
	}
	if cores := parseVaultCPUUsage(sec["CPUUSAGE"]); len(cores) > 0 {
		hw.CPUPerCore = cores
	}
	if br := parseVaultBootRecord(sec["BOOTREC"]); br != "" {
		hw.BootReason = br
	}
	if t, ok := parseVaultIwprivStatTemp(sec["WFTEMP2G"]); ok {
		hw.WiFiTemp2G = t
	}
	if t, ok := parseVaultIwprivStatTemp(sec["WFTEMP5G"]); ok {
		hw.WiFiTemp5G = t
	}
	res.HW = hw
	if svcs := parseVaultServicesSection(sec["SERVICES"]); len(svcs) > 0 {
		res.Services = svcs
	}
	swMap := parseVaultSwitchBlock(sec["SWST"])
	ifProfiles := rc.getIfaceProfiles(target)
	ifMetaMAC := make(map[string]string)
	ifMetaMTU := make(map[string]int)
	for _, ln := range strings.Split(sec["IFMETA"], "\n") {
		mp := strings.Split(strings.TrimSpace(ln), "|")
		if len(mp) >= 3 && mp[0] != "" {
			ifMetaMAC[mp[0]] = strings.ToUpper(strings.TrimSpace(mp[1]))
			mv, _ := strconv.Atoi(strings.TrimSpace(mp[2]))
			ifMetaMTU[mp[0]] = mv
		}
	}
	for _, r := range parseSendcmdXML(sec["ETH"]) {
		ifn := r.Fields["IFName"]
		if ifn == "" {
			continue
		}
		alias := r.Fields["AliasName"]
		if alias == "" {
			alias = strings.ToUpper(ifn)
		}
		adminEn := r.Fields["Enable"] == "1"
		portIdx := vaultEthPortIdx(ifn, r.No)
		swSt := swMap[portIdx]
		linkUp := adminEn && ((swSt.Valid && swSt.LinkUp) || (!swSt.Valid && linkMap[ifn]))
		isWAN := strings.Contains(strings.ToUpper(alias), "WAN") || r.Fields["UpStream"] == "1"
		isPeer := peerIf != "" && strings.EqualFold(ifn, peerIf)
		isBridge := target == "we" && hasBridgeOnLAN1 && (strings.EqualFold(ifn, "eth0") || strings.EqualFold(alias, "LAN1"))
		sp := speedMap[ifn]
		cfgSpd, _ := strconv.Atoi(strings.TrimSpace(r.Fields["MaxBitRate"]))
		cfgDup, _ := strconv.Atoi(strings.TrimSpace(r.Fields["DuplexMode"]))
		liveMAC := ifMetaMAC[ifn]
		if liveMAC == "" {
			liveMAC = strings.ToUpper(strings.TrimSpace(r.Fields["MACAddress"]))
		}
		ov, hasCustom := ifProfiles[ifn]
		if hasCustom && ov.Alias != "" {
			alias = ov.Alias
		}
		res.Ports = append(res.Ports, RouterPortInfo{
			Row:          r.No,
			IFName:       ifn,
			Alias:        alias,
			AdminEnabled: adminEn,
			LinkUp:       linkUp,
			RxBps:        sp[0],
			TxBps:        sp[1],
			IsWAN:        isWAN,
			IsPeerLink:   isPeer,
			IsBridgeLink: isBridge,
			Protected:    false,
			SpeedCode:    swSt.SpeedCode,
			SpeedLabel:   swSt.SpeedLabel,
			DuplexCode:   swSt.DuplexCode,
			DuplexLabel:  swSt.DuplexLabel,
			CfgSpeed:     cfgSpd,
			CfgDuplex:    cfgDup,
			AutoNeg:      r.Fields["AutoNegEn"] == "1",
			Isolate:      r.Fields["PortIsolateEn"] == "1",
			FlowCtrl:     r.Fields["FlowCtlEn"] == "1",
			EEE:          r.Fields["EEEEnable"] == "1",
			MAC:          liveMAC,
			MTU:          ifMetaMTU[ifn],
			CustomSaved:  hasCustom,
		})
	}

	wifi6Keys := []string{"SUBeamform", "DownLinkOFDMA", "UPLinkOFDMA", "DownLinkMUMIMO", "UPLinkMUMIMO", "TWTSupport", "SpatialReuse", "MUMIMO", "VHTSubfer"}
	for _, r := range parseSendcmdXML(sec["WBASE"]) {
		band := "2.4GHz"
		if r.Fields["Band"] == "1" {
			band = "5GHz"
		}
		w6 := make(map[string]string)
		hasW6 := false
		for _, k := range wifi6Keys {
			if val, exists := r.Fields[k]; exists {
				w6[k] = val
				if k == "DownLinkOFDMA" || k == "SUBeamform" || k == "TWTSupport" {
					hasW6 = true
				}
			}
		}
		res.Radios = append(res.Radios, RouterRadioInfo{
			Row:                r.No,
			ViewName:           r.Fields["ViewName"],
			Band:               band,
			RadioStatus:        r.Fields["RadioStatus"] == "1",
			Channel:            r.Fields["Channel"],
			AutoChannelEnabled: r.Fields["AutoChannelEnabled"] == "1",
			BandWidth:          r.Fields["BandWidth"],
			TxPower:            r.Fields["TxPower"],
			PowerEnhance:       r.Fields["PowerEnhance"] == "1",
			Standard:           r.Fields["Standard"],
			SGIEnabled:         r.Fields["SGIEnabled"] == "1",
			SSIDIsolation:      r.Fields["SSIDIsolationEnable"] == "1",
			Vendor:             r.Fields["Vendor"],
			Model:              r.Fields["Model"],
			SupportsWiFi6:      hasW6,
			WiFi6Fields:        w6,
		})
	}

	type pskEntry struct {
		row  int
		pass string
	}
	pskMap := make(map[string]pskEntry)
	for _, r := range parseSendcmdXML(sec["WPSK"]) {
		vn := r.Fields["WLANViewName"]
		pw := r.Fields["KeyPassphrase"]
		if pw == "" || isMaskedStars(pw) {
			pw = r.Fields["PreSharedKey"]
		}
		if vn != "" {
			pskMap[vn] = pskEntry{row: r.No, pass: pw}
		}
	}

	iwESSIDs := parseIWConfigESSIDs(sec["IWCFG"])
	wcfgRows := parseSendcmdXML(sec["WCFG"])
	wssidMap := parseWlandDiagSSIDInfo(sec["WSSID"])
	if target == "we" && len(wssidMap) > 0 {
		var driftCands []weSSIDDriftCandidate
		for _, r := range wcfgRows {
			ifn := r.Fields["IfName"]
			vn := r.Fields["ViewName"]
			en := r.Fields["Enable"] == "1"
			dbS := wssidMap[vn]
			if !en || dbS == "" || iwESSIDs[ifn] == "" || dbS == iwESSIDs[ifn] {
				continue
			}
			entry, hasEntry := auth.SSIDCache[pendingSSIDKeyVault("we", r.No)]
			hasPendMatch := hasEntry && strings.TrimSpace(entry.ESSID) == dbS
			driftCands = append(driftCands, weSSIDDriftCandidate{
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
			if freshIW := rc.autoSyncWEDriftedSSIDs(driftCands); len(freshIW) > 0 {
				iwESSIDs = freshIW
			}
		}
	}

	apBandMap := make(map[string]string)
	for _, r := range wcfgRows {
		ifn := r.Fields["IfName"]
		vn := r.Fields["ViewName"]
		en := r.Fields["Enable"] == "1"
		band := "2.4GHz"
		if strings.Contains(ifn, "5g") || ifn == "wlan5" || ifn == "wlan6" || ifn == "wlan7" || ifn == "wlan8" || ifn == "wlan9" {
			band = "5GHz"
		}
		if vn != "" {
			apBandMap[vn] = band
		}
		isPrimary := ifn == "wlan0" || ifn == "wlan5g0" || ifn == "wlan5"
		if !isPrimary && !en {
			continue
		}
		dbESSID := r.Fields["ESSID"]
		if (target == "we" || target == "vf") && (dbESSID == "" || isMaskedStars(dbESSID)) {
			if realDB := wssidMap[vn]; realDB != "" {
				dbESSID = realDB
			}
		}
		entry, hasEntry := auth.SSIDCache[pendingSSIDKeyVault(target, r.No)]
		essid, liveESSID, pendingReboot, clearCache := reconcileESSIDVault(dbESSID, iwESSIDs[ifn], entry, hasEntry)
		if clearCache {
			rc.deletePendingSSID(target, r.No)
		}
		pk := pskMap[vn]
		pw := pk.pass
		masked := false
		if pw == "" || isMaskedStars(pw) {
			pw = ""
			if en && target == "we" && reIdentSafe.MatchString(ifn) {
				if wscOut, werr := rc.weExec("iwpriv " + ifn + " get_wsc_profile"); werr == nil {
					if key := parseWSCProfileKey(wscOut); key != "" {
						pw = key
					}
				}
			}
			if pw == "" {
				cacheKey := fmt.Sprintf("%s|%d", target, pk.row)
				if cached, ok := auth.WiFiPassCache[cacheKey]; ok && cached != "" {
					pw = cached
				}
			}
			if pw == "" {
				masked = true
			}
		}
		res.SSIDs = append(res.SSIDs, RouterSSIDInfo{
			Row:           r.No,
			ViewName:      vn,
			IFName:        ifn,
			Alias:         r.Fields["Alias"],
			Band:          band,
			Enable:        en,
			ESSID:         essid,
			LiveESSID:     liveESSID,
			PendingReboot: pendingReboot,
			Hidden:        r.Fields["ESSIDHideEnable"] == "1",
			MaxUsers:      r.Fields["MaxUserNum"],
			VapIsolation:  r.Fields["VapIsolationEnable"] == "1",
			ForceWiFi5:    r.Fields["ForceWiFi5"],
			PSKRow:        pk.row,
			Password:      pw,
			PassMasked:    masked,
		})
	}

	var hasDBS, dbsVal, hasEBS, ebsVal bool
	for _, r := range parseSendcmdXML(sec["WSET"]) {
		if v, ok := r.Fields["DualBandSync"]; ok {
			hasDBS = true
			dbsVal = (v == "1")
		}
	}
	for _, r := range parseSendcmdXML(sec["MAPM"]) {
		if v, ok := r.Fields["EnBandSteer"]; ok {
			hasEBS = true
			ebsVal = (v == "1")
		}
	}
	if hasDBS || hasEBS {
		eff := dbsVal
		if hasDBS && hasEBS {
			eff = dbsVal && ebsVal
			res.BandSteerMismatch = (dbsVal != ebsVal)
		} else if hasEBS {
			eff = ebsVal
		}
		res.DualBandSync = &eff
		if hasEBS {
			eb := ebsVal
			res.BandSteerEnable = &eb
		}
	}

	res.Clients = parseWLANClients(target, sec["WAD"], apBandMap)

	pppRows := parseSendcmdXML(sec["PPP"])
	for _, r := range pppRows {
		if r.Fields["Username"] != "" || r.No == 0 {
			res.PPPoE = &RouterPPPoEInfo{
				Row:               r.No,
				ViewName:          r.Fields["ViewName"],
				Name:              r.Fields["Name"],
				Enable:            r.Fields["Enable"] == "1",
				Username:          r.Fields["Username"],
				Password:          r.Fields["Password"],
				MaxMRUSize:        r.Fields["MaxMRUSize"],
				ConnectionTrigger: r.Fields["ConnectionTrigger"],
			}
			if r.Fields["Username"] != "" {
				break
			}
		}
	}

	dslRows := parseSendcmdXML(sec["DSL"])
	if len(dslRows) > 0 {
		r := dslRows[0]
		res.DSL = &RouterDSLInfo{
			Row:       r.No,
			Enable:    r.Fields["Enable"] == "1",
			BitSwap:   r.Fields["BitSwapEnable"] == "1",
			SRA:       r.Fields["SRAEnable"] == "1",
			GINPDS:    r.Fields["GINPDSEnable"] == "1",
			GINPUS:    r.Fields["GINPUSEnable"] == "1",
			Vectoring: r.Fields["VectorEnable"] == "1",
		}
	}

	seenTbl := make(map[string]bool)
	for _, ln := range strings.Split(sec["TABLES"], "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 && reIdentSafe.MatchString(f[1]) {
			if !seenTbl[f[1]] {
				seenTbl[f[1]] = true
				res.Tables = append(res.Tables, f[1])
			}
		}
	}
	sort.Strings(res.Tables)
	ifaces, liveRates := rc.buildVaultInterfaces(target, sec["NETDEV"], sec["IFMETA"], res.Ports, res.SSIDs, ifProfiles)
	for i := range res.Ports {
		if res.Ports[i].RxBps == 0 && res.Ports[i].TxBps == 0 {
			if lr, ok := liveRates[res.Ports[i].IFName]; ok {
				res.Ports[i].RxBps = lr[0]
				res.Ports[i].TxBps = lr[1]
			}
		}
	}
	res.Interfaces = ifaces
	res.OK = true
	return res
}

// --- v7.0 On-Demand WE PON / Optical / VoIP / VLAN / TR-069 Center (/router/pon_voip) ---

func (rc *RouterController) handlePONVoIP(w http.ResponseWriter, r *http.Request) {
	script := strings.TrimSpace(`
echo "@@SEC:SETMAC@@"; setmac show 2>/dev/null
echo "@@SEC:OPTIC_P@@"; opticaltst -getpara_g 2>/dev/null
echo "@@SEC:OPTIC_X@@"; opticaltst -gettransceiverinfo 2>/dev/null
echo "@@SEC:GPONCFG@@"; sendcmd 1 DB p GPONCFG 2>/dev/null
echo "@@SEC:DEVINFO@@"; sendcmd 1 DB p DevInfo 2>/dev/null
echo "@@SEC:VOIP_SRV@@"; sendcmd 1 DB p VoIPSIPServer 2>/dev/null
echo "@@SEC:VOIP_LINE@@"; sendcmd 1 DB p VoIPSIPLine 2>/dev/null
echo "@@SEC:VOIP_VP@@"; sendcmd 1 DB p VoIPVPLine 2>/dev/null
echo "@@SEC:WANCPPP@@"; sendcmd 1 DB p WANCPPP 2>/dev/null
echo "@@SEC:WANCIP@@"; sendcmd 1 DB p WANCIP 2>/dev/null
echo "@@SEC:ETHVLAN@@"; sendcmd 1 DB p EthVlan 2>/dev/null
echo "@@SEC:PBIND@@"; sendcmd 1 DB p PortBinding 2>/dev/null
echo "@@SEC:VLAN@@"; sendcmd 1 DB p VLAN 2>/dev/null
echo "@@SEC:TR069@@"; sendcmd 1 DB p MgtServer 2>/dev/null
echo "@@SEC:ENV@@"; [ -r /userconfig/regioncode_record ] && cat /userconfig/regioncode_record; echo ""; [ -r /userconfig/flag_type ] && cat /userconfig/flag_type
`)
	raw, err := rc.weExec(script)
	if err != nil && raw == "" {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	sec := splitSections(raw)

	sm := parseSetmacShow(sec["SETMAC"])
	vendorASCII := sm["VENDORID"].ASCII
	gponSNPart := sm["GPONSN"].ASCII
	fullGPONSN := sm["SN"].ASCII
	if fullGPONSN == "" && vendorASCII != "" && gponSNPart != "" {
		fullGPONSN = vendorASCII + gponSNPart
	}
	fullGPONHex := ""
	if fullGPONSN != "" {
		fullGPONHex = strings.ToUpper(hex.EncodeToString([]byte(fullGPONSN)))
	}

	macs := make([]map[string]string, 0, 6)
	for i := 1; i <= 8; i++ {
		k := fmt.Sprintf("MAC%d", i)
		if it, ok := sm[k]; ok && it.IsSet {
			macs = append(macs, map[string]string{"name": k, "value": it.Display})
		}
	}

	gponCfg := map[string]string{}
	if rows := parseSendcmdXML(sec["GPONCFG"]); len(rows) > 0 {
		for _, k := range []string{"LoidState", "MTU", "MTU_MAX", "GemPort_Max", "Tcont_Max", "TcontQueue_Max", "SfThreshold", "SdThreshold", "RidFlag", "PwFlag", "MibSynState", "LogicDetectEn"} {
			if v, ok := rows[0].Fields[k]; ok {
				gponCfg[k] = v
			}
		}
	}

	devInfo := map[string]string{}
	if rows := parseSendcmdXML(sec["DEVINFO"]); len(rows) > 0 {
		for _, k := range []string{"ManuFacturer", "ManuFacturerOui", "ModelName", "ProductClass", "SerialNumber", "HardwareVer", "SoftwareVer", "BootVer", "VerDate"} {
			if v, ok := rows[0].Fields[k]; ok {
				devInfo[k] = v
			}
		}
	}

	optical := parseOpticalPara(sec["OPTIC_P"], sec["OPTIC_X"])

	voip := map[string]interface{}{
		"registered": false,
	}
	if rows := parseSendcmdXML(sec["VOIP_SRV"]); len(rows) > 0 {
		f := rows[0].Fields
		voip["region"] = f["CountryRegion"]
		voip["proxy1"] = f["ProxyServer1"]
		voip["proxy1_port"] = f["ProxyServerPort1"]
		voip["proxy1_proto"] = f["ProxyServerTransport1"]
		voip["proxy2"] = f["ProxyServer2"]
		voip["outbound1"] = f["OutboundProxy1"]
		voip["registrar1"] = f["RegistrarServer1"]
		voip["registrar1_port"] = f["RegistrarServerPort1"]
		voip["registrar1_proto"] = f["RegistrarServerTransport1"]
		voip["server_domain"] = f["ServerDomain"]
	}
	if rows := parseSendcmdXML(sec["VOIP_LINE"]); len(rows) > 0 {
		f := rows[0].Fields
		voip["sip_enable"] = f["Enable"] == "1"
		voip["reg_status"] = f["RegStatus"]
		voip["reg_reason"] = f["RegReason"]
		voip["reg_time"] = f["RegTime"]
		voip["t38_enable"] = f["T38Enable"] == "1"
	}
	if rows := parseSendcmdXML(sec["VOIP_VP"]); len(rows) > 0 {
		f := rows[0].Fields
		voip["is_online"] = f["IsOnline"] == "1"
		voip["vp_reg_status"] = f["VoIPRegStatus"]
		voip["led_status"] = f["LedStatus"] == "1"
		voip["registered"] = (f["IsOnline"] == "1" || f["VoIPRegStatus"] == "3")
	}

	// WAN & VLAN Summary
	wanProfiles := make([]map[string]string, 0)
	for _, row := range parseSendcmdXML(sec["WANCPPP"]) {
		wanProfiles = append(wanProfiles, map[string]string{
			"type":     "PPP / Bridge",
			"view":     row.Fields["ViewName"],
			"name":     row.Fields["WANCName"],
			"eth_vlan": row.Fields["EthVlan"],
		})
	}
	for _, row := range parseSendcmdXML(sec["WANCIP"]) {
		wanProfiles = append(wanProfiles, map[string]string{
			"type":     "IP / OMCI",
			"view":     row.Fields["ViewName"],
			"name":     row.Fields["WANCName"],
			"eth_vlan": row.Fields["EthVlan"],
			"addr_typ": row.Fields["AddressingType"],
		})
	}
	ethVlans := make([]map[string]string, 0)
	for _, row := range parseSendcmdXML(sec["ETHVLAN"]) {
		ethVlans = append(ethVlans, map[string]string{
			"view":     row.Fields["ViewName"],
			"alias":    row.Fields["Alias"],
			"vlan_id":  row.Fields["VLANID"],
			"priority": row.Fields["8021Priority"],
			"enable":   row.Fields["Enable"],
			"status":   row.Fields["Status"],
		})
	}
	portBindings := make([]map[string]string, 0)
	for _, row := range parseSendcmdXML(sec["PBIND"]) {
		portBindings = append(portBindings, map[string]string{
			"view": row.Fields["ViewName"],
			"wan":  row.Fields["WANViewName"],
			"lan":  row.Fields["LANViewName"],
		})
	}
	vlanSet := make(map[string]bool)
	for _, row := range parseSendcmdXML(sec["VLAN"]) {
		for _, k := range []string{"MatchOutVid", "TargetOutVid"} {
			v := strings.TrimSpace(row.Fields[k])
			if v != "" && v != "0" && v != "65534" && v != "65535" {
				vlanSet[v] = true
			}
		}
	}
	vlanIDs := make([]string, 0, len(vlanSet))
	for v := range vlanSet {
		vlanIDs = append(vlanIDs, v)
	}
	sort.Strings(vlanIDs)

	tr069 := map[string]interface{}{
		"disabled_safe": true,
	}
	if rows := parseSendcmdXML(sec["TR069"]); len(rows) > 0 {
		f := rows[0].Fields
		en := f["Tr069Enable"] == "1"
		per := f["PeriodicInformEnable"] == "1"
		tr069["url"] = f["URL"]
		tr069["enable"] = en
		tr069["periodic_enable"] = per
		tr069["periodic_interval"] = f["PeriodicInformInterval"]
		tr069["conn_req_port"] = f["ConnectionRequestURL"]
		tr069["disabled_safe"] = !en && !per
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":          true,
		"captured_at": time.Now().Format("2006-01-02 15:04:05"),
		"pon": map[string]interface{}{
			"gpon_sn":      fullGPONSN,
			"gpon_sn_hex":  fullGPONHex,
			"vendor_id":    vendorASCII,
			"vendor_hex":   sm["VENDORID"].Compact,
			"sn_suffix":    gponSNPart,
			"sn_suffix_hx": sm["GPONSN"].Compact,
			"gpon_pwd":     sm["GPONPWD"].Display,
			"gpon_pwd_hex": sm["GPONPWD"].Compact,
			"oui":          sm["OUI"].Display,
			"loid":         sm["PONLOID"].Display,
			"pon_passwd":   sm["PONPASSWD"].Display,
			"reg_id":       sm["REG_ID"].Display,
			"psk":          sm["PSK"].Display,
			"macs":         macs,
			"cfg":          gponCfg,
		},
		"optical":       optical,
		"voip":          voip,
		"wan_profiles":  wanProfiles,
		"eth_vlans":     ethVlans,
		"port_bindings": portBindings,
		"vlan_ids":      vlanIDs,
		"tr069":         tr069,
		"dev_info":      devInfo,
		"env_raw":       strings.TrimSpace(sec["ENV"]),
		"we_led_note":   "hardware-locked (tso alloff disabled for GPON safety)",
	})
}

// --- v7.1 Read-Only LED Hardware Status (/router/leds) ---

func (rc *RouterController) handleLEDs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":           true,
			"we_supported": false,
			"we_note":      "إطفاء لمبات راوتر WE F670L غير مدعوم برمجياً بأمان (النواة تتجاهل tso alloff وعبث الـ GPIO يؤثر على ليزر الفايبر LOS)",
		})
	case http.MethodPost:
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":           true,
			"we_supported": false,
			"message":      "تم إيقاف أوامر اللمبات البرمجية على WE F670L لحماية استقرار ليزر الفايبر (LOS)",
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- v7.0 Router Credentials Manager with Live Login Test & Watchdog Sync ---

func (rc *RouterController) handleCreds(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		authRaw, _ := rc.weExec("sendcmd 1 DB p DevAuthInfo")
		telRaw, _ := rc.weExec("sendcmd 1 DB p TelnetCfg")
		weAccounts := make([]map[string]interface{}, 0)
		for _, row := range parseSendcmdXML(authRaw) {
			weAccounts = append(weAccounts, map[string]interface{}{
				"row":       row.No,
				"view_name": row.Fields["ViewName"],
				"app_id":    row.Fields["AppID"],
				"level":     row.Fields["Level"],
				"enable":    row.Fields["Enable"] == "1",
				"chg_pwd":   row.Fields["ChgPwd"] == "1",
			})
		}
		weTelnet := map[string]interface{}{}
		if rows := parseSendcmdXML(telRaw); len(rows) > 0 {
			f := rows[0].Fields
			weTelnet["ts_enable"] = f["TS_Enable"] == "1"
			weTelnet["lan_enable"] = f["Lan_Enable"] == "1"
			weTelnet["ts_port"] = f["TS_Port"]
			weTelnet["max_con"] = f["Max_Con_Num"]
		}
		a := rc.getAuth()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":          true,
			"we_accounts": weAccounts,
			"we_telnet":   weTelnet,
			"vf_host":     a.VFHost,
			"vf_user":     a.VFUser,
			"vf_pass_set": strings.TrimSpace(a.VFPass) != "",
		})

	case http.MethodPost:
		var req struct {
			Scope   string `json:"scope"` // "we_web" | "we_telnet"
			Row     int    `json:"row"`
			NewUser string `json:"new_user"`
			NewPass string `json:"new_pass"`
			Enable  *bool  `json:"enable"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
			return
		}
		req.NewUser = strings.TrimSpace(req.NewUser)
		if req.NewUser == "" && req.NewPass == "" && req.Enable == nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "أدخل اسم مستخدم أو كلمة مرور جديدة"})
			return
		}
		if req.NewUser != "" && !isValidCredString(req.NewUser) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "اسم المستخدم يحتوي على مسافات أو رموز غير مسموحة (' \" \\ ` ;)"})
			return
		}
		if req.NewPass != "" && !isValidCredString(req.NewPass) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "كلمة المرور تحتوي على مسافات أو رموز غير مسموحة (' \" \\ ` ;)"})
			return
		}

		switch req.Scope {
		case "we_web":
			if req.Row < 0 || req.Row > 10 {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "رقم الصف غير صالح"})
				return
			}
			var cmds []string
			if req.NewUser != "" {
				cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DevAuthInfo %d User %s", req.Row, shellQuote(req.NewUser)))
			}
			if req.NewPass != "" {
				cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DevAuthInfo %d Pass %s", req.Row, shellQuote(req.NewPass)))
			}
			if req.Enable != nil {
				ev := "0"
				if *req.Enable {
					ev = "1"
				}
				cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DevAuthInfo %d Enable %s", req.Row, ev))
			}
			cmds = append(cmds, "sendcmd 1 DB save")
			out, err := rc.weExec(strings.Join(cmds, "; "))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "فشل تحديث حساب ويب WE: " + err.Error(), "output": out})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":      true,
				"message": fmt.Sprintf("تم تحديث وحفظ حساب ويب راوتر WE (صف %d) في الفلاش بنجاح", req.Row),
			})

		case "we_telnet":
			if req.NewUser == "" || req.NewPass == "" {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "لتحديث تلنت WE بأمان واختباره فوراً يجب إدخال اسم المستخدم وكلمة المرور معاً"})
				return
			}
			cmds := []string{
				fmt.Sprintf("sendcmd 1 DB set TelnetCfg 0 TS_UName %s", shellQuote(req.NewUser)),
				fmt.Sprintf("sendcmd 1 DB set TelnetCfg 0 TS_UPwd %s", shellQuote(req.NewPass)),
				"sendcmd 1 DB set TelnetCfg 0 TS_Enable 1",
				"sendcmd 1 DB set TelnetCfg 0 Lan_Enable 1",
				"sendcmd 1 DB save",
			}
			out, err := rc.weExec(strings.Join(cmds, "; "))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "فشل تحديث تلنت WE: " + err.Error(), "output": out})
				return
			}
			time.Sleep(800 * time.Millisecond)
			testErr := testTelnetLogin("127.0.0.1", "23", req.NewUser, req.NewPass, 5*time.Second)
			if testErr != nil {
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"ok":      true,
					"tested":  false,
					"message": "تم الحفظ في TelnetCfg، لكن اختبار الدخول الفوري أرجع ملاحظة: " + testErr.Error(),
				})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":      true,
				"tested":  true,
				"message": "تم تغيير بيانات تلنت راوتر WE ونجح اختبار الدخول الفوري (Live Login Test ✓)",
			})

		default:
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "نطاق غير معروف (we_web أو we_telnet)"})
		}

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (rc *RouterController) handleTestVF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Host     string `json:"host"`
		User     string `json:"user"`
		Pass     string `json:"pass"`
		SaveOnOK bool   `json:"save_on_ok"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}
	if hasControlNewline(req.Host) || hasControlNewline(req.User) || hasControlNewline(req.Pass) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "بيانات الدخول تحتوي على محارف أسطر غير مسموحة"})
		return
	}
	auth := rc.getAuth()
	savedHost := strings.TrimSpace(auth.VFHost)
	if savedHost == "" {
		savedHost = defaultVFHost
	}
	if sip := net.ParseIP(savedHost).To4(); sip != nil {
		savedHost = sip.String()
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = savedHost
	}
	parsedHost := net.ParseIP(host).To4()
	if parsedHost == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "عنوان IP غير صالح"})
		return
	}
	host = parsedHost.String()
	user := strings.TrimSpace(req.User)
	if user == "" {
		user = strings.TrimSpace(auth.VFUser)
	}
	if user == "" {
		user = defaultVFUser
	}
	pass := req.Pass
	if pass == "" {
		if host != savedHost {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok":    false,
				"error": "يجب إدخال كلمة المرور عند اختبار عنوان IP مختلف عن العنوان المحفوظ",
			})
			return
		}
		pass = auth.VFPass
	}
	if hasControlNewline(user) || hasControlNewline(pass) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "بيانات الدخول تحتوي على محارف أسطر غير مسموحة"})
		return
	}

	rc.vfMu.Lock()
	testErr := testTelnetLogin(host, "23", user, pass, 6*time.Second)
	rc.vfMu.Unlock()

	if testErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":     false,
			"tested": false,
			"error":  "فشل اختبار الدخول الفوري على فودافون: " + testErr.Error(),
		})
		return
	}

	if req.SaveOnOK {
		rc.mu.Lock()
		rc.auth.VFHost = host
		rc.auth.VFUser = user
		rc.auth.VFPass = pass
		saveErr := rc.saveAuthLocked()
		rc.mu.Unlock()
		if saveErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
				"ok":     false,
				"tested": true,
				"error":  "نجح الدخول لكن فشل حفظ routers_auth.json: " + saveErr.Error(),
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"tested":  true,
		"saved":   req.SaveOnOK,
		"message": "نجح اختبار الدخول الفوري على فودافون وتزامنت بيانات watchdog و routers_auth.json ✓",
	})
}

// --- Existing HTTP Handlers ---

func (rc *RouterController) handleAuth(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a := rc.getAuth()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":          true,
			"vf_host":     a.VFHost,
			"vf_user":     a.VFUser,
			"vf_pass_set": strings.TrimSpace(a.VFPass) != "",
		})

	case http.MethodPost:
		var req struct {
			VFHost string `json:"vf_host"`
			VFUser string `json:"vf_user"`
			VFPass string `json:"vf_pass"`
			Test   bool   `json:"test"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
			return
		}
		if hasControlNewline(req.VFHost) || hasControlNewline(req.VFUser) || hasControlNewline(req.VFPass) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "بيانات الدخول تحتوي على محارف أسطر غير مسموحة"})
			return
		}
		cur := rc.getAuth()
		candHost := strings.TrimSpace(cur.VFHost)
		if candHost == "" {
			candHost = defaultVFHost
		}
		if h := strings.TrimSpace(req.VFHost); h != "" {
			ip := net.ParseIP(h).To4()
			if ip == nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "عنوان IP غير صالح"})
				return
			}
			candHost = ip.String()
		}
		candUser := strings.TrimSpace(cur.VFUser)
		if candUser == "" {
			candUser = defaultVFUser
		}
		if u := strings.TrimSpace(req.VFUser); u != "" {
			candUser = u
		}
		candPass := cur.VFPass
		if req.VFPass != "" {
			candPass = req.VFPass
		}
		if hasControlNewline(candHost) || hasControlNewline(candUser) || hasControlNewline(candPass) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "بيانات الدخول تحتوي على محارف أسطر غير مسموحة"})
			return
		}
		if req.Test {
			if _, err := rc.vfExecWithCreds(candHost, candUser, candPass, "echo ok", 8*time.Second); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
		}
		rc.mu.Lock()
		rc.auth.VFHost = candHost
		rc.auth.VFUser = candUser
		rc.auth.VFPass = candPass
		err := rc.saveAuthLocked()
		rc.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		msg := "تم حفظ بيانات تلنت راوتر فودافون ومزامنة watchdog بنجاح"
		if req.Test {
			msg = "تم حفظ بيانات تلنت راوتر فودافون ومزامنة watchdog واختبار الاتصال بنجاح"
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": msg})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (rc *RouterController) handlePSKCache(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a := rc.getAuth()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "cache": a.WiFiPassCache})
	case http.MethodPost:
		var req struct {
			Target string `json:"target"`
			PSKRow int    `json:"psk_row"`
			Pass   string `json:"pass"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid json"})
			return
		}
		t := strings.ToLower(strings.TrimSpace(req.Target))
		if t != "vf" && t != "we" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid target"})
			return
		}
		rc.setCachedWiFiPass(t, req.PSKRow, req.Pass)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (rc *RouterController) handleSSIDCache(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a := rc.getAuth()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "cache": a.SSIDCache})
	case http.MethodPost:
		var req struct {
			Action      string `json:"action"` // "set" | "delete"
			Target      string `json:"target"`
			Row         int    `json:"row"`
			ESSID       string `json:"essid"`
			LiveAtApply string `json:"live_at_apply"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid json"})
			return
		}
		t := strings.ToLower(strings.TrimSpace(req.Target))
		if t != "vf" && t != "we" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid target"})
			return
		}
		if req.Row < 0 || req.Row > 256 {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid row"})
			return
		}
		if strings.ContainsAny(req.ESSID, "\r\n\x00") || strings.ContainsAny(req.LiveAtApply, "\r\n\x00") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid characters"})
			return
		}
		switch strings.ToLower(strings.TrimSpace(req.Action)) {
		case "delete":
			rc.deletePendingSSID(t, req.Row)
		default:
			if strings.TrimSpace(req.ESSID) == "" || isMaskedStars(req.ESSID) {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid essid"})
				return
			}
			rc.setPendingSSID(t, req.Row, req.ESSID, req.LiveAtApply)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (rc *RouterController) handleStatus(w http.ResponseWriter, r *http.Request) {
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	if target != "we" && target != "vf" {
		target = "vf"
	}
	payload := rc.collectStatus(target)
	code := http.StatusOK
	if !payload.OK {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, payload)
}

func (rc *RouterController) handleWiFiClients(w http.ResponseWriter, r *http.Request) {
	auth := rc.getAuth()
	rawWE, weCfgErr := rc.weExec(`sendcmd 1 DB p WLANCfg; echo "@@SEC:IWCFG@@"; iwconfig; echo "@@SEC:WSSID@@"; wlandiagcli show ssidinfo 2>/dev/null`)
	weCfg := rawWE
	iwOut := ""
	wssidRaw := ""
	if p1 := strings.SplitN(rawWE, "@@SEC:IWCFG@@", 2); len(p1) == 2 {
		weCfg = p1[0]
		if p2 := strings.SplitN(p1[1], "@@SEC:WSSID@@", 2); len(p2) == 2 {
			iwOut = p2[0]
			wssidRaw = p2[1]
		} else {
			iwOut = p1[1]
		}
	}
	iwESSIDs := parseIWConfigESSIDs(iwOut)
	wcfgRows := parseSendcmdXML(weCfg)
	wssidMap := parseWlandDiagSSIDInfo(wssidRaw)
	if len(wssidMap) > 0 {
		var driftCands []weSSIDDriftCandidate
		for _, row := range wcfgRows {
			ifn := row.Fields["IfName"]
			vn := row.Fields["ViewName"]
			en := row.Fields["Enable"] == "1"
			dbS := wssidMap[vn]
			if !en || dbS == "" || iwESSIDs[ifn] == "" || dbS == iwESSIDs[ifn] {
				continue
			}
			entry, hasEntry := auth.SSIDCache[pendingSSIDKeyVault("we", row.No)]
			hasPendMatch := hasEntry && strings.TrimSpace(entry.ESSID) == dbS
			driftCands = append(driftCands, weSSIDDriftCandidate{
				Row:        row.No,
				ViewName:   vn,
				IfName:     ifn,
				Enable:     en,
				DBESSID:    dbS,
				LiveESSID:  iwESSIDs[ifn],
				HasPending: hasPendMatch,
			})
		}
		if len(driftCands) > 0 {
			if freshIW := rc.autoSyncWEDriftedSSIDs(driftCands); len(freshIW) > 0 {
				iwESSIDs = freshIW
			}
		}
	}

	apBand := make(map[string]string)
	ssidLabels := make([]string, 0)
	ssidsOK := (weCfgErr == nil)
	for _, row := range wcfgRows {
		ifn := row.Fields["IfName"]
		vn := row.Fields["ViewName"]
		if vn == "" {
			continue
		}
		band := "2.4GHz"
		if strings.Contains(ifn, "5g") || ifn == "wlan5" || ifn == "wlan6" || ifn == "wlan7" || ifn == "wlan8" || ifn == "wlan9" {
			band = "5GHz"
		}
		apBand[vn] = band
		if row.Fields["Enable"] == "1" {
			dbESSID := row.Fields["ESSID"]
			if dbESSID == "" || isMaskedStars(dbESSID) {
				if realDB := wssidMap[vn]; realDB != "" {
					dbESSID = realDB
				}
			}
			entry, hasEntry := auth.SSIDCache[pendingSSIDKeyVault("we", row.No)]
			name, _, _, clearCache := reconcileESSIDVault(dbESSID, iwESSIDs[ifn], entry, hasEntry)
			if clearCache {
				rc.deletePendingSSID("we", row.No)
			}
			if name != "" {
				ssidLabels = append(ssidLabels, fmt.Sprintf("%s: %s", band, name))
			}
		}
	}
	weAD, err := rc.weExec("sendcmd 1 DB p WLANAD")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": false, "clients": []WiFiClientInfo{}, "ssids": ssidLabels, "ssids_ok": ssidsOK, "error": err.Error()})
		return
	}
	clients := parseWLANClients("we", weAD, apBand)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "clients": clients, "ssids": ssidLabels, "ssids_ok": ssidsOK})
}

func (rc *RouterController) handleDBTable(w http.ResponseWriter, r *http.Request) {
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	if target != "we" && target != "vf" {
		target = "vf"
	}
	table := strings.TrimSpace(r.URL.Query().Get("table"))
	if !reIdentSafe.MatchString(table) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "اسم الجدول غير صالح"})
		return
	}
	raw, err := rc.execTarget(target, "sendcmd 1 DB p "+table, 12*time.Second)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	rows := parseSendcmdXML(raw)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "target": target, "table": table, "rows": rows})
}

type dbUpdateItem struct {
	Table string `json:"table"`
	Row   int    `json:"row"`
	Key   string `json:"key"`
	Val   string `json:"val"`
}

func isCriticalTable(tbl string) bool {
	switch strings.ToLower(tbl) {
	case "portbinding", "gponcfg", "vlan", "vlandef", "ethvlan", "omcicfg", "omcipara", "gemport", "tcont", "mgtserver", "tr069info", "dhcp4sserver", "bridge":
		return true
	}
	return false
}

func (rc *RouterController) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target      string         `json:"target"` // "vf" | "we"
		Action      string         `json:"action"` // "port_toggle" | "db_batch"
		PortRow     int            `json:"port_row"`
		IFName      string         `json:"ifname"`
		Enable      bool           `json:"enable"`
		Service     string         `json:"service"`
		Mode        string         `json:"mode"`
		Updates     []dbUpdateItem `json:"updates"`
		Save        *bool          `json:"save"`
		ForceExpert bool           `json:"force_expert"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "طلب غير صالح"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target != "vf" && target != "we" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "الهدف يجب أن يكون vf أو we"})
		return
	}

	doSave := true
	if req.Save != nil {
		doSave = *req.Save
	}

	switch req.Action {
	case "port_toggle":
		if req.PortRow < 0 || req.PortRow > 7 || !reIdentSafe.MatchString(req.IFName) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "بيانات البورت غير صالحة"})
			return
		}
		// Physical port control unlocked (v7.4 — double confirmation handled in UI)
		enVal := "0"
		ifState := "down"
		if req.Enable {
			enVal = "1"
			ifState = "up"
		}
		var cmds []string
		cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d Enable %s", req.PortRow, enVal))
		if target == "we" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 switch_mgr setPortEn %d %s", vaultEthPortIdx(req.IFName, req.PortRow), enVal))
			cmds = append(cmds, fmt.Sprintf("switchtst -spen %d %s", vaultEthPortIdx(req.IFName, req.PortRow), enVal))
			cmds = append(cmds, fmt.Sprintf("ifconfig %s %s", req.IFName, ifState))
		}
		if doSave {
			cmds = append(cmds, "sendcmd 1 DB save")
		}
		out, err := rc.execTarget(target, strings.Join(cmds, "; "), 14*time.Second)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		rc.syncPortEnableOverride(target, req.IFName, req.Enable)
		log.Printf("Router %s port toggle: %s (row %d) -> %s", target, req.IFName, req.PortRow, ifState)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     true,
			"output": out,
			"detail": fmt.Sprintf("تم %s بورت %s وحفظ الإعداد بنجاح", map[bool]string{true: "تشغيل", false: "إيقاف"}[req.Enable], req.IFName),
		})

	case "db_batch":
		if len(req.Updates) == 0 || len(req.Updates) > 40 {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "عدد التعديلات غير صالح"})
			return
		}
		var cmds []string
		hasESSIDUpdate := false
		for _, u := range req.Updates {
			if !reIdentSafe.MatchString(u.Table) || !reIdentSafe.MatchString(u.Key) || u.Row < 0 || u.Row > 256 {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": fmt.Sprintf("بيانات تعديل غير صالحة: %s.%s", u.Table, u.Key)})
				return
			}
			if strings.ContainsAny(u.Val, "\r\n\x00") {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "القيمة تحتوي على رموز غير مسموحة"})
				return
			}
			if strings.EqualFold(u.Table, "TelnetCfg") && (strings.EqualFold(u.Key, "TS_Enable") || strings.EqualFold(u.Key, "Lan_Enable")) && u.Val == "0" {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "حماية Anti-Lockout: ممنوع تعطيل Telnet من اللوحة حتى لا ينقطع التحكم في الراوتر"})
				return
			}
			if strings.EqualFold(u.Table, "TelnetCfg") && strings.EqualFold(u.Key, "Wan_Enable") && strings.TrimSpace(u.Val) != "0" {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "حماية أمنية: ممنوع فتح Telnet للإنترنت الخارجي (Wan_Enable)"})
				return
			}
			if isCriticalTable(u.Table) && !req.ForceExpert {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{
					"ok":    false,
					"error": fmt.Sprintf("حماية حمراء: جدول %s حساس (بريدج/فايبر/TR-069/DHCP) — فعّل «وضع الخبير» أولاً لتعديله.", u.Table),
				})
				return
			}
			if target == "we" && strings.EqualFold(u.Table, "WLANBase") && strings.EqualFold(u.Key, "BandWidth") && u.Val == "4" {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{
					"ok":    false,
					"error": "راوتر WE F670L (Wi-Fi 5) لا يدعم عرض القناة 160MHz (4) — أقصى قيمة مدعومة هي 80MHz (3).",
				})
				return
			}
			if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isMaskedStars(u.Val) {
				hasESSIDUpdate = true
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set %s %d %s %s", u.Table, u.Row, u.Key, shellQuote(u.Val)))
		}
		changes := make([]wifiDBChange, 0, len(req.Updates))
		hasWEWiFiPatch := false
		for _, u := range req.Updates {
			changes = append(changes, wifiDBChange{Table: u.Table, Row: u.Row, Key: u.Key, Val: u.Val})
			if target == "we" && (strings.EqualFold(u.Table, "WLANCfg") || strings.EqualFold(u.Table, "WLANPSK")) {
				hasWEWiFiPatch = true
			}
		}
		var liveBefore map[int]string
		var weStates map[int]weLiveRowState
		if target == "we" && hasWEWiFiPatch {
			weStates = rc.captureWELiveRowStates()
			liveBefore = make(map[int]string, len(weStates))
			for rNo, st := range weStates {
				liveBefore[rNo] = st.LiveESSID
			}
		} else if hasESSIDUpdate {
			liveBefore = rc.captureLiveESSIDByRow(target)
		}
		if doSave {
			cmds = append(cmds, "sendcmd 1 DB save")
		}
		out, err := rc.execTarget(target, strings.Join(cmds, "; "), 18*time.Second)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		for _, u := range req.Updates {
			if strings.EqualFold(u.Table, "WLANPSK") && (strings.EqualFold(u.Key, "KeyPassphrase") || strings.EqualFold(u.Key, "PreSharedKey")) {
				rc.setCachedWiFiPass(target, u.Row, u.Val)
			}
		}
		liveApplied := false
		pendingReboot := false
		detailMsg := fmt.Sprintf("تم تطبيق %d إعداد وحفظهم بنجاح", len(req.Updates))
		if target == "we" && hasWEWiFiPatch {
			cachedPass := rc.resolveWEPasswordsForRows(changes, weStates)
			plan := buildWELiveWiFiPlan(changes, weStates, cachedPass)
			var liveErr error
			if len(plan.Cmds) > 0 {
				var liveOut string
				liveOut, liveErr = rc.execWELivePlanSerialized(plan.Cmds)
				if liveOut != "" {
					out = out + "\n" + liveOut
				}
				if liveErr == nil {
					liveApplied = true
				}
			}
			for rNo, wantSSID := range plan.PendingRows {
				rc.setPendingSSID("we", rNo, wantSSID, liveBefore[rNo])
				pendingReboot = true
			}
			for _, u := range req.Updates {
				if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isMaskedStars(u.Val) {
					if _, isPend := plan.PendingRows[u.Row]; isPend {
						continue
					}
					if liveErr == nil && plan.AppliedRows[u.Row] {
						rc.deletePendingSSID("we", u.Row)
					} else {
						rc.setPendingSSID("we", u.Row, u.Val, liveBefore[u.Row])
						pendingReboot = true
					}
				}
			}
			switch {
			case plan.NeedsPassCache:
				pendingReboot = true
				detailMsg = "⚠️ تم حفظ الاسم في قاعدة البيانات، لكن تردد 2.4GHz على WE يحتاج كلمة المرور لتطبيق الاسم فوراً دون كسر التشفير — اضغط «حفظ للعرض فقط» لكلمة المرور ثم أعد التطبيق، أو أعد تشغيل الراوتر."
			case plan.SkippedOpen:
				pendingReboot = true
				detailMsg = "⚠️ تم الحفظ في قاعدة البيانات فقط — لتشغيل شبكة WE موقوفة فوراً بتشفير WPA2، أدخل كلمة المرور أو احفظها في الكاش أولاً، أو أعد تشغيل الراوتر."
			case liveErr != nil:
				pendingReboot = true
				detailMsg = "⚠️ تم الحفظ في قاعدة البيانات، لكن تعذر التطبيق الفوري على الواي فاي — قد يلزم إعادة التشغيل"
			case liveApplied && !pendingReboot:
				detailMsg = "تم تطبيق إعدادات الواي فاي على WE فوراً وحفظها بنجاح (بدون إعادة تشغيل)"
			}
		} else if target == "vf" {
			vfCards := vfAffectedCardsVault(changes)
			if len(vfCards) > 0 || vfNeedsMultiAPReloadVault(changes) {
				var failedCards []int
				liveApplied, _, failedCards = rc.applyVFChangesLive(changes)
				var liveAfter map[int]string
				if hasESSIDUpdate && liveApplied {
					for try := 0; try < 4; try++ {
						liveAfter = rc.captureLiveESSIDByRow("vf")
						allMatched := true
						for _, u := range req.Updates {
							if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isMaskedStars(u.Val) {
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
				disRows := vfBatchDisabledRowsVault(changes)
				for _, u := range req.Updates {
					if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isMaskedStars(u.Val) {
						if liveApplied && (disRows[u.Row] || liveAfter[u.Row] == u.Val) {
							rc.deletePendingSSID("vf", u.Row)
						} else {
							rc.setPendingSSID("vf", u.Row, u.Val, liveBefore[u.Row])
							pendingReboot = true
						}
					}
				}
				if liveApplied && !pendingReboot {
					detailMsg = fmt.Sprintf("تم تطبيق %d إعداد واي فاي على فودافون فوراً وحفظهم بنجاح (بدون إعادة تشغيل)", len(req.Updates))
				} else if len(failedCards) > 0 || pendingReboot {
					pendingReboot = true
					detailMsg = fmt.Sprintf("⚠️ تم حفظ %d إعداد على فودافون، لكن تعذر التطبيق الفوري الكامل — قد يلزم إعادة التشغيل", len(req.Updates))
				}
			} else if hasESSIDUpdate {
				for _, u := range req.Updates {
					if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isMaskedStars(u.Val) {
						rc.setPendingSSID(target, u.Row, u.Val, liveBefore[u.Row])
						pendingReboot = true
					}
				}
			}
		} else if hasESSIDUpdate {
			for _, u := range req.Updates {
				if strings.EqualFold(u.Table, "WLANCfg") && strings.EqualFold(u.Key, "ESSID") && strings.TrimSpace(u.Val) != "" && !isMaskedStars(u.Val) {
					rc.setPendingSSID(target, u.Row, u.Val, liveBefore[u.Row])
					pendingReboot = true
				}
			}
		}
		log.Printf("Router %s db_batch applied (%d updates, save=%v, live=%v, pending=%v)", target, len(req.Updates), doSave, liveApplied, pendingReboot)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"count":          len(req.Updates),
			"live_applied":   liveApplied,
			"pending_reboot": pendingReboot,
			"detail":         detailMsg,
			"output":         out,
		})

	case "ppp_reconnect":
		ifID, ok := validateVaultPPPIfID(req.IFName)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "معرّف واجهة PPP غير صالح"})
			return
		}
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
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
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "وضع PPP غير معروف"})
			return
		}
		out, err := rc.execTarget(target, cmd, 15*time.Second)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error(), "output": out})
			return
		}
		log.Printf("Router %s ppp_reconnect (%s, mode=%s) ok", target, ifID, mode)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "if_id": ifID, "mode": mode, "output": out})

	case "service_toggle":
		tbl, key, val, ok := resolveVaultServiceToggle(req.Service, req.Enable)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "خدمة غير مدعومة"})
			return
		}
		cmd := fmt.Sprintf("sendcmd 1 DB set %s 0 %s %s", tbl, key, val)
		if doSave {
			cmd += " && sendcmd 1 DB save"
		}
		cmd += fmt.Sprintf(" && sendcmd 1 DB p %s", tbl)
		out, err := rc.execTarget(target, cmd, 15*time.Second)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error(), "output": out})
			return
		}
		verified := false
		for _, row := range parseSendcmdXML(out) {
			if row.No == 0 && row.Fields[key] == val {
				verified = true
				break
			}
		}
		log.Printf("Router %s service_toggle %s (%s.%s=%s, save=%v, verified=%v)", target, req.Service, tbl, key, val, doSave, verified)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":       true,
			"service":  req.Service,
			"table":    tbl,
			"key":      key,
			"val":      val,
			"verified": verified,
			"output":   out,
		})

	default:
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "إجراء غير معروف"})
	}
}

// --- Router Config Backups to USB (/mnt/usb1_1_1/apps/backups/) ---

func (rc *RouterController) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	if target != "we" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "استخدم /router/backup/upload لنسخ كونفيج فودافون الثنائي بدقة"})
		return
	}
	_, _ = rc.weExec("sendcmd 1 DB save")
	data, err := os.ReadFile("/userconfig/cfg/db_user_cfg.xml")
	if err != nil || len(data) == 0 {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": fmt.Sprintf("تعذر قراءة ملف كونفيج WE: %v", err)})
		return
	}
	stamp := strings.TrimSpace(r.URL.Query().Get("stamp"))
	if stamp == "" || !reIdentSafe.MatchString(stamp) {
		stamp = time.Now().Format("20060102_150405")
	}
	fname := fmt.Sprintf("we_db_user_cfg_%s.xml", stamp)
	if err := rc.vault.writeSubFileWithHeal(backupsSubDir, fname, data); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	log.Printf("Saved WE config backup to USB: %s (%d bytes)", fname, len(data))
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "name": fname, "size": len(data)})
}

func (rc *RouterController) handleBackupUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name, err := sanitizeName(r.URL.Query().Get("name"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBackupBytes))
	if err != nil || len(data) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "بيانات الملف فارغة أو غير صالحة"})
		return
	}
	if err := rc.vault.writeSubFileWithHeal(backupsSubDir, name, data); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	log.Printf("Saved router config backup to USB: %s (%d bytes)", name, len(data))
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "name": name, "size": len(data)})
}

func (rc *RouterController) handleBackupsList(w http.ResponseWriter, r *http.Request) {
	rc.vault.mu.RLock()
	defer rc.vault.mu.RUnlock()

	st := detectUSB()
	if st.Mnt == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "الفلاشة غير متصلة"})
		return
	}
	dir := filepath.Join(st.Mnt, rc.vault.subDir, backupsSubDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "files": []interface{}{}})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	type bItem struct {
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		ModTime int64  `json:"mod_time"`
	}
	var list []bItem
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if info, ierr := e.Info(); ierr == nil {
			list = append(list, bItem{Name: e.Name(), Size: info.Size(), ModTime: info.ModTime().Unix()})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name > list[j].Name })
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "files": list})
}

func (rc *RouterController) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	name, err := sanitizeName(r.URL.Query().Get("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	data, err := rc.vault.readSubFileRaw(backupsSubDir, name)
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if cd := mime.FormatMediaType("attachment", map[string]string{"filename": name}); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	} else {
		w.Header().Set("Content-Disposition", "attachment")
	}
	_, _ = w.Write(data)
}
