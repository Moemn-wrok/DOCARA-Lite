// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type UserConfig struct {
	Username          string  `json:"username"`
	Password          string  `json:"password"`
	QuotaGB           float64 `json:"quota_gb"`
	SharedUsers       int     `json:"shared_users"`
	VPNLock           bool    `json:"vpn_lock"`
	Disabled          bool    `json:"disabled,omitempty"`
	DownMbps          float64 `json:"down_mbps"`
	UpMbps            float64 `json:"up_mbps"`
	DurationSec       int64   `json:"duration_sec,omitempty"`
	StartOnFirstLogin bool    `json:"start_on_first_login,omitempty"`
}

type AppConfig struct {
	RouterIP            string             `json:"router_ip"`
	ListenPort          int                `json:"listen_port"`
	BrandSubtitle       string             `json:"brand_subtitle,omitempty"`
	VPNProxyPort        int                `json:"vpn_proxy_port"`
	VPNAllowHTTPHost    bool               `json:"vpn_allow_http_host"`
	VPNSNIDomains       []string           `json:"vpn_sni_domains"`
	LanIface            string             `json:"lan_iface"`
	StateDir            string             `json:"state_dir"`
	MikrotikDir         string             `json:"mikrotik_dir"`
	VaultURL            string             `json:"vault_url,omitempty"`
	VaultToken          string             `json:"vault_token,omitempty"`
	AutoSyncMikrotik    *bool              `json:"auto_sync_mikrotik"`
	EventLogSaveEnabled *bool              `json:"event_log_save_enabled,omitempty"`
	EventLogSaveMin     int                `json:"event_log_save_min,omitempty"`
	EventLogMaxRAM      int                `json:"event_log_max_ram,omitempty"`
	AdminUser           string             `json:"admin_user"`
	AdminPass           string             `json:"admin_pass"`
	TelegramToken       string             `json:"telegram_token"`
	TelegramChatID      int64              `json:"telegram_chat_id"`
	TelegramPingEnabled *bool              `json:"telegram_ping_enabled,omitempty"`
	PinIntervalSec      int                `json:"pin_interval_sec"`
	KeepaliveTimeoutSec int                `json:"keepalive_timeout_sec"`
	VFLedOff            bool               `json:"vf_led_off,omitempty"`
	WELedOff            bool               `json:"we_led_off,omitempty"`
	BypassMACs          []string           `json:"bypass_macs"`
	BlockedMACs         []string           `json:"blocked_macs,omitempty"`
	DeviceNames         map[string]string  `json:"device_names"`
	TopologyMode        string             `json:"topology_mode,omitempty"`
	MemoryProfile       string             `json:"memory_profile,omitempty"`
	PairedNodes         []PairedNode       `json:"paired_nodes,omitempty"`
	WANHandover         *WANHandoverConfig `json:"wan_handover,omitempty"`
	Users               []UserConfig       `json:"users"`
}

type UserState struct {
	UsedBytes       uint64 `json:"used_bytes"`
	UsedUpBytes     uint64 `json:"used_up_bytes"`
	UsedDnBytes     uint64 `json:"used_dn_bytes"`
	QuotaBytes      uint64 `json:"quota_bytes"`
	ExpiresAt       int64  `json:"expires_at,omitempty"`
	TimeActivatedAt int64  `json:"time_activated_at,omitempty"`
}

// Keep atomic.Uint64 fields first for guaranteed 8-byte alignment on 32-bit ARM
type Session struct {
	ProxyUp       atomic.Uint64 `json:"-"`
	ProxyDn       atomic.Uint64 `json:"-"`
	BlockedCount  atomic.Uint64 `json:"-"`
	ActiveTunnels atomic.Int32  `json:"-"`

	Username        string    `json:"username"`
	IP              string    `json:"ip"`
	MAC             string    `json:"mac"`
	DeviceName      string    `json:"device_name"`
	VPNLock         bool      `json:"vpn_lock"`
	SpeedShaped     bool      `json:"-"`
	AppliedDownMbps float64   `json:"-"`
	AppliedUpMbps   float64   `json:"-"`
	LastSNI         string    `json:"last_sni"`
	LoginTime       time.Time `json:"login_time"`
	LastSeen        time.Time `json:"-"`
	LastProbe       time.Time `json:"-"`
	SessUp          uint64    `json:"sess_up"`
	SessDn          uint64    `json:"sess_dn"`
	LastIPTUp       uint64    `json:"-"`
	LastIPTDn       uint64    `json:"-"`
	LastProxyUp     uint64    `json:"-"`
	LastProxyDn     uint64    `json:"-"`
	RateUpBps       float64   `json:"-"`
	RateDnBps       float64   `json:"-"`
}

type LogoutReceipt struct {
	Username      string
	DeviceName    string
	IP            string
	MAC           string
	Uptime        string
	Cause         string
	DevSessBytes  uint64
	AllSessBytes  uint64
	ShowAllSess   bool
	TotUsedBytes  uint64
	TotQuotaBytes uint64
	RemBytes      uint64
	CreatedAt     time.Time
}

type PersistentState struct {
	Version     int64                     `json:"version"`
	SavedAt     string                    `json:"saved_at"`
	MikrotikSys string                    `json:"mikrotik_sys"`
	MikrotikSeq int64                     `json:"mikrotik_seq"`
	PinMsgID    int64                     `json:"pin_msg_id"`
	SysBytes    uint64                    `json:"sys_bytes"`
	UserOrder   []string                  `json:"user_order"`
	Users       map[string]*UserState     `json:"users"`
	Cookies     map[string]*HotspotCookie `json:"cookies,omitempty"`
}

type Portal struct {
	mu               sync.Mutex
	fwMu             sync.Mutex
	saveMu           sync.Mutex
	eventsSaveMu     sync.Mutex
	vouchersSaveMu   sync.Mutex
	cfgPath          string
	logPath          string
	cfg              AppConfig
	dryRun           bool
	vaultURL         string
	vaultToken       string
	vaultClient      *http.Client
	probeClient      *http.Client
	otaClient        *http.Client
	vaultOK          bool
	stateDirty       bool
	cfgDirty         bool
	vouchersDirty    bool
	mtDirty          bool
	mtForceBoth      bool
	saveCh           chan struct{}
	usersCfg         map[string]UserConfig
	vouchers         map[string]*Voucher
	voucherOrder     []string
	vouchersVer      int64
	vouchersSavedAt  string
	state            PersistentState
	sessions         map[string]*Session       // key: IP
	logoutReceipts   map[string]*LogoutReceipt // key: IP
	userBaseUsed     map[string]uint64         // key: username (session-batch baseline)
	blockedDnIPs     map[string]time.Time      // key: IP (temporary download DROP after kick/logout)
	fwQueue          []fwAction                // FIFO queue drained under fwMu outside p.mu
	fwSeq            uint64
	natInsertIdx     int // dynamic rule index in DOCARA_NAT (guarded by fwMu)
	fwdInsertIdx     int // dynamic rule index in DOCARA_FWD (guarded by fwMu)
	fwdDnInsertIdx   int // dynamic rule index in DOCARA_FWD_DN (guarded by fwMu)
	vpnDomains       []string
	activeConns      map[string]map[net.Conn]struct{} // key: IP
	totalConns       atomic.Int32
	vpnLimiters      map[string]*userRateLimiter // key: username
	userBudgets      map[string]*userQuotaBudget // key: username (live atomic byte budget)
	quotaCheckCh     chan struct{}
	userMarkID       map[string]int // key: username -> 10..999
	nextMarkID       int
	qosEngine        string
	wanIface         string
	caps             PlatformCaps
	persistMu        sync.Mutex
	persist          PersistenceStatus
	topoMu           sync.Mutex
	topoStageMu      sync.Mutex
	topoStage        *topoStageSession
	offloadPlan      []offloadStep
	fwExtraRules     map[string][][]string // guarded by fwMu
	origDstErrLogged atomic.Bool
	wanRxBytes       uint64
	wanTxBytes       uint64
	wanLastTime      time.Time
	wanRxBps         float64
	wanTxBps         float64
	prevCPUIdle      uint64
	prevCPUTotal     uint64
	cpuPercent       int
	pingStr          string
	lastPingTime     time.Time
	pingWakeCh       chan struct{}
	usbStatus        string
	devNames         map[string]string
	dhcpHosts        map[string]string
	hostLookupTried  map[string]time.Time
	adminTokens      map[string]time.Time
	useFileB         bool
	useMikrotikB     bool
	tgClient         *http.Client
	tgOffset         int64
	tgPending        []string
	tgAlertCh        chan struct{}
	tgPinCh          chan struct{}
	tgReloadCh       chan struct{}
	lastPinSig       string
	lastPinDevSig    string
	lastPinTime      time.Time
	pinFailCnt       int

	// Cairo Time Server, Unified Event Log & Dual-Router Telemetry
	timeSynced      bool
	timeSource      string
	bootEpochUTC    time.Time
	lastTimeSync    time.Time
	weTimeSynced    bool
	events          []EventEntry
	nextEventID     int64
	eventsDirty     bool
	vfAPBands       map[string]string
	vfSSIDNames     []string
	weSSIDNames     []string
	ssidCache       map[string]PendingSSIDEntry
	ssidCacheLoaded bool
	wifiClients     map[string]WiFiClientSnap // key: "vf|MAC" or "we|MAC"
	wifiByMAC       map[string]WiFiClientSnap // key: MAC
	activeTelnet    map[string]bool           // key: "ip:port"
}

const (
	appVersion    = "v7.9.0-public"
	mbBytes       = 1000 * 1000
	gbBytes       = 1000 * 1000 * 1000
	soOriginalDst = 80
)

var defaultVPNSNIDomains = []string{
	// WE PS (PS3, PS4, PS5)
	"playstation.com", "playstation.net", "sonyentertainmentnetwork.com", "playstation.org", "sie.com",
	// EA
	"ea.com", "origin.com", "easports.com",
	// PUBG
	"pubgmobile.com", "pubg.com", "igamecj.com", "proximabeta.com", "krafton.com", "gcloudsdk.com",
	// Call of Duty
	"callofduty.com", "activision.com", "blizzard.com", "battle.net",
	// Fortnite & Unreal 4 Engine
	"fortnite.com", "epicgames.com", "unrealengine.com",
	// XBOX Games
	"xbox.com", "xboxlive.com", "xboxservices.com",
	// Gameloft
	"gameloft.com", "gameloft.org",
	// League of Legends
	"leagueoflegends.com", "riotgames.com", "riotcdn.net", "pvp.net",
	// Unity Engine
	"unity.com", "unity3d.com",
	// War Machines
	"wildlifestudios.com", "tfgco.com", "warmachinesgame.com",
	// War Robots
	"warrobots.com", "pixonic.com", "my.games",
	// Invasion Modern Empire
	"tap4fun.com",
	// Roblox
	"roblox.com", "rbxcdn.com", "robloxlabs.com",
	// Garena Free Fire
	"garena.com", "garena.sg", "freefiremobile.com", "ggblueshark.com",
	// War Thunder
	"warthunder.com", "gaijin.net", "gaijinent.com",
}

func boolPtr(v bool) *bool { return &v }

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	_ = os.MkdirAll(filepath.Dir(path), 0777)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return os.WriteFile(path, data, perm)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, data, perm)
	}
	return nil
}

func normalizeDomains(in []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range in {
		d := strings.ToLower(strings.TrimSpace(raw))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" || strings.ContainsAny(d, " \t\r\n/\\:") || !strings.Contains(d, ".") {
			continue
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func getLANSubnet24(routerIP string) string {
	ip := net.ParseIP(strings.TrimSpace(routerIP)).To4()
	if ip == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
}

func (p *Portal) isBlockedMACLocked(mac string) bool {
	return containsMACInList(p.cfg.BlockedMACs, mac)
}

func isPSUser(_ string, ucfg UserConfig) bool {
	return ucfg.VPNLock
}

func formatKeepaliveLabel(sec int) string {
	if sec <= 0 {
		return "OFF"
	}
	return fmt.Sprintf("%ds", sec)
}

// --- v7.0 Calendar Subscription Expiry Helpers (1970 Clock Guarded) ---

func (p *Portal) isClockValidForExpiryLocked() (time.Time, bool) {
	now, synced := p.nowUTCLocked()
	if synced || now.Year() >= 2025 {
		return now, true
	}
	return now, false
}

// Returns: expired, remSec (-1 if waiting NTP), expiresAtUnix, pendingFirstLogin, clockReady
func (p *Portal) getUserExpiryInfoLocked(uname string) (bool, int64, int64, bool, bool) {
	now, clockOK := p.isClockValidForExpiryLocked()
	if p.vouchers != nil {
		if v, ok := p.vouchers[uname]; ok && v != nil {
			if v.ExpiresAt > 0 {
				if !clockOK {
					return false, -1, v.ExpiresAt, false, false
				}
				rem := v.ExpiresAt - now.Unix()
				if rem <= 0 {
					return true, 0, v.ExpiresAt, false, true
				}
				return false, rem, v.ExpiresAt, false, true
			}
			if v.DurationSec > 0 {
				if v.StartOnFirstLogin {
					return false, v.DurationSec, 0, true, clockOK
				}
				if clockOK {
					v.ActivatedAt = now.Unix()
					v.ExpiresAt = now.Unix() + v.DurationSec
					p.vouchersDirty = true
					return false, v.DurationSec, v.ExpiresAt, false, true
				}
				return false, v.DurationSec, 0, false, clockOK
			}
			return false, 0, 0, false, clockOK
		}
	}

	ucfg := p.usersCfg[uname]
	ust := p.state.Users[uname]

	if ust != nil && ust.ExpiresAt > 0 {
		if !clockOK {
			return false, -1, ust.ExpiresAt, false, false
		}
		rem := ust.ExpiresAt - now.Unix()
		if rem <= 0 {
			return true, 0, ust.ExpiresAt, false, true
		}
		return false, rem, ust.ExpiresAt, false, true
	}

	if ucfg.DurationSec > 0 {
		if ucfg.StartOnFirstLogin {
			return false, ucfg.DurationSec, 0, true, clockOK
		}
		if clockOK && ust != nil {
			ust.TimeActivatedAt = now.Unix()
			ust.ExpiresAt = now.Unix() + ucfg.DurationSec
			p.stateDirty = true
			return false, ucfg.DurationSec, ust.ExpiresAt, false, true
		}
		return false, ucfg.DurationSec, 0, false, clockOK
	}

	return false, 0, 0, false, clockOK
}

func (p *Portal) activateUserExpiryOnLoginLocked(uname string) {
	if p.vouchers != nil {
		if v, ok := p.vouchers[uname]; ok && v != nil {
			if v.DurationSec <= 0 || v.ExpiresAt > 0 {
				if v.ActivatedAt == 0 {
					if now, okClk := p.isClockValidForExpiryLocked(); okClk {
						v.ActivatedAt = now.Unix()
						p.vouchersDirty = true
					}
				}
				return
			}
			now, clockOK := p.isClockValidForExpiryLocked()
			if !clockOK {
				return
			}
			v.ActivatedAt = now.Unix()
			v.ExpiresAt = now.Unix() + v.DurationSec
			p.vouchersDirty = true
			expCairo := toCairo(time.Unix(v.ExpiresAt, 0).UTC()).Format("2006-01-02 15:04")
			p.logEventLocked("vf", "portal", "info",
				fmt.Sprintf("بدء عدّاد الصلاحية للكرت: %s", uname),
				fmt.Sprintf("المدة: %s | ينتهي في: %s (القاهرة)", formatDurationCompact(v.DurationSec), expCairo))
			return
		}
	}

	ucfg, ok := p.usersCfg[uname]
	if !ok || ucfg.DurationSec <= 0 {
		return
	}
	ust := p.state.Users[uname]
	if ust == nil || ust.ExpiresAt > 0 {
		return
	}
	now, clockOK := p.isClockValidForExpiryLocked()
	if !clockOK {
		return
	}
	ust.TimeActivatedAt = now.Unix()
	ust.ExpiresAt = now.Unix() + ucfg.DurationSec
	p.stateDirty = true
	expCairo := toCairo(time.Unix(ust.ExpiresAt, 0).UTC()).Format("2006-01-02 15:04")
	p.logEventLocked("vf", "portal", "info",
		fmt.Sprintf("بدء عدّاد الصلاحية للحساب: %s", uname),
		fmt.Sprintf("المدة: %s | ينتهي في: %s (القاهرة)", formatDurationCompact(ucfg.DurationSec), expCairo))
}

func formatDurationCompact(sec int64) string {
	if sec <= 0 {
		return "0s"
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if d > 0 {
		return fmt.Sprintf("%dd %02dh %02dm", d, h, m)
	}
	if h > 0 {
		return fmt.Sprintf("%dh %02dm %02ds", h, m, s)
	}
	return fmt.Sprintf("%dm %02ds", m, s)
}

// --- v7.1 Live Vodafone Hardware LED Reader (/proc/zte/ledkey_m/led) & Ping Toggle Helper ---

func (p *Portal) isPingEnabledLocked() bool {
	return p.cfg.TelegramPingEnabled == nil || *p.cfg.TelegramPingEnabled
}

func (p *Portal) wakePingLoop() {
	if p.pingWakeCh == nil {
		return
	}
	select {
	case p.pingWakeCh <- struct{}{}:
	default:
	}
}

func (p *Portal) readLocalVFLedStatus() (anyOn bool, activeCount int, totalCount int) {
	if p.dryRun {
		return true, 5, 11
	}
	raw, err := os.ReadFile("/proc/zte/ledkey_m/led")
	if err != nil {
		return true, 0, 0
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(ln)
		if !strings.HasPrefix(t, "0x") {
			continue
		}
		f := strings.Fields(t)
		if len(f) >= 2 {
			totalCount++
			if f[1] == "1" {
				activeCount++
			}
		}
	}
	return activeCount > 0, activeCount, totalCount
}

func isAddrInUse(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "address already in use")
}

func (p *Portal) readLocalVFLedOn() bool {
	on, _, _ := p.readLocalVFLedStatus()
	return on
}

// rotatingLogWriter keeps logs bounded (maxBytes active file + one .1 backup) in tmpfs.
// Writes remain safe on rotation errors (falling back to existing fd or os.Stderr).
type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
}

func newRotatingLogWriter(path string, maxBytes int64) (*rotatingLogWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0777); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}
	var sz int64
	if info, serr := f.Stat(); serr == nil {
		sz = info.Size()
	}
	return &rotatingLogWriter{
		path:     path,
		maxBytes: maxBytes,
		f:        f,
		size:     sz,
	}, nil
}

func (w *rotatingLogWriter) rotateLocked() {
	bak := w.path + ".1"
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
	_ = os.Remove(bak)
	_ = os.Rename(w.path, bak)
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		// Reopen append as fallback; if that also fails, Write falls back to os.Stderr.
		if rf, rerr := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); rerr == nil {
			w.f = rf
			if info, serr := rf.Stat(); serr == nil {
				w.size = info.Size()
			}
		}
		return
	}
	w.f = f
	w.size = 0
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.maxBytes > 0 && w.size+int64(len(p)) > w.maxBytes {
		w.rotateLocked()
	}
	if w.f == nil {
		return os.Stderr.Write(p)
	}
	n, err := w.f.Write(p)
	if n > 0 {
		w.size += int64(n)
	}
	if err != nil {
		_, _ = os.Stderr.Write(p)
		return len(p), nil
	}
	return n, nil
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

func main() {
	debug.SetGCPercent(25)
	debug.SetMemoryLimit(48 << 20)

	cfgPath := flag.String("config", "/var/apps/config.json", "path to config.json")
	vaultFlag := flag.String("vault", "", "DOCARA-Vault HTTP URL (e.g. http://10.0.0.2:9090)")
	dryRun := flag.Bool("dry-run", false, "run web server and telegram without touching iptables")
	daemon := flag.Bool("daemon", false, "detach completely from terminal/telnet session")
	logPath := flag.String("log", "/var/apps/docara.log", "log file path in daemon mode")
	pidPath := flag.String("pid", "/var/apps/docara.pid", "pid file path")
	showVer := flag.Bool("version", false, "Print version and license information")
	sha256Flag := flag.Bool("sha256", false, "Print SHA-256 hex digest of given file paths and exit")
	persistStatusFlag := flag.Bool("persist-status", false, "Probe and print adaptive reboot persistence status as JSON and exit")
	installPersistFlag := flag.Bool("install-persist", false, "Install adaptive reboot persistence on supported routers and exit")
	uninstallPersistFlag := flag.Bool("uninstall-persist", false, "Remove DOCARA-Lite managed reboot persistence and exit")
	allowRootfsFlag := flag.Bool("allow-rootfs", false, "Explicitly allow Tier 3 remount/edit of jffs2 rootfs (/etc/init.d/rcS)")
	flag.Parse()

	if *showVer {
		fmt.Printf("DOCARA-Lite Portal %s\nCopyright (c) 2026 Dr. Ahmed Reda Abdella\nLicense: GNU GPLv3 (https://github.com/DrAhmedReda/DOCARA-Lite)\n", appVersion)
		return
	}
	if *sha256Flag {
		os.Exit(runSHA256CLI(flag.Args()))
	}
	if *persistStatusFlag || *installPersistFlag || *uninstallPersistFlag {
		vURL := resolvePersistVaultURL(*cfgPath, *vaultFlag)
		if *persistStatusFlag {
			st := probeLocalPersistence(*cfgPath, vURL)
			b, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(b))
			return
		}
		var res PersistenceResult
		if *installPersistFlag {
			res = installLocalPersistence(*cfgPath, vURL, *allowRootfsFlag)
		} else {
			res = uninstallLocalPersistence(*cfgPath, vURL, *allowRootfsFlag)
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		if !res.OK {
			os.Exit(1)
		}
		return
	}

	if *daemon {
		_ = os.MkdirAll(filepath.Dir(*logPath), 0777)
		_ = os.MkdirAll(filepath.Dir(*pidPath), 0777)
		lf, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			log.Fatalf("failed to open log file: %v", err)
		}
		args := []string{"-config", *cfgPath, "-pid", *pidPath, "-log", *logPath}
		if strings.TrimSpace(*vaultFlag) != "" {
			args = append(args, "-vault", strings.TrimSpace(*vaultFlag))
		}
		if *dryRun {
			args = append(args, "-dry-run")
		}
		cmd := exec.Command(os.Args[0], args...)
		cmd.Stdin = nil
		cmd.Stdout = lf
		cmd.Stderr = lf
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			_ = lf.Close()
			log.Fatalf("failed to start daemon: %v", err)
		}
		_ = lf.Close()
		fmt.Printf("Started detached daemon PID %d\n", cmd.Process.Pid)
		return
	}

	signal.Ignore(syscall.SIGHUP)

	// Enable bounded self-rotating logging (256 KB + one .1 backup = 512 KB cap) when running detached/redirected.
	if *logPath != "" {
		if st, serr := os.Stderr.Stat(); serr == nil && st.Mode().IsRegular() {
			if rw, rerr := newRotatingLogWriter(*logPath, maxLogBytes); rerr == nil {
				log.SetOutput(rw)
				defer func() {
					log.SetOutput(os.Stderr)
					_ = rw.Close()
				}()
			}
		}
	}

	softFD := raiseNofileLimit(4096)
	if beforeCPU, afterCPU, prevProcs, newProcs, unlocked := unlockCPUAffinity(); unlocked {
		log.Printf("CPU affinity unlocked: %s -> %s | GOMAXPROCS: %d -> %d (PID %d)", beforeCPU, afterCPU, prevProcs, newProcs, os.Getpid())
	}
	if balanced := balancePCIeIRQs(); len(balanced) > 0 {
		log.Printf("PCIe IRQ balanced across cores: %s", strings.Join(balanced, ", "))
	}
	effectiveMaxTotalTunnels = computeEffectiveMaxTunnels(softFD)
	log.Printf("FD limit guard: RLIMIT_NOFILE soft=%d -> effectiveMaxTotalTunnels=%d (cap=%d)",
		softFD, effectiveMaxTotalTunnels, maxTotalTunnels)

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("failed reading config: %v", err)
	}
	type rawAppConfig struct {
		AppConfig
		KeepaliveTimeoutSec *int `json:"keepalive_timeout_sec"`
	}
	var rcfg rawAppConfig
	if err := json.Unmarshal(raw, &rcfg); err != nil {
		log.Fatalf("invalid config json: %v", err)
	}
	cfg := rcfg.AppConfig
	if rcfg.KeepaliveTimeoutSec == nil {
		cfg.KeepaliveTimeoutSec = 60
	} else {
		cfg.KeepaliveTimeoutSec = *rcfg.KeepaliveTimeoutSec
	}
	if cfg.KeepaliveTimeoutSec < 0 {
		cfg.KeepaliveTimeoutSec = 60
	} else if cfg.KeepaliveTimeoutSec > 0 && cfg.KeepaliveTimeoutSec < 5 {
		cfg.KeepaliveTimeoutSec = 5
	} else if cfg.KeepaliveTimeoutSec > 86400 {
		cfg.KeepaliveTimeoutSec = 86400
	}

	if strings.TrimSpace(cfg.RouterIP) == "" {
		cfg.RouterIP = "10.0.0.1"
	}
	if cfg.ListenPort == 0 {
		cfg.ListenPort = 8080
	}
	if cfg.VPNProxyPort == 0 {
		cfg.VPNProxyPort = 8443
	}
	if len(cfg.VPNSNIDomains) == 0 {
		cfg.VPNSNIDomains = append([]string(nil), defaultVPNSNIDomains...)
	} else {
		cfg.VPNSNIDomains = normalizeDomains(cfg.VPNSNIDomains)
	}
	if !*dryRun {
		cfg.LanIface = resolveHostLANIface(cfg.LanIface, cfg.RouterIP)
	} else if cfg.LanIface == "" {
		cfg.LanIface = "br0"
	}

	resolvedVault := strings.TrimRight(strings.TrimSpace(*vaultFlag), "/")
	if resolvedVault == "" {
		resolvedVault = strings.TrimRight(strings.TrimSpace(cfg.VaultURL), "/")
	}

	if resolvedVault != "" {
		cfg.StateDir = filepath.Dir(*cfgPath)
	} else if cfg.StateDir == "" {
		cfg.StateDir = "/mnt/usb1_1/apps"
	}
	if cfg.MikrotikDir == "" {
		cfg.MikrotikDir = "/mnt/usb1_1"
	}
	if cfg.AutoSyncMikrotik == nil {
		cfg.AutoSyncMikrotik = boolPtr(true)
	}
	if cfg.EventLogSaveEnabled == nil {
		cfg.EventLogSaveEnabled = boolPtr(true)
	}
	if cfg.EventLogSaveMin <= 0 {
		cfg.EventLogSaveMin = 15
	}
	cfg.EventLogMaxRAM = clampEventLogMaxRAM(cfg.EventLogMaxRAM)
	memLim := applyAdaptiveMemoryLimits(cfg.MemoryProfile, int(effectiveMaxTotalTunnels), cfg.EventLogMaxRAM)
	effectiveMaxTotalTunnels = int32(memLim.MaxTotalTunnels)
	cfg.EventLogMaxRAM = memLim.EventLogMaxRAM
	log.Printf("Adaptive Memory Profile: %s (RAM=%dMB | GOMEMLIMIT=%dMB | GC=%d%% | maxTunnels=%d | eventLogMax=%d)", memLim.Name, memLim.DetectedRAMMB, memLim.GoMemLimitMB, memLim.GCPercent, effectiveMaxTotalTunnels, cfg.EventLogMaxRAM)
	if cfg.AdminUser == "" {
		cfg.AdminUser = "admin"
	}
	if cfg.AdminPass == "" {
		cfg.AdminPass = "admin123"
		log.Printf("WARNING: admin_pass is empty in config.json; using insecure default password \"admin123\" — change it immediately from /admin")
	}
	if strings.TrimSpace(cfg.BrandSubtitle) == "" {
		cfg.BrandSubtitle = "HOME WI-FI"
	}
	if cfg.PinIntervalSec < 15 {
		cfg.PinIntervalSec = 60
	}
	if cfg.TelegramPingEnabled == nil {
		cfg.TelegramPingEnabled = boolPtr(true)
	}
	cfg.TelegramToken = strings.TrimSpace(cfg.TelegramToken)
	cfg.VaultToken = strings.TrimSpace(cfg.VaultToken)
	setBrandSubtitle(cfg.BrandSubtitle)
	if cfg.BypassMACs == nil {
		cfg.BypassMACs = []string{}
	}
	if cfg.DeviceNames == nil {
		cfg.DeviceNames = make(map[string]string)
	}

	p := &Portal{
		cfgPath:         *cfgPath,
		logPath:         *logPath,
		cfg:             cfg,
		dryRun:          *dryRun,
		vaultURL:        resolvedVault,
		vaultToken:      cfg.VaultToken,
		vaultClient:     newLANHTTPClient(65 * time.Second),
		probeClient:     newLANHTTPClient(4500 * time.Millisecond),
		otaClient:       newLANHTTPClient(120 * time.Second),
		saveCh:          make(chan struct{}, 1),
		usersCfg:        make(map[string]UserConfig),
		vouchers:        make(map[string]*Voucher),
		sessions:        make(map[string]*Session),
		logoutReceipts:  make(map[string]*LogoutReceipt),
		userBaseUsed:    make(map[string]uint64),
		blockedDnIPs:    make(map[string]time.Time),
		natInsertIdx:    3,
		fwdInsertIdx:    3,
		fwdDnInsertIdx:  3,
		vpnDomains:      normalizeDomains(cfg.VPNSNIDomains),
		activeConns:     make(map[string]map[net.Conn]struct{}),
		vpnLimiters:     make(map[string]*userRateLimiter),
		userBudgets:     make(map[string]*userQuotaBudget),
		quotaCheckCh:    make(chan struct{}, 1),
		userMarkID:      make(map[string]int),
		nextMarkID:      10,
		qosEngine:       "disabled",
		caps:            defaultPlatformCaps(),
		pingStr:         "...",
		pingWakeCh:      make(chan struct{}, 1),
		usbStatus:       "INIT",
		devNames:        make(map[string]string),
		dhcpHosts:       make(map[string]string),
		hostLookupTried: make(map[string]time.Time),
		adminTokens:     make(map[string]time.Time),
		tgClient:        newIPv4HTTPClient(25 * time.Second),
		tgAlertCh:       make(chan struct{}, 1),
		tgPinCh:         make(chan struct{}, 1),
		tgReloadCh:      make(chan struct{}, 1),
		vfAPBands:       make(map[string]string),
		vfSSIDNames:     []string{},
		weSSIDNames:     []string{},
		wifiClients:     make(map[string]WiFiClientSnap),
		wifiByMAC:       make(map[string]WiFiClientSnap),
		activeTelnet:    make(map[string]bool),
	}

	seenStartupUsers := make(map[string]string, len(cfg.Users))
	for i := range cfg.Users {
		if cfg.Users[i].SharedUsers <= 0 {
			cfg.Users[i].SharedUsers = 1
		}
		uname := strings.TrimSpace(cfg.Users[i].Username)
		cfg.Users[i].Username = uname
		low := strings.ToLower(uname)
		if prev, dup := seenStartupUsers[low]; dup {
			log.Printf("WARNING: config.json contains duplicate username (case-insensitive): %q collides with %q", uname, prev)
		} else {
			seenStartupUsers[low] = uname
		}
		p.usersCfg[uname] = cfg.Users[i]
		p.getUserMarkLocked(uname)
	}
	p.cfg.Users = cfg.Users

	// Bind HTTP (:8080), SNI (:8443), and Speed (:8444) listeners FIRST
	// so a duplicate instance exits cleanly without touching iptables or docara.pid.
	httpLn, err := net.Listen("tcp4", fmt.Sprintf(":%d", cfg.ListenPort))
	if err != nil {
		if isAddrInUse(err) {
			log.Printf("Another docara_portal instance is already listening on :%d (%v); exiting cleanly without modifying iptables or %s", cfg.ListenPort, err, *pidPath)
			return
		}
		log.Fatalf("HTTP listen failed on :%d: %v", cfg.ListenPort, err)
	}
	vpnLn, err := net.Listen("tcp4", fmt.Sprintf(":%d", cfg.VPNProxyPort))
	if err != nil {
		_ = httpLn.Close()
		if isAddrInUse(err) {
			log.Printf("Another docara_portal instance is already listening on :%d (%v); exiting cleanly without modifying iptables or %s", cfg.VPNProxyPort, err, *pidPath)
			return
		}
		log.Fatalf("SNI gatekeeper listen failed on :%d: %v", cfg.VPNProxyPort, err)
	}
	speedLn, err := net.Listen("tcp4", fmt.Sprintf(":%d", cfg.VPNProxyPort+1))
	if err != nil {
		_ = vpnLn.Close()
		_ = httpLn.Close()
		if isAddrInUse(err) {
			log.Printf("Another docara_portal instance is already listening on :%d (%v); exiting cleanly without modifying iptables or %s", cfg.VPNProxyPort+1, err, *pidPath)
			return
		}
		log.Fatalf("Speed shaper listen failed on :%d: %v", cfg.VPNProxyPort+1, err)
	}

	_ = os.MkdirAll(filepath.Dir(*pidPath), 0777)
	_ = os.WriteFile(*pidPath, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644)

	p.initDeviceNames()
	p.syncDHCPHostnamesFromVault()
	p.loadEventsFromVault()
	p.loadVouchersFromVault()
	p.loadState()

	p.logEvent("vf", "portal", "ok",
		fmt.Sprintf("إقلاع نظام DOCARA-Lite %s (PID %d)", appVersion, os.Getpid()),
		fmt.Sprintf("Vault=%s (%s) | SEQ=%d | Keepalive=%s | TG-Ping=%v",
			p.vaultURL, p.usbStatus, p.state.MikrotikSeq, formatKeepaliveLabel(cfg.KeepaliveTimeoutSec), *cfg.TelegramPingEnabled))

	if !p.dryRun {
		p.probeAndInitPlatform()
		p.ensureDefaultRoute()
		if err := p.setupIptables(); err != nil {
			_ = speedLn.Close()
			_ = vpnLn.Close()
			_ = httpLn.Close()
			log.Fatalf("iptables setup failed: %v", err)
		}
		p.initQoS()
	} else {
		p.probeAndInitPlatform()
		log.Println("[DRY-RUN] iptables modifications disabled")
	}

	ps := p.refreshPersistenceStatus()
	log.Printf("Adaptive Persistence Probe: tier=%d mode=%s installed=%v auto_install=%v vault_managed=%v target=%s", ps.Tier, ps.Mode, ps.Installed, ps.CanAutoInstall, ps.ManagedByVault, ps.TargetPath)

	p.serveSNIGatekeeper(vpnLn)
	p.serveSpeedShaper(speedLn)

	mux := http.NewServeMux()
	// Lock-free health probe endpoint (no p.mu, no disk, no iptables, no network I/O)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	// Hotspot user portal
	mux.HandleFunc("/login", p.handleLogin)
	mux.HandleFunc("/status", p.handleStatus)
	mux.HandleFunc("/api/status", p.handleAPIStatus)
	mux.HandleFunc("/api/version", p.handleAPIVersion)
	mux.HandleFunc("/logout", p.handleLogout)
	mux.HandleFunc("/devs.js.txt", p.handleDevsJS)

	// Admin panel & API
	mux.HandleFunc("/admin/login", p.handleAdminLogin)
	mux.HandleFunc("/admin/logout", p.handleAdminLogout)
	mux.HandleFunc("/admin", p.handleAdminPage)
	mux.HandleFunc("/admin/api/overview", p.handleAdminOverview)
	mux.HandleFunc("/admin/api/user/save", p.handleAdminUserSave)
	mux.HandleFunc("/admin/api/user/toggle", p.handleAdminUserToggle)
	mux.HandleFunc("/admin/api/user/delta", p.handleAdminUserDelta)
	mux.HandleFunc("/admin/api/user/extend", p.handleAdminUserExtend)
	mux.HandleFunc("/admin/api/user/reset", p.handleAdminUserReset)
	mux.HandleFunc("/admin/api/user/delete", p.handleAdminUserDelete)
	mux.HandleFunc("/admin/api/vouchers", p.handleAdminVouchersList)
	mux.HandleFunc("/admin/api/vouchers/generate", p.handleAdminVouchersGenerate)
	mux.HandleFunc("/admin/api/vouchers/action", p.handleAdminVouchersAction)
	mux.HandleFunc("/admin/api/kick", p.handleAdminKick)
	mux.HandleFunc("/admin/api/bypass", p.handleAdminBypass)
	mux.HandleFunc("/admin/api/block", p.handleAdminBlock)
	mux.HandleFunc("/admin/api/device", p.handleAdminDeviceName)
	mux.HandleFunc("/admin/api/dhcp", p.handleAdminDHCPGet)
	mux.HandleFunc("/admin/api/dhcp/config", p.handleAdminDHCPConfig)
	mux.HandleFunc("/admin/api/dhcp/lease", p.handleAdminDHCPLease)
	mux.HandleFunc("/admin/api/mikrotik/import", p.handleAdminMTImport)
	mux.HandleFunc("/admin/api/mikrotik/sync", p.handleAdminMTSync)
	mux.HandleFunc("/admin/api/mikrotik/download", p.handleAdminMTDownload)
	mux.HandleFunc("/admin/api/vault/heal", p.handleAdminVaultHeal)
	mux.HandleFunc("/admin/api/settings", p.handleAdminSettings)
	mux.HandleFunc("/admin/api/telegram/test", p.handleAdminTelegramTest)
	mux.HandleFunc("/admin/api/config/export-clean", p.handleAdminExportCleanConfig)
	mux.HandleFunc("/admin/api/config/json", p.handleAdminConfigInspect)
	mux.HandleFunc("/admin/api/vpn", p.handleAdminVPNSettings)
	mux.HandleFunc("/admin/api/pin", p.handleAdminForcePin)

	// Event Log, Cairo Time & Dual-Router Control Center v7.0
	mux.HandleFunc("/admin/api/events", p.handleAdminEvents)
	mux.HandleFunc("/admin/api/events/action", p.handleAdminEventsAction)
	mux.HandleFunc("/admin/api/router/auth", p.handleAdminRouterAuth)
	mux.HandleFunc("/admin/api/router/psk_cache", p.handleAdminRouterPSKCache)
	mux.HandleFunc("/admin/api/router/status", p.handleAdminRouterStatus)
	mux.HandleFunc("/admin/api/router/apply", p.handleAdminRouterApply)
	mux.HandleFunc("/admin/api/router/db", p.handleAdminRouterDB)
	mux.HandleFunc("/admin/api/router/backup", p.handleAdminRouterBackup)
	mux.HandleFunc("/admin/api/router/backups", p.handleAdminRouterBackupsList)
	mux.HandleFunc("/admin/api/router/backup/download", p.handleAdminRouterBackupDownload)
	mux.HandleFunc("/admin/api/router/pon_voip", p.handleAdminRouterPONVoIP)
	mux.HandleFunc("/admin/api/router/leds", p.handleAdminRouterLEDs)
	mux.HandleFunc("/admin/api/router/creds", p.handleAdminRouterCreds)
	mux.HandleFunc("/admin/api/router/reboot", p.handleAdminRouterReboot)
	mux.HandleFunc("/admin/api/router/wan_apply", p.handleAdminRouterWANApply)
	mux.HandleFunc("/admin/api/router/wan_cache", p.handleAdminRouterWANCache)
	mux.HandleFunc("/admin/api/router/iface_cfg", p.handleAdminRouterIfaceCfg)
	mux.HandleFunc("/admin/api/router/seq_macs", p.handleAdminRouterSeqMACs)

	// OTA System Upgrade & Rollback API (v7.1)
	mux.HandleFunc("/admin/api/ota/status", p.handleAdminOTAStatus)
	mux.HandleFunc("/admin/api/ota/upload", p.handleAdminOTAUpload)
	mux.HandleFunc("/admin/api/ota/clear", p.handleAdminOTAClear)
	mux.HandleFunc("/admin/api/ota/apply", p.handleAdminOTAApply)
	mux.HandleFunc("/admin/api/ota/rollback", p.handleAdminOTARollback)

	// Adaptive Persistence Engine API (v7.8)
	mux.HandleFunc("/admin/api/persist/status", p.handleAdminPersistStatus)
	mux.HandleFunc("/admin/api/persist/install", p.handleAdminPersistInstall)
	mux.HandleFunc("/admin/api/persist/uninstall", p.handleAdminPersistUninstall)
	mux.HandleFunc("/admin/api/persist/autowake", p.handleAdminPersistAutoWake)

	// Adaptive Topology Radar & Deep Telnet Profiler API (v7.9 Read-Only)
	mux.HandleFunc("/admin/api/topology/scan", p.handleAdminTopologyScan)
	mux.HandleFunc("/admin/api/topology/probe", p.handleAdminTopologyProbe)
	mux.HandleFunc("/admin/api/topology/nodes", p.handleAdminTopologyNodes)
	mux.HandleFunc("/admin/api/topology/nodes/pair", p.handleAdminTopologyPairNode)
	mux.HandleFunc("/admin/api/topology/nodes/unpair", p.handleAdminTopologyUnpairNode)
	mux.HandleFunc("/admin/api/topology/demote-ap", p.handleAdminTopologyDemoteAP)
	mux.HandleFunc("/admin/api/topology/switch-mode", p.handleAdminTopologySwitchMode)
	mux.HandleFunc("/admin/api/topology/wan-profile", p.handleAdminTopologyWANProfile)
	mux.HandleFunc("/topo-stg/", p.handleTopoStageServe)

	mux.HandleFunc("/", p.handleRoot)

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.ListenPort),
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("DOCARA-Lite %s listening on http://%s:%d (SNI :%d, Speed :%d, Vault=%s, Keepalive=%s, Cookies=%d, PID %d)",
			appVersion, cfg.RouterIP, cfg.ListenPort, cfg.VPNProxyPort, cfg.VPNProxyPort+1,
			p.vaultURL, formatKeepaliveLabel(cfg.KeepaliveTimeoutSec), len(p.state.Cookies), os.Getpid())
		if err := srv.Serve(httpLn); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	if p.isTelegramEnabled() {
		p.bootRecoverFromTelegram()
	}

	go p.timeSyncLoop()
	go p.eventLogSaveLoop()
	go p.dualRouterMonitorLoop()
	go p.applySavedVFProfilesOnBoot()
	go p.pingLoop()
	go p.accountingLoop()
	go p.keepaliveLoop()
	go p.macCookieAutoLoginLoop()
	go p.watchdogLoop()
	go p.saveLoop()
	go p.telegramAlertLoop()
	go p.telegramPinLoop()
	go p.telegramPollLoop()

	if p.isTelegramEnabled() {
		vaultLabel := "Local USB"
		if p.vaultURL != "" {
			vaultLabel = p.vaultURL
		}
		p.mu.Lock()
		p.enqueueAlertLocked(fmt.Sprintf(
			"🚀 DOCARA-Lite %s Started (OTA Upgrade & Auto-Rollback + Precision Ping Toggle + Live LED Monitor + PON/VoIP + Calendar Expiry)\nPortal: http://%s:%d/login\nAdmin: http://%s:%d/admin\nSNI Gatekeeper: :%d (%d domains)\nKeepalive: %s | QoS: %s\nStorage: %s (%s) [#%d]",
			appVersion, cfg.RouterIP, cfg.ListenPort, cfg.RouterIP, cfg.ListenPort,
			cfg.VPNProxyPort, len(p.vpnDomains),
			formatKeepaliveLabel(cfg.KeepaliveTimeoutSec),
			p.qosEngine, vaultLabel, p.usbStatus, p.state.MikrotikSeq,
		))
		p.mu.Unlock()
		p.triggerPinUpdate()
	}

	<-stop
	log.Printf("Shutting down DOCARA-Lite %s cleanly...", appVersion)
	p.logEvent("vf", "portal", "warn", "إيقاف تشغيل البورتال وحفظ جميع الأرصدة", "")
	if vpnLn != nil {
		_ = vpnLn.Close()
	}
	if speedLn != nil {
		_ = speedLn.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)

	var upMap, dnMap map[string]uint64
	if !p.dryRun {
		upMap = readChainBytes("DOCARA_ACCT_UP", false)
		dnMap = readChainBytes("DOCARA_ACCT_DN", true)
	}

	p.mu.Lock()
	for ip := range p.activeConns {
		p.killClientConnsLocked(ip)
	}
	now := time.Now()
	for _, s := range p.sessions {
		p.applySessionDeltaLocked(s, upMap, dnMap, now, 0)
	}
	p.stateDirty = true
	p.mtDirty = true
	p.mtForceBoth = true
	p.mu.Unlock()

	if !p.dryRun {
		p.cleanupIptables()
	}

	p.flushDirtySync(true)
	_ = p.saveVouchersToVault(false)
	_ = p.saveEventsToVault(false)
	_ = os.Remove(*pidPath)
	log.Println("Clean shutdown complete.")
}

func newLANHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func newIPv4HTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		// InsecureSkipVerify MUST stay true for embedded ZTE routers (e.g. H1601P/F670L):
		// target firmware ships without /etc/ssl/certs CA bundles and boots with a 1970 clock
		// before NTP/HTTP time sync, so strict TLS verification would break Telegram Bot API
		// and HTTPS Date-sync requests.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func (p *Portal) pingLoop() {
	time.Sleep(3 * time.Second)
	for {
		p.mu.Lock()
		enabled := p.isPingEnabledLocked()
		if !enabled {
			p.pingStr = "OFF"
		}
		p.mu.Unlock()

		if !enabled {
			<-p.pingWakeCh
			continue
		}

		res := p.probeRealPing()
		p.mu.Lock()
		if p.isPingEnabledLocked() {
			p.pingStr = res
			p.lastPingTime = time.Now()
		} else {
			p.pingStr = "OFF"
		}
		p.mu.Unlock()

		select {
		case <-p.pingWakeCh:
		case <-time.After(25 * time.Second):
		}
	}
}

func (p *Portal) getUserMarkLocked(uname string) int {
	if id, ok := p.userMarkID[uname]; ok {
		return id
	}
	id := p.nextMarkID
	p.nextMarkID++
	p.userMarkID[uname] = id
	return id
}

// --- DOCARA-Vault HTTP Client ---

func (p *Portal) setVaultAuth(req *http.Request) {
	if p.vaultToken != "" {
		req.Header.Set("X-Vault-Token", p.vaultToken)
	}
}

func (p *Portal) vaultHostIP() string {
	if p.vaultURL == "" {
		return ""
	}
	if u, err := url.Parse(p.vaultURL); err == nil {
		if h := u.Hostname(); h != "" {
			if ip := net.ParseIP(h).To4(); ip != nil {
				return ip.String()
			}
			return h
		}
	}
	hostPart := strings.TrimPrefix(strings.TrimPrefix(p.vaultURL, "http://"), "https://")
	hostPart = strings.SplitN(hostPart, "/", 2)[0]
	if h, _, err := net.SplitHostPort(hostPart); err == nil && h != "" {
		return h
	}
	return hostPart
}

func (p *Portal) vaultGet(path string) ([]byte, int, error) {
	if p.vaultURL == "" {
		return nil, 0, fmt.Errorf("vault disabled")
	}
	req, err := http.NewRequest(http.MethodGet, p.vaultURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	p.setVaultAuth(req)
	resp, err := p.vaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if rerr != nil {
		return nil, resp.StatusCode, rerr
	}
	return body, resp.StatusCode, nil
}

func (p *Portal) vaultPost(path, contentType string, payload []byte) ([]byte, int, error) {
	if p.vaultURL == "" {
		return nil, 0, fmt.Errorf("vault disabled")
	}
	req, err := http.NewRequest(http.MethodPost, p.vaultURL+path, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	p.setVaultAuth(req)
	resp, err := p.vaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	if rerr != nil {
		return nil, resp.StatusCode, rerr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, resp.StatusCode, fmt.Errorf("vault HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, resp.StatusCode, nil
}

func (p *Portal) vaultHeal() (string, error) {
	if p.vaultURL == "" {
		return "", fmt.Errorf("الخزنة (Vault) غير مفعلة في وضع التشغيل الحالي")
	}
	body, _, err := p.vaultPost("/heal", "application/json", nil)
	if err != nil {
		p.mu.Lock()
		p.vaultOK = false
		p.usbStatus = "VAULT ERR"
		p.logEventLocked("we", "vault", "error", "فشل إصلاح الفلاشة عبر الخزنة", err.Error())
		p.mu.Unlock()
		return "", err
	}
	var st struct {
		OK       bool   `json:"ok"`
		Dev      string `json:"dev"`
		Mnt      string `json:"mnt"`
		ReadOnly bool   `json:"read_only"`
		Error    string `json:"error"`
	}
	_ = json.Unmarshal(body, &st)
	p.mu.Lock()
	p.vaultOK = st.OK && !st.ReadOnly
	if p.vaultOK {
		p.usbStatus = "VAULT OK"
		p.logEventLocked("we", "vault", "ok", "تم إصلاح وإعادة ربط الفلاشة بنجاح (RW)", fmt.Sprintf("%s -> %s", st.Dev, st.Mnt))
	} else {
		p.usbStatus = "VAULT RO"
		p.logEventLocked("we", "vault", "error", "الفلاشة لا تزال Read-Only بعد الإصلاح", st.Error)
	}
	p.mu.Unlock()
	if !st.OK {
		return "", fmt.Errorf("فشل إصلاح الفلاشة: %s", st.Error)
	}
	return fmt.Sprintf("تم إصلاح وإعادة ربط الفلاشة بنجاح (%s -> %s | RW)", st.Dev, st.Mnt), nil
}

func (p *Portal) readMikrotikFile(fname string) ([]byte, error) {
	if p.vaultURL != "" {
		data, code, err := p.vaultGet("/file?name=" + url.QueryEscape(fname))
		if err == nil && code == http.StatusOK && len(data) > 0 {
			return data, nil
		}
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("vault HTTP %d", code)
	}
	if p.cfg.MikrotikDir == "" {
		return nil, fmt.Errorf("mikrotik_dir not configured")
	}
	return os.ReadFile(filepath.Join(p.cfg.MikrotikDir, fname))
}

// --- MikroTik A/B Sync Parser & Serializer (Format: user~REMAINING~USED) ---

type mtEntry struct {
	Username string
	Used     uint64
	Rem      uint64
}

type mtParsed struct {
	Entries []mtEntry
	Sys     string
	Seq     int64
}

func parseMikrotikContent(raw string) (*mtParsed, error) {
	s := strings.TrimSpace(raw)
	idx := strings.Index(s, "DOCARA:")
	if idx < 0 {
		return nil, fmt.Errorf("صيغة غير صحيحة: لم يتم العثور على DOCARA:")
	}
	s = s[idx:]
	if endIdx := strings.Index(s, "|END"); endIdx >= 0 {
		s = s[:endIdx+4]
	} else if nl := strings.IndexAny(s, "\r\n"); nl >= 0 {
		s = s[:nl]
	}
	parts := strings.Split(s, "|")
	if len(parts) < 2 {
		return nil, fmt.Errorf("صيغة غير مكتملة: فواصل | غير موجودة")
	}
	userPart := strings.TrimPrefix(parts[0], "DOCARA:")
	var entries []mtEntry
	for _, seg := range strings.Split(userPart, ":") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		fields := strings.Split(seg, "~")
		if len(fields) != 3 {
			return nil, fmt.Errorf("سطر مستخدم غير صالح: %s", seg)
		}
		rem, err1 := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 64)
		used, err2 := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 64)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("أرقام غير صالحة للمستخدم: %s", fields[0])
		}
		entries = append(entries, mtEntry{
			Username: strings.TrimSpace(fields[0]),
			Used:     used,
			Rem:      rem,
		})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("لا يوجد مستخدمون داخل الملف")
	}

	res := &mtParsed{Entries: entries, Sys: "214506087", Seq: 0}
	for _, meta := range parts[1:] {
		if strings.HasPrefix(meta, "SYS=") {
			res.Sys = strings.TrimPrefix(meta, "SYS=")
		} else if strings.HasPrefix(meta, "SEQ=") {
			if v, err := strconv.ParseInt(strings.TrimPrefix(meta, "SEQ="), 10, 64); err == nil {
				res.Seq = v
			}
		}
	}
	return res, nil
}

func (p *Portal) importMikrotikLocked(mp *mtParsed, upMap, dnMap map[string]uint64) int {
	if mp.Sys != "" {
		p.state.MikrotikSys = mp.Sys
		if v, err := strconv.ParseUint(mp.Sys, 10, 64); err == nil {
			p.state.SysBytes = v
		}
	}
	if mp.Seq > p.state.MikrotikSeq {
		p.state.MikrotikSeq = mp.Seq
	}
	var order []string
	seen := make(map[string]bool)
	addedNew := 0
	for _, e := range mp.Entries {
		uname := strings.TrimSpace(e.Username)
		if existingKey, found := p.findUserKeyCILocked(uname); found {
			uname = existingKey
		}
		if !seen[uname] {
			order = append(order, uname)
			seen[uname] = true
		}
		quota := e.Used + e.Rem
		if ust, ok := p.state.Users[uname]; ok {
			ust.UsedBytes = e.Used
			ust.UsedDnBytes = e.Used
			ust.UsedUpBytes = 0
			ust.QuotaBytes = quota
		} else {
			p.state.Users[uname] = &UserState{
				UsedBytes:   e.Used,
				UsedDnBytes: e.Used,
				UsedUpBytes: 0,
				QuotaBytes:  quota,
			}
		}
		quotaGB := math.Round((float64(quota)/float64(gbBytes))*1000) / 1000
		if ucfg, ok := p.usersCfg[uname]; ok {
			ucfg.QuotaGB = quotaGB
			p.usersCfg[uname] = ucfg
		} else {
			p.usersCfg[uname] = UserConfig{
				Username:    uname,
				Password:    uname + "123",
				QuotaGB:     quotaGB,
				SharedUsers: 5,
				VPNLock:     false,
			}
			p.getUserMarkLocked(uname)
			addedNew++
		}
		p.syncUserBudgetLocked(uname)
	}
	for _, oldName := range p.state.UserOrder {
		if !seen[oldName] {
			if _, exists := p.state.Users[oldName]; exists {
				order = append(order, oldName)
				seen[oldName] = true
			}
		}
	}
	p.state.UserOrder = order
	p.rebuildCfgUsersSliceLocked()

	var kickIPs []string
	for ip, s := range p.sessions {
		if ust := p.state.Users[s.Username]; ust != nil && ust.UsedBytes >= ust.QuotaBytes {
			kickIPs = append(kickIPs, ip)
		}
	}
	for _, ip := range kickIPs {
		p.endSessionLocked(ip, "traffic limit reached", true, upMap, dnMap)
	}
	return addedNew
}

func (p *Portal) buildMikrotikDataSigLocked() string {
	var sb strings.Builder
	seen := make(map[string]bool)
	appendUser := func(uname string) {
		u, ok := p.state.Users[uname]
		if !ok || seen[uname] {
			return
		}
		seen[uname] = true
		var rem uint64
		if u.QuotaBytes > u.UsedBytes {
			rem = u.QuotaBytes - u.UsedBytes
		}
		sb.WriteString(fmt.Sprintf("%s~%d~%d:", uname, rem, u.UsedBytes))
	}
	for _, uname := range p.state.UserOrder {
		appendUser(uname)
	}
	var extras []string
	for uname := range p.state.Users {
		if !seen[uname] {
			extras = append(extras, uname)
		}
	}
	sort.Strings(extras)
	for _, uname := range extras {
		appendUser(uname)
	}
	return sb.String()
}

func (p *Portal) buildMikrotikLineLocked(seq int64) string {
	sysVal := p.state.MikrotikSys
	if sysVal == "" {
		sysVal = "214506087"
	}
	return fmt.Sprintf("DOCARA:%s|SYS=%s|SEQ=%d|END", p.buildMikrotikDataSigLocked(), sysVal, seq)
}

func (p *Portal) readMikrotikUSBInfo() (aSeq int64, aOK bool, bSeq int64, bOK bool) {
	if raw, err := p.readMikrotikFile("docara_a.txt"); err == nil {
		if mp, err := parseMikrotikContent(string(raw)); err == nil {
			aSeq, aOK = mp.Seq, true
		}
	}
	if raw, err := p.readMikrotikFile("docara_b.txt"); err == nil {
		if mp, err := parseMikrotikContent(string(raw)); err == nil {
			bSeq, bOK = mp.Seq, true
		}
	}
	return
}

// --- Dirty-Flag & Lock-Free Persistence Engine (Local RAM + WE Vault) ---

func (p *Portal) triggerSave() {
	if p.saveCh == nil {
		return
	}
	select {
	case p.saveCh <- struct{}{}:
	default:
	}
}

func (p *Portal) markStateDirtyLocked(immediate bool) {
	p.stateDirty = true
	if immediate {
		p.triggerSave()
	}
}

func (p *Portal) markConfigDirtyLocked(immediate bool) {
	p.cfgDirty = true
	if immediate {
		p.triggerSave()
	}
}

func (p *Portal) markMTDirtyLocked(writeBoth, immediate bool) {
	p.mtDirty = true
	if writeBoth {
		p.mtForceBoth = true
	}
	if immediate {
		p.triggerSave()
	}
}

func (p *Portal) rebuildCfgUsersSliceLocked() {
	list := make([]UserConfig, 0, len(p.usersCfg))
	seen := make(map[string]bool)
	for _, uname := range p.state.UserOrder {
		if u, ok := p.usersCfg[uname]; ok {
			list = append(list, u)
			seen[uname] = true
		}
	}
	var rest []string
	for uname := range p.usersCfg {
		if !seen[uname] {
			rest = append(rest, uname)
		}
	}
	sort.Strings(rest)
	for _, uname := range rest {
		list = append(list, p.usersCfg[uname])
	}
	p.cfg.Users = list
}

func (p *Portal) marshalConfigLocked() ([]byte, error) {
	p.rebuildCfgUsersSliceLocked()
	p.cfg.VPNSNIDomains = append([]string(nil), p.vpnDomains...)
	if p.cfg.BypassMACs == nil {
		p.cfg.BypassMACs = []string{}
	}
	p.cfg.DeviceNames = make(map[string]string, len(p.devNames))
	for k, v := range p.devNames {
		p.cfg.DeviceNames[k] = v
	}
	return json.MarshalIndent(p.cfg, "", "  ")
}

func (p *Portal) flushDirtySync(forceAll bool) {
	p.saveMu.Lock()
	defer p.saveMu.Unlock()

	var (
		doCfg      bool
		cfgBytes   []byte
		doMT       bool
		mtBoth     bool
		mtName1    string
		mtTag1     string
		mtLine1    []byte
		mtLine2    []byte
		doState    bool
		stateFname string
		stateBytes []byte
		cfgPath    string
		stateDir   string
		mtDir      string
		vaultURL   string
	)

	p.mu.Lock()
	doVouchers := p.vouchersDirty || forceAll
	if !forceAll && !p.cfgDirty && !p.stateDirty && !p.mtDirty && !p.vouchersDirty {
		p.mu.Unlock()
		return
	}

	cfgPath = p.cfgPath
	stateDir = p.cfg.StateDir
	mtDir = p.cfg.MikrotikDir
	vaultURL = p.vaultURL

	if p.cfgDirty || forceAll {
		if b, err := p.marshalConfigLocked(); err == nil {
			cfgBytes = b
			doCfg = true
			p.cfgDirty = false
		} else {
			log.Printf("marshal config error: %v", err)
		}
	}

	if (p.mtDirty || forceAll) && p.cfg.AutoSyncMikrotik != nil && *p.cfg.AutoSyncMikrotik {
		mtBoth = p.mtForceBoth || forceAll
		p.mtDirty = false
		p.mtForceBoth = false
		if mtBoth {
			p.state.MikrotikSeq++
			mtLine1 = []byte(p.buildMikrotikLineLocked(p.state.MikrotikSeq))
			p.state.MikrotikSeq++
			mtLine2 = []byte(p.buildMikrotikLineLocked(p.state.MikrotikSeq))
			mtName1 = "docara_a.txt"
			mtTag1 = "OK [A-B]"
			doMT = true
			p.stateDirty = true
		} else {
			p.state.MikrotikSeq++
			mtLine1 = []byte(p.buildMikrotikLineLocked(p.state.MikrotikSeq))
			mtName1, mtTag1 = "docara_a.txt", "OK [A]"
			if p.useMikrotikB {
				mtName1, mtTag1 = "docara_b.txt", "OK [B]"
			}
			p.useMikrotikB = !p.useMikrotikB
			doMT = true
			p.stateDirty = true
		}
	} else {
		p.mtDirty = false
		p.mtForceBoth = false
	}

	if p.stateDirty || forceAll {
		p.state.Version++
		p.state.SavedAt = p.nowCairoLocked().Format("2006-01-02 15:04:05")
		if b, err := json.MarshalIndent(p.state, "", "  "); err == nil {
			stateBytes = b
			stateFname = "state_A.json"
			if p.useFileB {
				stateFname = "state_B.json"
			}
			p.useFileB = !p.useFileB
			doState = true
			p.stateDirty = false
		} else {
			log.Printf("marshal state error: %v", err)
		}
	}
	p.mu.Unlock()

	cfgFailed := false
	mtFailed := false
	stateFailed := false

	if doCfg {
		if err := atomicWriteFile(cfgPath, cfgBytes, 0666); err != nil {
			log.Printf("local save config error: %v", err)
		}
		if vaultURL != "" {
			if _, _, err := p.vaultPost("/file?name=config.json", "application/json", cfgBytes); err != nil {
				log.Printf("vault save config error: %v", err)
				cfgFailed = true
			}
		}
	}

	if doMT {
		if vaultURL != "" {
			if mtBoth {
				_, _, errA := p.vaultPost("/file?name=docara_a.txt", "text/plain", mtLine1)
				_, _, errB := p.vaultPost("/file?name=docara_b.txt", "text/plain", mtLine2)
				if errA != nil || errB != nil {
					log.Printf("vault save mikrotik A/B error: A=%v B=%v", errA, errB)
					mtFailed = true
				}
			} else {
				if _, _, err := p.vaultPost("/file?name="+url.QueryEscape(mtName1), "text/plain", mtLine1); err != nil {
					log.Printf("vault save mikrotik (%s) error: %v", mtName1, err)
					mtFailed = true
				}
			}
		} else if mtDir != "" {
			if _, err := os.Stat(mtDir); err != nil {
				mtFailed = true
			} else if mtBoth {
				errA := atomicWriteFile(filepath.Join(mtDir, "docara_a.txt"), mtLine1, 0666)
				errB := atomicWriteFile(filepath.Join(mtDir, "docara_b.txt"), mtLine2, 0666)
				if errA != nil || errB != nil {
					mtFailed = true
				}
			} else {
				if err := atomicWriteFile(filepath.Join(mtDir, mtName1), mtLine1, 0666); err != nil {
					log.Printf("save mikrotik (%s) error: %v", mtName1, err)
					mtFailed = true
				}
			}
		}
	}

	if doState {
		if stateDir != "" {
			if err := atomicWriteFile(filepath.Join(stateDir, stateFname), stateBytes, 0666); err != nil {
				log.Printf("local save state (%s) error: %v", stateFname, err)
			}
		}
		if vaultURL != "" {
			if _, _, err := p.vaultPost("/state", "application/json", stateBytes); err != nil {
				log.Printf("vault save state error: %v", err)
				stateFailed = true
			}
		}
	}
	if doVouchers {
		if err := p.saveVouchersToVault(forceAll); err != nil {
			log.Printf("vault save vouchers error: %v", err)
		}
	}

	p.mu.Lock()
	wasVaultOK := p.vaultOK
	if cfgFailed {
		p.cfgDirty = true
	}
	if mtFailed {
		p.mtDirty = true
		if mtBoth {
			p.mtForceBoth = true
		}
	}
	if stateFailed {
		p.stateDirty = true
	}
	if vaultURL != "" {
		if cfgFailed || mtFailed || stateFailed {
			p.vaultOK = false
			p.usbStatus = "VAULT ERR"
			if wasVaultOK {
				p.logEventLocked("we", "vault", "error", "فشل الحفظ على الخزنة (VAULT ERR)", "سيتم المحاولة والإصلاح التلقائي كل 30 ثانية")
			}
		} else if doCfg || doMT || doState {
			p.vaultOK = true
			if !wasVaultOK {
				p.logEventLocked("we", "vault", "ok", "عودة الاتصال بالخزنة والفلاشة بنجاح (VAULT OK)", "")
			}
			if doMT {
				p.usbStatus = "VAULT " + mtTag1
			} else if p.usbStatus == "INIT" || p.usbStatus == "VAULT ERR" {
				p.usbStatus = "VAULT OK"
			}
		}
	} else if doMT {
		if mtFailed {
			p.usbStatus = "ERR"
		} else {
			p.usbStatus = mtTag1
		}
	}
	p.mu.Unlock()
}

func (p *Portal) loadState() {
	var best *PersistentState
	vaultLoaded := false

	if p.vaultURL != "" {
		for attempt := 0; attempt < 3; attempt++ {
			data, code, err := p.vaultGet("/state")
			if err == nil && code == http.StatusOK {
				var st PersistentState
				if jerr := json.Unmarshal(data, &st); jerr == nil && st.Users != nil {
					best = &st
					vaultLoaded = true
					p.vaultOK = true
					p.usbStatus = "VAULT OK"
					log.Printf("Loaded state v%d from Vault %s (MT SEQ=%d, PinID=%d)",
						st.Version, p.vaultURL, st.MikrotikSeq, st.PinMsgID)
					break
				}
			} else if code == http.StatusNotFound {
				p.vaultOK = true
				p.usbStatus = "VAULT NEW"
				break
			}
			time.Sleep(2 * time.Second)
		}
	}

	_ = os.MkdirAll(p.cfg.StateDir, 0777)
	for _, name := range []string{"state_A.json", "state_B.json"} {
		data, err := os.ReadFile(filepath.Join(p.cfg.StateDir, name))
		if err != nil {
			continue
		}
		var st PersistentState
		if err := json.Unmarshal(data, &st); err != nil || st.Users == nil {
			continue
		}
		if best == nil || st.Version > best.Version {
			copySt := st
			best = &copySt
		}
	}

	var bestMT *mtParsed
	var bestMTFile string
	mtOKCnt := 0
	if p.cfg.AutoSyncMikrotik != nil && *p.cfg.AutoSyncMikrotik {
		for _, fname := range []string{"docara_a.txt", "docara_b.txt"} {
			raw, err := p.readMikrotikFile(fname)
			if err != nil {
				continue
			}
			mp, err := parseMikrotikContent(string(raw))
			if err != nil {
				continue
			}
			mtOKCnt++
			if bestMT == nil || mp.Seq > bestMT.Seq {
				bestMT = mp
				bestMTFile = fname
			}
		}
	}

	p.mu.Lock()
	if best != nil && best.Users != nil {
		p.state = *best
		if !vaultLoaded {
			log.Printf("Loaded local JSON state v%d (MT SEQ=%d, PinID=%d)",
				p.state.Version, p.state.MikrotikSeq, p.state.PinMsgID)
		}
	} else {
		p.state = PersistentState{
			Version:     0,
			MikrotikSys: "214506087",
			Users:       make(map[string]*UserState),
			Cookies:     make(map[string]*HotspotCookie),
		}
		p.stateDirty = true
	}
	p.ensureCookieMapLocked()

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
		if !p.hasAccountLocked(ck.Username) {
			delete(p.state.Cookies, m)
			p.stateDirty = true
		}
	}

	for uname, ucfg := range p.usersCfg {
		if _, ok := p.state.Users[uname]; !ok {
			p.state.Users[uname] = &UserState{
				UsedBytes:  0,
				QuotaBytes: uint64(math.Round(ucfg.QuotaGB * float64(gbBytes))),
			}
			p.stateDirty = true
		}
	}

	if mtOKCnt == 2 {
		if p.vaultURL != "" {
			p.usbStatus = "VAULT OK [A-B]"
			p.vaultOK = true
		} else {
			p.usbStatus = "OK [A-B]"
		}
	} else if mtOKCnt == 1 {
		if p.vaultURL != "" {
			p.usbStatus = "VAULT HEAL"
			p.vaultOK = true
		} else {
			p.usbStatus = "HEALING"
		}
	}

	if bestMT != nil && bestMT.Seq > p.state.MikrotikSeq {
		added := p.importMikrotikLocked(bestMT, nil, nil)
		p.cfgDirty = true
		p.stateDirty = true
		log.Printf("Auto-imported MikroTik %s (SEQ=%d, users=%d, new=%d)",
			bestMTFile, bestMT.Seq, len(bestMT.Entries), added)
	}

	for uname := range p.state.Users {
		p.syncUserBudgetLocked(uname)
	}
	needInitialFlush := p.stateDirty || p.cfgDirty || p.mtDirty
	p.mu.Unlock()
	p.drainFW()

	if needInitialFlush {
		p.flushDirtySync(false)
	}
}

func (p *Portal) saveLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			p.flushDirtySync(false)
		case <-p.saveCh:
			p.flushDirtySync(false)
		}
	}
}

// --- Session Lifecycle & Exact Byte Clamping Helpers ---

func (p *Portal) applySessionDeltaLocked(sess *Session, upMap, dnMap map[string]uint64, now time.Time, elapsed float64) bool {
	var dUp, dDn uint64

	if !p.dryRun && !sess.VPNLock && upMap != nil && dnMap != nil {
		curIPTUp := upMap[sess.IP]
		curIPTDn := dnMap[sess.IP]
		if curIPTUp >= sess.LastIPTUp {
			dUp += curIPTUp - sess.LastIPTUp
		} else {
			dUp += curIPTUp
		}
		if curIPTDn >= sess.LastIPTDn {
			dDn += curIPTDn - sess.LastIPTDn
		} else {
			dDn += curIPTDn
		}
		sess.LastIPTUp = curIPTUp
		sess.LastIPTDn = curIPTDn
	}

	curPUp := sess.ProxyUp.Load()
	curPDn := sess.ProxyDn.Load()
	if curPUp >= sess.LastProxyUp {
		dUp += curPUp - sess.LastProxyUp
	} else {
		dUp += curPUp
	}
	if curPDn >= sess.LastProxyDn {
		dDn += curPDn - sess.LastProxyDn
	} else {
		dDn += curPDn
	}
	sess.LastProxyUp = curPUp
	sess.LastProxyDn = curPDn

	if elapsed > 0 {
		rateEl := elapsed
		if rateEl < 0.2 {
			rateEl = 0.2
		}
		sess.RateUpBps = float64(dUp) / rateEl
		sess.RateDnBps = float64(dDn) / rateEl
	}

	ust := p.state.Users[sess.Username]
	if ust == nil {
		if p.vouchers != nil {
			if v, ok := p.vouchers[sess.Username]; ok && v != nil {
				if dUp > 0 || dDn > 0 {
					sess.LastSeen = now
					p.vouchersDirty = true
				}
				if v.QuotaBytes == 0 {
					sess.SessUp += dUp
					sess.SessDn += dDn
					v.UsedUpBytes += dUp
					v.UsedDnBytes += dDn
					v.UsedBytes += dUp + dDn
					return false
				}
				if v.UsedBytes >= v.QuotaBytes {
					return true
				}
				rem := v.QuotaBytes - v.UsedBytes
				if dUp+dDn >= rem {
					if dUp > rem {
						dUp = rem
						dDn = 0
					} else {
						dDn = rem - dUp
					}
					sess.SessUp += dUp
					sess.SessDn += dDn
					v.UsedUpBytes += dUp
					v.UsedDnBytes += dDn
					v.UsedBytes = v.QuotaBytes
					return true
				}
				sess.SessUp += dUp
				sess.SessDn += dDn
				v.UsedUpBytes += dUp
				v.UsedDnBytes += dDn
				v.UsedBytes += dUp + dDn
				return false
			}
		}
		if dUp > 0 || dDn > 0 {
			sess.LastSeen = now
		}
		sess.SessUp += dUp
		sess.SessDn += dDn
		return false
	}

	if dUp > 0 || dDn > 0 {
		sess.LastSeen = now
		p.stateDirty = true
		p.mtDirty = true
	}

	if ust.UsedBytes >= ust.QuotaBytes {
		return true
	}

	rem := ust.QuotaBytes - ust.UsedBytes
	if dUp+dDn >= rem {
		if dUp > rem {
			dUp = rem
			dDn = 0
		} else {
			dDn = rem - dUp
		}
		sess.SessUp += dUp
		sess.SessDn += dDn
		ust.UsedUpBytes += dUp
		ust.UsedDnBytes += dDn
		ust.UsedBytes = ust.QuotaBytes
		return true
	}

	sess.SessUp += dUp
	sess.SessDn += dDn
	ust.UsedUpBytes += dUp
	ust.UsedDnBytes += dDn
	ust.UsedBytes += dUp + dDn
	return false
}

func (p *Portal) startSessionLocked(uname, ip, mac string) *Session {
	ucfg, usedBytesNow, _, _, _ := p.lookupAccountLocked(uname)
	devName := p.resolveDeviceNameLocked(mac, uname)

	activeCountBefore := 0
	for _, s := range p.sessions {
		if s.Username == uname {
			activeCountBefore++
		}
	}
	if activeCountBefore == 0 {
		p.userBaseUsed[uname] = usedBytesNow
	}

	p.activateUserExpiryOnLoginLocked(uname)
	p.syncUserBudgetLocked(uname)
	speedShaped := !ucfg.VPNLock && (ucfg.DownMbps > 0 || ucfg.UpMbps > 0)
	p.enqueueFWAuthLocked(ip, mac, ucfg.VPNLock, speedShaped)
	now := time.Now()
	sess := &Session{
		Username:    uname,
		IP:          ip,
		MAC:         mac,
		DeviceName:  devName,
		VPNLock:     ucfg.VPNLock,
		SpeedShaped: speedShaped,
		LoginTime:   now,
		LastSeen:    now,
		LastProbe:   now,
	}
	p.sessions[ip] = sess
	delete(p.logoutReceipts, ip)
	p.updateVPNLimiterLocked(uname, ucfg.DownMbps, ucfg.UpMbps)
	p.enqueueAlertLocked(p.buildLoginAlertLocked(sess))

	modeTag := "Main"
	if sess.VPNLock {
		modeTag = "VPN-Lock"
	}
	sigInfo := ""
	if p.wifiByMAC != nil {
		if wc, ok := p.wifiByMAC[strings.ToUpper(mac)]; ok {
			rName := "VF"
			if wc.Router == "we" {
				rName = "WE"
			}
			sigInfo = fmt.Sprintf(" | WiFi: %s %s (%d dBm)", rName, wc.Band, wc.RSSI)
		}
	}
	p.logEventLocked("vf", "portal", "ok",
		fmt.Sprintf("تسجيل دخول: %s (%s)", uname, devName),
		fmt.Sprintf("IP: %s | MAC: %s | Mode: %s%s", ip, mac, modeTag, sigInfo))
	return sess
}

func (p *Portal) endSessionLocked(ip, cause string, sendAlert bool, upMap, dnMap map[string]uint64) *LogoutReceipt {
	sess, ok := p.sessions[ip]
	if !ok {
		return nil
	}
	uname := sess.Username
	now := time.Now()

	if upMap != nil || dnMap != nil {
		p.applySessionDeltaLocked(sess, upMap, dnMap, now, 0)
	}

	blockDn := cause != "re-login" && cause != "ip changed"
	p.enqueueFWRevokeLocked(sess.IP, sess.MAC, blockDn)
	p.killClientConnsLocked(sess.IP)
	p.applySessionDeltaLocked(sess, nil, nil, now, 0)
	delete(p.sessions, ip)
	p.syncUserBudgetLocked(uname)

	switch cause {
	case "user logout", "admin kick", "telegram kick", "shared-users limit":
		p.eraseCookieByMACLocked(sess.MAC)
	case "user logout all", "user deleted":
		p.eraseCookiesByUserLocked(uname)
	}

	var otherActive int
	for _, s := range p.sessions {
		if s.Username == uname {
			otherActive++
		}
	}

	_, totUsed, totQuota, _, hasAcc := p.lookupAccountLocked(uname)
	var rem uint64
	if hasAcc && totQuota > totUsed {
		rem = totQuota - totUsed
	}
	devSess := sess.SessDn + sess.SessUp
	allSess := devSess
	if base, ok := p.userBaseUsed[uname]; ok && totUsed >= base {
		if totUsed-base > allSess {
			allSess = totUsed - base
		}
	}
	if otherActive == 0 {
		delete(p.userBaseUsed, uname)
	}

	rec := &LogoutReceipt{
		Username:      uname,
		DeviceName:    sess.DeviceName,
		IP:            sess.IP,
		MAC:           sess.MAC,
		Uptime:        formatUptime(time.Since(sess.LoginTime)),
		Cause:         cause,
		DevSessBytes:  devSess,
		AllSessBytes:  allSess,
		ShowAllSess:   otherActive > 0 || allSess > devSess,
		TotUsedBytes:  totUsed,
		TotQuotaBytes: totQuota,
		RemBytes:      rem,
		CreatedAt:     time.Now(),
	}
	p.logoutReceipts[ip] = rec

	lvl := "info"
	if cause == "traffic limit reached" || cause == "subscription expired" || cause == "user disabled" || cause == "admin kick" || cause == "telegram kick" {
		lvl = "warn"
	}
	p.logEventLocked("vf", "portal", lvl,
		fmt.Sprintf("خروج/فصل: %s (%s) — %s", uname, sess.DeviceName, cause),
		fmt.Sprintf("IP: %s | Session: %s | Remaining: %s | Uptime: %s", sess.IP, formatShort(devSess), formatShort(rem), rec.Uptime))

	if sendAlert {
		p.enqueueAlertLocked(p.buildLogoutAlertLocked(rec, otherActive))
	}
	return rec
}

// --- Adaptive Precision Accounting & Calendar Expiry Enforcement Loop ---

func (p *Portal) accountingLoop() {
	interval := 2 * time.Second
	timer := time.NewTimer(interval)
	defer timer.Stop()

	lastTick := time.Now()
	lastSample := time.Now()

	for {
		select {
		case <-timer.C:
		case <-p.quotaCheckCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}

		now := time.Now()
		elapsed := now.Sub(lastTick).Seconds()
		if elapsed <= 0 {
			elapsed = 0.2
		}
		lastTick = now

		p.mu.Lock()
		hasDirect := false
		for _, s := range p.sessions {
			if !s.VPNLock {
				hasDirect = true
				break
			}
		}
		p.mu.Unlock()

		var upMap, dnMap map[string]uint64
		if !p.dryRun && hasDirect {
			upMap = readChainBytes("DOCARA_ACCT_UP", false)
			dnMap = readChainBytes("DOCARA_ACCT_DN", true)
		}

		if now.Sub(lastSample) >= 2*time.Second {
			p.sampleWANAndCPU(now.Sub(lastSample).Seconds())
			lastSample = now
		}

		p.mu.Lock()
		exhausted := make(map[string]string) // username -> cause
		activeUsers := make(map[string]bool)

		var ips []string
		for ip := range p.sessions {
			ips = append(ips, ip)
		}
		sort.Strings(ips)

		for _, ip := range ips {
			sess := p.sessions[ip]
			activeUsers[sess.Username] = true
			p.activateUserExpiryOnLoginLocked(sess.Username)
			if p.applySessionDeltaLocked(sess, upMap, dnMap, now, elapsed) {
				exhausted[sess.Username] = "traffic limit reached"
			} else if exp, _, _, _, _ := p.getUserExpiryInfoLocked(sess.Username); exp {
				exhausted[sess.Username] = "subscription expired"
			}
		}

		for uname := range activeUsers {
			p.syncUserBudgetLocked(uname)
		}

		changed := false
		if len(exhausted) > 0 {
			hasRegularExhausted := false
			for uname, cause := range exhausted {
				var kickIPs []string
				for ip, sess := range p.sessions {
					if sess.Username == uname {
						kickIPs = append(kickIPs, ip)
					}
				}
				sort.Strings(kickIPs)
				for _, ip := range kickIPs {
					p.endSessionLocked(ip, cause, true, nil, nil)
				}
				log.Printf("Account stopped (%s) for %s: kicked %d device(s)", cause, uname, len(kickIPs))
				if p.autoPurgeVoucherLocked(uname, cause) {
					continue
				}
				if _, isReg := p.usersCfg[uname]; isReg {
					hasRegularExhausted = true
				}
			}
			if hasRegularExhausted { // acct-pin
				p.markMTDirtyLocked(false, false)
				changed = true
			}
			p.markStateDirtyLocked(true)
		}

		p.sweepFinishedVouchersLocked()

		nextInt := 2 * time.Second
		for _, sess := range p.sessions {
			if sess.VPNLock {
				continue
			}
			_, uBytes, qBytes, _, okAcc := p.lookupAccountLocked(sess.Username)
			if !okAcc || qBytes == 0 || qBytes <= uBytes {
				continue
			}
			rem := qBytes - uBytes
			if rem <= 5*mbBytes {
				nextInt = 250 * time.Millisecond
				break
			} else if rem <= 25*mbBytes && nextInt > 500*time.Millisecond {
				nextInt = 500 * time.Millisecond
			}
		}

		for ip, rec := range p.logoutReceipts {
			if time.Since(rec.CreatedAt) > 2*time.Hour {
				delete(p.logoutReceipts, ip)
			}
		}
		p.mu.Unlock()

		p.drainFW()
		if changed {
			p.triggerPinUpdate()
		}

		timer.Reset(nextInt)
	}
}

// --- Formatting & Validation Helpers ---

func formatWEParts(b uint64) string {
	return fmt.Sprintf("%dGB %dMB %dKB", b/1000000000, (b%1000000000)/1000000, (b%1000000)/1000)
}

func formatMKParts(b uint64) string {
	return fmt.Sprintf("%dGB %dMB %dKB", b/1073741824, (b%1073741824)/1048576, (b%1048576)/1024)
}

func formatF3(b uint64) string {
	return fmt.Sprintf("WE: %s | MK: %s | %d B", formatWEParts(b), formatMKParts(b), b)
}

func formatFShort(b uint64) string {
	we := fmt.Sprintf("%dGB %dMB", b/1000000000, (b%1000000000)/1000000)
	mk := fmt.Sprintf("%dGB %dMB", b/1073741824, (b%1073741824)/1048576)
	return fmt.Sprintf("WE %s | MK %s | %d B", we, mk, b)
}

func formatExact(b uint64) string {
	mb := float64(b) / float64(mbBytes)
	if b >= gbBytes {
		gb := float64(b) / float64(gbBytes)
		return fmt.Sprintf("%.3f GB (%.1f MB)", gb, mb)
	}
	return fmt.Sprintf("%.2f MB", mb)
}

func formatShort(b uint64) string {
	if b >= gbBytes {
		return fmt.Sprintf("%.2f GB", float64(b)/float64(gbBytes))
	}
	return fmt.Sprintf("%.2f MB", float64(b)/float64(mbBytes))
}

func formatRate(bytesPerSec float64) string {
	bits := bytesPerSec * 8.0
	if bits >= 1000000.0 {
		return fmt.Sprintf("%.2f Mbps", bits/1000000.0)
	}
	return fmt.Sprintf("%.0f Kbps", bits/1000.0)
}

func formatRateBits(bitsPerSec float64) string {
	if bitsPerSec >= 1000000.0 {
		return fmt.Sprintf("%.1f Mbps", bitsPerSec/1000000.0)
	}
	return fmt.Sprintf("%.0f Kbps", bitsPerSec/1000.0)
}

func formatUptime(d time.Duration) string {
	sec := int64(d.Seconds())
	if sec < 0 {
		sec = 0
	}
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

func validUsername(u string) bool {
	if u == "" || len(u) > 32 {
		return false
	}
	return !strings.ContainsAny(u, ":~| \t\r\n")
}

func cleanName(s string) string {
	s = strings.TrimSpace(s)
	var sb strings.Builder
	for _, r := range s {
		if !strings.ContainsRune("&+%#\"'~:<>\r\n", r) {
			sb.WriteRune(r)
		}
	}
	res := strings.TrimSpace(sb.String())
	if res == "" {
		return "Unknown"
	}
	return res
}
