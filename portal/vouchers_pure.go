package main

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"
)

const (
	vouchersFileName      = "vouchers.json"
	defaultEventLogMaxRAM = 400
	minEventLogMaxRAM     = 10
	maxEventLogMaxRAM     = 2000
	maxVoucherBatchGen    = 1000
	maxTotalVouchers      = 5000
	voucherMaxQuotaGB     = 10000.0
)

type Voucher struct {
	Code              string  `json:"code"`
	Password          string  `json:"password"`
	Batch             string  `json:"batch,omitempty"`
	QuotaBytes        uint64  `json:"quota_bytes"`
	UsedBytes         uint64  `json:"used_bytes"`
	UsedUpBytes       uint64  `json:"used_up_bytes"`
	UsedDnBytes       uint64  `json:"used_dn_bytes"`
	DownMbps          float64 `json:"down_mbps,omitempty"`
	UpMbps            float64 `json:"up_mbps,omitempty"`
	SharedUsers       int     `json:"shared_users"`
	VPNLock           bool    `json:"vpn_lock,omitempty"`
	Disabled          bool    `json:"disabled,omitempty"`
	DurationSec       int64   `json:"duration_sec,omitempty"`
	StartOnFirstLogin bool    `json:"start_on_first_login,omitempty"`
	CreatedAt         int64   `json:"created_at"`
	ActivatedAt       int64   `json:"activated_at,omitempty"`
	ExpiresAt         int64   `json:"expires_at,omitempty"`
	AutoDelete        bool    `json:"auto_delete"`
}

type VoucherStore struct {
	Version  int64               `json:"version"`
	SavedAt  string              `json:"saved_at"`
	Order    []string            `json:"order"`
	Vouchers map[string]*Voucher `json:"vouchers"`
}

type VoucherGenerateSpec struct {
	Count             int     `json:"count"`
	Batch             string  `json:"batch"`
	Prefix            string  `json:"prefix"`
	CodeLen           int     `json:"code_len"`
	Charset           string  `json:"charset"`   // "digits" | "alnum_upper" | "lower"
	PassMode          string  `json:"pass_mode"` // "none" | "same" | "random"
	PassLen           int     `json:"pass_len"`
	QuotaValue        float64 `json:"quota_value"`
	QuotaUnit         string  `json:"quota_unit"` // "mb" | "gb" | "unlimited"
	DurationDays      int64   `json:"duration_days"`
	DurationHours     int64   `json:"duration_hours"`
	DurationMinutes   int64   `json:"duration_minutes"`
	StartOnFirstLogin *bool   `json:"start_on_first_login"`
	DownMbps          float64 `json:"down_mbps"`
	UpMbps            float64 `json:"up_mbps"`
	SharedUsers       int     `json:"shared_users"`
	VPNLock           bool    `json:"vpn_lock"`
	AutoDelete        *bool   `json:"auto_delete"`
}

func clampEventLogMaxRAM(v int) int {
	if v <= 0 {
		return defaultEventLogMaxRAM
	}
	if v < minEventLogMaxRAM {
		return minEventLogMaxRAM
	}
	if v > maxEventLogMaxRAM {
		return maxEventLogMaxRAM
	}
	return v
}

func voucherCharsetAlphabet(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "digits", "num", "numeric":
		return "0123456789"
	case "lower", "alnum_lower":
		return "23456789abcdefghjkmnpqrstuvwxyz"
	default:
		// Unambiguous uppercase alphanumeric (omits 0/O/1/I/L for clean printing & typing)
		return "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
	}
}

func sanitizeVoucherPrefix(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) > 12 {
		raw = raw[:12]
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func generateRandomToken(alphabet string, length int) (string, error) {
	if length < 1 || len(alphabet) == 0 {
		return "", fmt.Errorf("invalid random token spec")
	}
	maxVal := big.NewInt(int64(len(alphabet)))
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, maxVal)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}

func computeVoucherQuotaBytes(val float64, unit string) (uint64, error) {
	u := strings.ToLower(strings.TrimSpace(unit))
	if u == "unlimited" || u == "none" || u == "" {
		if u == "unlimited" || u == "none" {
			return 0, nil
		}
		u = "mb"
	}
	if math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
		return 0, fmt.Errorf("قيمة الكوتة غير صالحة")
	}
	if val == 0 {
		return 0, nil
	}
	// Match regular-user decimal WE accounting standard (portal/main.go: mbBytes=1e6, gbBytes=1e9)
	const mb = 1000 * 1000
	const gb = 1000 * 1000 * 1000
	switch u {
	case "mb":
		if val > voucherMaxQuotaGB*1024 {
			return 0, fmt.Errorf("الكوتة تتجاوز الحد الأقصى المسموح")
		}
		return uint64(math.Round(val * float64(mb))), nil
	case "gb":
		if val > voucherMaxQuotaGB {
			return 0, fmt.Errorf("الكوتة تتجاوز الحد الأقصى المسموح")
		}
		return uint64(math.Round(val * float64(gb))), nil
	default:
		return 0, fmt.Errorf("وحدة الكوتة غير مدعومة: %s", unit)
	}
}

func computeVoucherDurationSec(days, hours, minutes int64) (int64, error) {
	if days < 0 || hours < 0 || minutes < 0 {
		return 0, fmt.Errorf("المدة الزمنية لا يمكن أن تكون سالبة")
	}
	if days > 3650 || hours > 87600 || minutes > 5256000 {
		return 0, fmt.Errorf("المدة الزمنية تتجاوز الحد الأقصى")
	}
	return days*86400 + hours*3600 + minutes*60, nil
}

func buildVoucherBatch(spec VoucherGenerateSpec, existingLower map[string]bool, nowUnix int64) ([]*Voucher, error) {
	if spec.Count < 1 || spec.Count > maxVoucherBatchGen {
		return nil, fmt.Errorf("عدد الكروت يجب أن يكون بين 1 و %d في الدفعة الواحدة", maxVoucherBatchGen)
	}
	codeLen := spec.CodeLen
	if codeLen == 0 {
		codeLen = 6
	}
	if codeLen < 4 || codeLen > 16 {
		return nil, fmt.Errorf("طول كود الكرت يجب أن يكون بين 4 و 16 حرف/رقم")
	}
	quotaBytes, err := computeVoucherQuotaBytes(spec.QuotaValue, spec.QuotaUnit)
	if err != nil {
		return nil, err
	}
	durSec, err := computeVoucherDurationSec(spec.DurationDays, spec.DurationHours, spec.DurationMinutes)
	if err != nil {
		return nil, err
	}
	if quotaBytes == 0 && durSec == 0 {
		return nil, fmt.Errorf("يجب تحديد كوتة (ميجا/جيجا) أو مدة زمنية (دقائق/ساعات/أيام) أو كليهما")
	}
	if math.IsNaN(spec.DownMbps) || math.IsInf(spec.DownMbps, 0) || spec.DownMbps < 0 || spec.DownMbps > 10000 ||
		math.IsNaN(spec.UpMbps) || math.IsInf(spec.UpMbps, 0) || spec.UpMbps < 0 || spec.UpMbps > 10000 {
		return nil, fmt.Errorf("قيمة السرعة غير صالحة")
	}
	shared := spec.SharedUsers
	if shared < 1 {
		shared = 1
	}
	if shared > 50 {
		shared = 50
	}
	startFirst := true
	if spec.StartOnFirstLogin != nil {
		startFirst = *spec.StartOnFirstLogin
	}
	autoDel := true
	if spec.AutoDelete != nil {
		autoDel = *spec.AutoDelete
	}

	prefix := sanitizeVoucherPrefix(spec.Prefix)
	alphabet := voucherCharsetAlphabet(spec.Charset)
	passMode := strings.ToLower(strings.TrimSpace(spec.PassMode))
	if passMode == "" {
		passMode = "none"
	}
	passLen := spec.PassLen
	if passLen < 4 || passLen > 16 {
		passLen = 4
	}
	batchName := strings.TrimSpace(spec.Batch)
	if len(batchName) > 64 {
		batchName = batchName[:64]
	}

	seen := make(map[string]bool, len(existingLower)+spec.Count)
	for k, v := range existingLower {
		if v {
			seen[strings.ToLower(k)] = true
		}
	}

	out := make([]*Voucher, 0, spec.Count)
	maxAttempts := spec.Count * 25
	if maxAttempts < 200 {
		maxAttempts = 200
	}
	attempts := 0
	for len(out) < spec.Count {
		attempts++
		if attempts > maxAttempts {
			return nil, fmt.Errorf("تعذر توليد %d كود فريد بهذا الطول — زِد طول الكود أو غيّر نوع الأحرف", spec.Count)
		}
		tok, err := generateRandomToken(alphabet, codeLen)
		if err != nil {
			return nil, err
		}
		code := prefix + tok
		low := strings.ToLower(code)
		if seen[low] {
			continue
		}
		seen[low] = true

		pw := ""
		switch passMode {
		case "same":
			pw = code
		case "random":
			pw, err = generateRandomToken("0123456789", passLen)
			if err != nil {
				return nil, err
			}
		default: // "none" (code-only login)
			pw = ""
		}

		v := &Voucher{
			Code:              code,
			Password:          pw,
			Batch:             batchName,
			QuotaBytes:        quotaBytes,
			DownMbps:          spec.DownMbps,
			UpMbps:            spec.UpMbps,
			SharedUsers:       shared,
			VPNLock:           spec.VPNLock,
			DurationSec:       durSec,
			StartOnFirstLogin: startFirst,
			CreatedAt:         nowUnix,
			AutoDelete:        autoDel,
		}
		if durSec > 0 && !startFirst && nowUnix > 1700000000 {
			v.ActivatedAt = nowUnix
			v.ExpiresAt = nowUnix + durSec
		}
		out = append(out, v)
	}
	return out, nil
}

func (v *Voucher) toUserConfig() UserConfig {
	qGB := 0.0
	if v.QuotaBytes > 0 {
		qGB = float64(v.QuotaBytes) / float64(1000*1000*1000)
	}
	sh := v.SharedUsers
	if sh < 1 {
		sh = 1
	}
	return UserConfig{
		Username:          v.Code,
		Password:          v.Password,
		QuotaGB:           qGB,
		SharedUsers:       sh,
		VPNLock:           v.VPNLock,
		Disabled:          v.Disabled,
		DownMbps:          v.DownMbps,
		UpMbps:            v.UpMbps,
		DurationSec:       v.DurationSec,
		StartOnFirstLogin: v.StartOnFirstLogin,
	}
}

func voucherPasswordMatches(v *Voucher, provided string) bool {
	if v == nil {
		return false
	}
	if v.Password == "" {
		// Code-only voucher: accept empty password OR repeating the voucher code
		t := strings.TrimSpace(provided)
		return t == "" || strings.EqualFold(t, v.Code)
	}
	if len(v.Password) != len(provided) {
		return false
	}
	var diff byte
	for i := 0; i < len(v.Password); i++ {
		diff |= v.Password[i] ^ provided[i]
	}
	return diff == 0
}

func isVoucherQuotaFinished(v *Voucher) bool {
	if v == nil {
		return true
	}
	return v.QuotaBytes > 0 && v.UsedBytes >= v.QuotaBytes
}

func isVoucherExpiredAt(v *Voucher, nowUnix int64, clockOK bool) bool {
	if v == nil || !clockOK {
		return false
	}
	return v.ExpiresAt > 0 && nowUnix >= v.ExpiresAt
}

// parseMT7916DatSSIDs extracts SSID1..SSID4 from MediaTek MT7916 live driver .dat files
// (b0 -> wlan0..wlan3 for 2.4GHz, b1 -> wlan5g0..wlan5g3 for 5GHz) as a rock-solid fallback.
func parseMT7916DatSSIDs(raw string, is5G bool) map[string]string {
	out := make(map[string]string)
	for _, ln := range strings.Split(raw, "\n") {
		idx := strings.IndexByte(ln, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:idx])
		v := strings.TrimSpace(ln[idx+1:])
		if v == "" || strings.HasPrefix(v, "MTK_MERLIN_AP_") || !strings.HasPrefix(k, "SSID") || len(k) != 5 {
			continue
		}
		d := k[4]
		if d < '1' || d > '4' {
			continue
		}
		n := int(d - '1')
		if is5G {
			out[fmt.Sprintf("wlan5g%d", n)] = v
		} else {
			out[fmt.Sprintf("wlan%d", n)] = v
		}
	}
	return out
}

// reconcileESSIDPure implements the hardened v7.5 Wi-Fi SSID reconciliation rule:
// - Never gets stuck on an old Portal-applied SSID when changed from the Router Web UI.
// - Only treats DB != live as pending-reboot when DOCARA explicitly recorded a pending entry for that DB value.
// - Automatically expires stale empty-LiveAtApply pending entries once the live radio broadcasts.
func reconcileESSIDPure(dbVal, iwVal, entryESSID, entryLiveAtApply string, entryUpdatedAt int64, hasEntry bool, nowUnix int64) (essid, liveESSID string, pendingReboot, clearCache bool) {
	d := strings.TrimSpace(dbVal)
	live := strings.TrimSpace(iwVal)
	want := strings.TrimSpace(entryESSID)
	liveAt := strings.TrimSpace(entryLiveAtApply)

	dbStars := d == ""
	if !dbStars {
		allStars := true
		for _, r := range d {
			if r != '*' {
				allStars = false
				break
			}
		}
		dbStars = allStars
	}

	if !dbStars {
		if live == "" || d == live {
			return d, live, false, hasEntry
		}
		// DB != live: only show DB as pending-reboot if DOCARA explicitly has a pending entry matching DB.
		if hasEntry && want == d {
			return d, live, true, false
		}
		// Otherwise the live radio changed externally (e.g., Router Web UI): trust live and clear stale cache.
		return live, live, false, hasEntry
	}

	if hasEntry {
		wantStars := want == ""
		if !wantStars {
			allStars := true
			for _, r := range want {
				if r != '*' {
					allStars = false
					break
				}
			}
			wantStars = allStars
		}
		if !wantStars {
			if live != "" && live == want {
				return live, live, false, true
			}
			if live != "" && liveAt != "" && live != liveAt {
				return live, live, false, true
			}
			if live != "" && liveAt == "" && entryUpdatedAt > 0 && nowUnix-entryUpdatedAt > 15 {
				return live, live, false, true
			}
			return want, live, (live != "" && want != live), false
		}
		return live, live, false, true
	}
	return live, live, false, false
}

// trimEventEntriesCompact trims an event slice to maxLen and allocates a fresh backing array
// whenever capacity is bloated, ensuring Go GC actually reclaims router RAM.
func trimEventEntriesCompact(events []EventEntry, maxLen int) []EventEntry {
	limit := clampEventLogMaxRAM(maxLen)
	if len(events) == 0 {
		return nil
	}
	if len(events) > limit {
		compacted := make([]EventEntry, limit)
		copy(compacted, events[len(events)-limit:])
		return compacted
	}
	if cap(events) > limit*2 && cap(events) > 64 {
		compacted := make([]EventEntry, len(events), limit)
		copy(compacted, events)
		return compacted
	}
	return events
}

// isAccountPS determines whether an account uses PlayStation/VPN mode.
// Vouchers NEVER trigger the legacy trailing-"2" suffix heuristic; they use VPN mode ONLY when VPNLock is explicitly enabled.
func isAccountPS(uname string, ucfg UserConfig, isVoucher bool) bool {
	if isVoucher {
		return ucfg.VPNLock
	}
	return ucfg.VPNLock || strings.HasSuffix(uname, "2")
}

func containsMACInList(list []string, mac string) bool {
	m := strings.ToUpper(strings.TrimSpace(mac))
	if m == "" {
		return false
	}
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), m) {
			return true
		}
	}
	return false
}

func removeMACFromList(list []string, mac string) []string {
	m := strings.ToUpper(strings.TrimSpace(mac))
	out := make([]string, 0, len(list))
	for _, x := range list {
		u := strings.ToUpper(strings.TrimSpace(x))
		if u == "" || u == m {
			continue
		}
		out = append(out, u)
	}
	return out
}

func formatVoucherBatchDefault(now time.Time) string {
	return "Batch-" + now.Format("20060102-1504")
}
