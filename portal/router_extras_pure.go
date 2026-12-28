package main

import (
	"fmt"
	"strconv"
	"strings"
)

type vfPPPMgrInfo struct {
	IfID       string
	IPIfID     string
	LinkType   string
	V4Status   string
	V6Status   string
	RealIFName string
	LocalIP    string
	RemoteIP   string
	DNS1       string
	DNS2       string
	ConsultMTU string
	AuthType   string
}

type vfServListFlags struct {
	Internet bool
	TR069    bool
	VoIP     bool
	IPTV     bool
}

func decodeVFServList(mask int) vfServListFlags {
	return vfServListFlags{
		Internet: (mask & 1) != 0,
		TR069:    (mask & 2) != 0,
		VoIP:     (mask & 4) != 0,
		IPTV:     (mask & 8) != 0,
	}
}

func encodeVFServList(f vfServListFlags) int {
	m := 0
	if f.Internet {
		m |= 1
	}
	if f.TR069 {
		m |= 2
	}
	if f.VoIP {
		m |= 4
	}
	if f.IPTV {
		m |= 8
	}
	return m
}

func formatVFServListLabels(mask int) []string {
	f := decodeVFServList(mask)
	var out []string
	if f.Internet {
		out = append(out, "INTERNET")
	}
	if f.TR069 {
		out = append(out, "TR069")
	}
	if f.VoIP {
		out = append(out, "VOIP")
	}
	if f.IPTV {
		out = append(out, "IPTV")
	}
	return out
}

func parseVFPPPMgrShowAll(raw string) map[string]vfPPPMgrInfo {
	res := make(map[string]vfPPPMgrInfo)
	var cur vfPPPMgrInfo
	inBlock := false
	inIPCP := false
	flush := func() {
		if inBlock && cur.IfID != "" {
			res[cur.IfID] = cur
		}
		cur = vfPPPMgrInfo{}
		inBlock = false
		inIPCP = false
	}
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "****") {
			flush()
			continue
		}
		if strings.HasPrefix(t, "IPCP") && !strings.HasPrefix(t, "IPv6CP") {
			inIPCP = true
		} else if strings.HasPrefix(t, "IPv6CP") || strings.HasPrefix(t, "LCP") || strings.HasPrefix(t, "PPPoE") || strings.HasPrefix(t, "PPPIF") {
			inIPCP = false
		}
		eq := strings.IndexByte(t, '=')
		if eq <= 0 {
			continue
		}
		left := strings.TrimSpace(t[:eq])
		val := strings.TrimSpace(t[eq+1:])
		fields := strings.Fields(left)
		if len(fields) == 0 {
			continue
		}
		key := fields[len(fields)-1]
		switch key {
		case "ifId":
			inBlock = true
			cur.IfID = val
		case "ipIfId":
			cur.IPIfID = val
		case "LinkType":
			cur.LinkType = val
		case "IPv4ConnStatus":
			cur.V4Status = val
		case "IPv6ConnStatus":
			cur.V6Status = val
		case "RealIFName":
			cur.RealIFName = val
		case "ConsultMTU":
			cur.ConsultMTU = val
		case "AuthType":
			cur.AuthType = val
		case "LocalIPAddr":
			if inIPCP {
				cur.LocalIP = val
			}
		case "RemoteIPAddr":
			if inIPCP {
				cur.RemoteIP = val
			}
		case "DNS1":
			cur.DNS1 = val
		case "DNS2":
			cur.DNS2 = val
		}
	}
	flush()
	return res
}

func vfIPVersionFromFlags(v4, v6 bool) string {
	switch {
	case v4 && v6:
		return "ipv4v6"
	case v6 && !v4:
		return "ipv6"
	default:
		return "ipv4"
	}
}

func vfIPFlagsFromVersion(ver string) (v4 string, v6 string) {
	switch strings.ToLower(strings.TrimSpace(ver)) {
	case "ipv6":
		return "0", "1"
	case "ipv4v6", "both", "dual":
		return "1", "1"
	default:
		return "1", "0"
	}
}

func validateVFWANUpdate(connName, ipVer string, mtu, servMask int, vlanEn bool, vlanID, vlanPrio int, user, pass string) error {
	cn := strings.TrimSpace(connName)
	if cn == "" || len(cn) > 48 || strings.ContainsAny(cn, "\r\n\x00'\"`$;<>") {
		return fmt.Errorf("اسم الاتصال غير صالح")
	}
	if mtu < 1280 || mtu > 1500 {
		return fmt.Errorf("قيمة MTU يجب أن تكون بين 1280 و 1500")
	}
	if servMask < 1 || servMask > 15 {
		return fmt.Errorf("اختر خدمة واحدة على الأقل في Service List (مثل INTERNET)")
	}
	switch strings.ToLower(strings.TrimSpace(ipVer)) {
	case "ipv4", "ipv6", "ipv4v6":
	default:
		return fmt.Errorf("إصدار IP غير صالح")
	}
	if vlanEn {
		if vlanID < 1 || vlanID > 4094 {
			return fmt.Errorf("قيمة VLAN ID يجب أن تكون بين 1 و 4094")
		}
		if vlanPrio < 0 || vlanPrio > 7 {
			return fmt.Errorf("أولوية 802.1p يجب أن تكون بين 0 و 7")
		}
	}
	if strings.ContainsAny(user, "\r\n\x00") || len(user) > 128 {
		return fmt.Errorf("اسم مستخدم PPPoE يحتوي على رموز غير مسموحة")
	}
	if strings.ContainsAny(pass, "\r\n\x00") || len(pass) > 128 {
		return fmt.Errorf("كلمة مرور PPPoE تحتوي على رموز غير مسموحة")
	}
	return nil
}

func parseVPIVCISafe(dest string) (vpi, vci int, ok bool) {
	parts := strings.Split(strings.TrimSpace(dest), "/")
	if len(parts) != 2 {
		return 0, 0, false
	}
	a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || a < 0 || a > 255 || b < 32 || b > 65535 {
		return 0, 0, false
	}
	return a, b, true
}
