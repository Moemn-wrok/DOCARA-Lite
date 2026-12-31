package main

import (
	"strings"
	"testing"
)

func TestTopology_ValidateTargetIPAndCredSanitizer(t *testing.T) {
	for _, good := range []string{"10.0.0.1", "10.0.0.2", "192.168.1.1", "172.16.5.10"} {
		got, err := validateTopologyTargetIP(good)
		if err != nil || got != good {
			t.Fatalf("expected valid RFC1918 IP %q, got %q err=%v", good, got, err)
		}
	}
	for _, bad := range []string{
		"", "not-an-ip", "8.8.8.8", "1.1.1.1", "127.0.0.1",
		"169.254.1.1", "224.0.0.1", "0.0.0.0", "10.0.0.0", "10.0.0.255", "::1",
	} {
		if _, err := validateTopologyTargetIP(bad); err == nil {
			t.Fatalf("expected IP %q to be rejected", bad)
		}
	}

	if _, err := sanitizeTelnetCred("admin", 64, false); err != nil {
		t.Fatalf("valid user rejected: %v", err)
	}
	for _, badCred := range []string{"admin\nid", "admin\r\nid", "a\x00b"} {
		if _, err := sanitizeTelnetCred(badCred, 64, false); err == nil {
			t.Fatalf("control-char credential %q must be rejected", badCred)
		}
	}
}

func TestTopology_ParseProcARP(t *testing.T) {
	raw := `IP address       HW type     Flags       HW address            Mask     Device
10.0.0.50        0x1         0x2         aa:bb:cc:dd:ee:02     *        br0
10.0.0.2         0x1         0x2         aa:bb:cc:dd:ee:01     *        br0
10.0.0.99        0x1         0x0         00:00:00:00:00:00     *        br0
8.8.8.8          0x1         0x2         11:22:33:44:55:66     *        ppp0
`
	peers := parseProcARP(raw, "10.0.0.1")
	if len(peers) != 2 {
		t.Fatalf("expected 2 valid LAN peers, got %d: %+v", len(peers), peers)
	}
	if peers[0].IP != "10.0.0.2" || peers[1].IP != "10.0.0.50" || !peers[0].SameSubnet {
		t.Fatalf("unexpected sorted ARP peers: %+v", peers)
	}
}

func TestTopology_ProfileWEF670L_Compact96M_Tier2(t *testing.T) {
	stdout := "Welcome\n" + topologyProbeBegin + `
===SEC:ID===
uid=0(root) gid=0(root)
===SEC:UNAME===
armv7l
4.1.25
===SEC:ELF===
0000000 7f 45 4c 46 01 01
===SEC:CPU===
processor: 0
model name: ARMv7 Processor rev 1 (v7l)
processor: 1
model name: ARMv7 Processor rev 1 (v7l)
Hardware: ZTE ZX279128S
===SEC:MEM===
MemTotal:          98304 kB
MemFree:           15360 kB
Buffers:            4096 kB
Cached:            12288 kB
===SEC:MOUNTS===
/dev/root / jffs2 ro,relatime 0 0
/dev/mtdblock5 /userconfig jffs2 rw,relatime 0 0
/dev/sda1 /mnt/usb1_1 vfat rw,relatime 0 0
===SEC:DF===
Filesystem           1K-blocks      Used Available Use% Mounted on
/dev/root                16384      6896      9488  42% /
/dev/mtdblock5            8192      1064      7128  13% /userconfig
/dev/sda1             15123456   1000000  14123456   7% /mnt/usb1_1
===SEC:ROUTE===
Iface Destination Gateway Flags RefCnt Use Metric Mask
br0 0000000A 00000000 0001 0 0 0 00FFFFFF
===SEC:WDIRS===
W:/userconfig
===SEC:BINS===
BIN:iptables
BIN:sendcmd
NONEMPTY:/userconfig/watchdog.sh
===SEC:IPT===
NAT:Chain PREROUTING (policy ACCEPT)
FWD:Chain FORWARD (policy ACCEPT)
IP6:ip6tables: not found
===SEC:USB===
USB:/mnt/usb1_1:w=1:p=1
===SEC:PS===
 23962 root  /var/docara_vault -port 9090
===SEC:RCS===
#!/bin/sh
[ -f /userconfig/watchdog.sh ] && /bin/sh /userconfig/watchdog.sh &
` + topologyProbeEnd + "\n/ # "

	np := parseTelnetProbeOutput("10.0.0.2", stdout, false)
	if !np.Reachable || np.EUID != 0 || np.CPUCores != 2 || np.RAMTotalMB != 96 || np.Vendor != "ZTE / ZXIC" {
		t.Fatalf("unexpected WE F670L profile core fields: %+v", np)
	}
	if np.Persistence.Tier != 2 || np.Persistence.Mode != "existing-hook" || !np.Persistence.Installed {
		t.Fatalf("expected WE F670L Tier 2 existing-hook, got: %+v", np.Persistence)
	}
	if np.Memory.Name != "compact-96m" || !np.Memory.StopVaultNeeded || np.Memory.GoMemLimitMB != 24 {
		t.Fatalf("expected compact-96m memory profile with StopVaultNeeded=true, got: %+v", np.Memory)
	}
	if !np.Advice.CanBePortal || !np.Advice.CanBeVault || np.Advice.RecommendedRole != "vault_watchdog" {
		t.Fatalf("unexpected WE F670L role advice: %+v", np.Advice)
	}
	if !np.USBWritable || np.USBFreeKB != 14123456 || !np.VaultRunning {
		t.Fatalf("unexpected WE F670L USB/process flags: %+v", np)
	}
}

func TestTopology_ProfileVodafoneH1601PV9_UID500_Tier4(t *testing.T) {
	stdout := topologyProbeBegin + `
===SEC:ID===
uid=500(admin) gid=500(admin)
===SEC:UNAME===
armv7l
4.1.25
===SEC:ELF===
0000000 7f 45 4c 46 01 01
===SEC:CPU===
processor: 0
processor: 1
Hardware: ZX279128S
===SEC:MEM===
MemTotal:         262144 kB
MemAvailable:     153600 kB
===SEC:MOUNTS===
/dev/root / jffs2 ro,relatime 0 0
===SEC:DF===
Filesystem 1K-blocks Used Available Use% Mounted on
/dev/root 16384 16384 0 100% /
===SEC:ROUTE===
Iface Destination Gateway Flags RefCnt Use Metric Mask
ppp0 00000000 00000000 0001 0 0 0 00000000
===SEC:WDIRS===
===SEC:BINS===
BIN:iptables
BIN:sendcmd
===SEC:IPT===
NAT:Chain PREROUTING (policy ACCEPT)
FWD:Chain FORWARD (policy ACCEPT)
IP6:
===SEC:USB===
===SEC:PS===
 16873 admin /var/apps/docara_portal
` + topologyProbeEnd

	np := parseTelnetProbeOutput("10.0.0.1", stdout, true)
	if np.EUID != 500 || np.RAMTotalMB != 256 || np.Memory.Name != "standard" {
		t.Fatalf("unexpected H1601P profile: %+v", np)
	}
	if np.Persistence.Tier != 4 || np.Persistence.Installed {
		t.Fatalf("expected Tier 4 volatile-ram when no vault URL passed, got: %+v", np.Persistence)
	}
	if !np.Advice.CanBePortal || np.Advice.CanBeVault || np.WANIface != "ppp0" {
		t.Fatalf("unexpected H1601P role advice: %+v", np.Advice)
	}
}

func TestTopology_ProfileOpenWrtARM64_And_Weak32MBMIPS(t *testing.T) {
	owrt := topologyProbeBegin + `
===SEC:ID===
uid=0(root)
===SEC:UNAME===
aarch64
5.15.134
===SEC:CPU===
processor: 0
processor: 1
Hardware: MediaTek MT7981
===SEC:MEM===
MemTotal:         262144 kB
MemAvailable:     180000 kB
===SEC:MOUNTS===
overlayfs:/overlay / overlay rw,noatime 0 0
===SEC:DF===
Filesystem 1K-blocks Used Available Use% Mounted on
overlayfs:/overlay 32768 4096 28672 13% /
===SEC:WDIRS===
W:/etc
W:/etc/init.d
===SEC:BINS===
BIN:iptables
BIN:uci
FILE:/etc/rc.common
FILE:/sbin/procd
===SEC:IPT===
NAT:Chain PREROUTING (policy ACCEPT)
FWD:Chain FORWARD (policy ACCEPT)
IP6:Chain FORWARD (policy ACCEPT)
` + topologyProbeEnd

	npOW := parseTelnetProbeOutput("10.0.0.5", owrt, false)
	if npOW.BinaryTarget != "arm64" || npOW.Persistence.Tier != 1 || npOW.Persistence.Mode != "openwrt-procd" || !npOW.Advice.CanBePortal {
		t.Fatalf("unexpected OpenWrt arm64 profile: %+v", npOW)
	}

	weakMIPS := topologyProbeBegin + `
===SEC:ID===
uid=0(root)
===SEC:UNAME===
mips
3.10.14
===SEC:ELF===
0000000 7f 45 4c 46 01 01
===SEC:CPU===
system type : MediaTek MT7628AN
===SEC:MEM===
MemTotal:          32768 kB
MemFree:            8192 kB
===SEC:MOUNTS===
/dev/root / squashfs ro 0 0
===SEC:IPT===
NAT:iptables: not found
FWD:iptables: not found
` + topologyProbeEnd

	npWeak := parseTelnetProbeOutput("10.0.0.6", weakMIPS, false)
	if npWeak.BinaryTarget != "mipsle" || npWeak.Memory.Name != "insufficient" || npWeak.Advice.CanBePortal || !npWeak.Advice.CanBeManagedAP || npWeak.Advice.RecommendedRole != "managed_ap" {
		t.Fatalf("unexpected weak 32MB mipsle profile: %+v", npWeak)
	}
	if len(npWeak.Advice.Blockers) < 2 {
		t.Fatalf("expected RAM + iptables blockers on weak AP, got: %+v", npWeak.Advice.Blockers)
	}
	probeCmd := buildReadOnlyTelnetProbeScript()
	if strings.Contains(probeCmd, topologyProbeBegin) || strings.Contains(probeCmd, topologyProbeEnd) {
		t.Fatalf("probe script must split sentinels to stay immune to telnetd command echo")
	}
	wantBegin := `"__DOCARA_TOPO""_PROBE_BEGIN__"`
	wantEnd := `"__DOCARA_TOPO""_PROBE_END__"`
	if !strings.Contains(probeCmd, wantBegin) || !strings.Contains(probeCmd, wantEnd) {
		t.Fatalf("probe script missing split begin/end sentinels")
	}
}

func TestTopology_TelnetIACAndPrompts(t *testing.T) {
	// IAC DO ECHO (255,253,1) + IAC WILL SGA (255,251,3) + "Login: "
	raw := []byte{255, 253, 1, 255, 251, 3, 'L', 'o', 'g', 'i', 'n', ':', ' '}
	clean, reply := filterTelnetIAC(raw)
	if string(clean) != "Login: " {
		t.Fatalf("clean=%q, want 'Login: '", string(clean))
	}
	// Expect WONT ECHO (255,252,1) + DONT SGA (255,254,3)
	wantReply := []byte{255, 252, 1, 255, 254, 3}
	if len(reply) != len(wantReply) {
		t.Fatalf("reply=%v, want %v", reply, wantReply)
	}
	for i := range wantReply {
		if reply[i] != wantReply[i] {
			t.Fatalf("reply[%d]=%d, want %d", i, reply[i], wantReply[i])
		}
	}
	if !isTelnetLoginPrompt("H1601P V9\nLogin: ") {
		t.Fatal("failed to detect Login prompt")
	}
	if !isTelnetPasswordPrompt("Password: ") {
		t.Fatal("failed to detect Password prompt")
	}
	if !isTelnetShellPrompt("BusyBox\n/ # ") || !isTelnetShellPrompt("/ $ ") {
		t.Fatal("failed to detect shell prompts")
	}
	if !isTelnetAuthFailure("Login incorrect\nLogin: ") {
		t.Fatal("failed to detect auth failure")
	}
}

func TestTopology_StrippedBusyBox_NoUnameNoID(t *testing.T) {
	// Exact real-world WE F670L BusyBox scenario: no `uname`, no `id`, only /proc/self/status + ELF + /proc/cpuinfo
	stdout := topologyProbeBegin + `
===SEC:ID===
/bin/sh: id: not found
PROC_UID:0
===SEC:UNAME===
/bin/sh: uname: not found
Linux version 4.1.25 (gcc version 4.8.3) #1 SMP
===SEC:ELF===
0000000 7f 45 4c 46 01 01 01 00 00 00 00 00 00 00 00 00
0000020 02 00 28 00
===SEC:CPU===
processor : 0
model name : ARMv7 Processor rev 1 (v7l)
processor : 1
model name : ARMv7 Processor rev 1 (v7l)
Hardware : ZTE ZX279128S
===SEC:MEM===
MemTotal: 98304 kB
MemFree: 30720 kB
===SEC:MOUNTS===
/dev/root / jffs2 ro 0 0
/dev/mtdblock5 /userconfig jffs2 rw 0 0
/dev/sda1 /mnt/usb1_1 vfat rw 0 0
===SEC:DF===
Filesystem 1K-blocks Used Available Use% Mounted on
/dev/root 16384 6896 9488 42% /
/dev/sda1 7366656 100000 7266656 2% /mnt/usb1_1
===SEC:WDIRS===
W:/userconfig
===SEC:BINS===
BIN:iptables
BIN:sendcmd
NONEMPTY:/userconfig/watchdog.sh
===SEC:IPT===
NAT:Chain PREROUTING (policy ACCEPT)
FWD:Chain FORWARD (policy ACCEPT)
===SEC:USB===
USB:/mnt/usb1_1:w=1:p=1
===SEC:PS===
 23962 root /var/docara_vault -port 9090
===SEC:RCS===
#!/bin/sh
[ -f /userconfig/watchdog.sh ] && /bin/sh /userconfig/watchdog.sh &
` + topologyProbeEnd

	np := parseTelnetProbeOutput("10.0.0.2", stdout, false)
	if np.EUID != 0 {
		t.Fatalf("expected EUID=0 from /proc/self/status fallback, got %d", np.EUID)
	}
	if np.BinaryTarget != "armv5" || np.KernelRelease != "4.1.25" {
		t.Fatalf("expected armv5 + kernel 4.1.25 from ELF/proc fallback, got target=%q kernel=%q uname=%q", np.BinaryTarget, np.KernelRelease, np.UnameMachine)
	}
	if np.Persistence.Tier != 2 || !np.Advice.CanBePortal || !np.Advice.CanBeVault || np.Advice.RecommendedRole != "vault_watchdog" {
		t.Fatalf("unexpected stripped-BusyBox WE F670L advice: tier=%d advice=%+v", np.Persistence.Tier, np.Advice)
	}
	if np.PortalRunning || !np.VaultRunning {
		t.Fatalf("expected PortalRunning=false VaultRunning=true, got portal=%v vault=%v", np.PortalRunning, np.VaultRunning)
	}
}

func TestTopology_ProbeStepLineLengthsAndZeroDevNull(t *testing.T) {
	steps := buildReadOnlyTelnetProbeSteps()
	if len(steps) < 15 {
		t.Fatalf("expected >=15 probe steps, got %d", len(steps))
	}
	for i, st := range steps {
		wire := formatStepWireLine(i, st)
		if len(wire) > 215 {
			t.Fatalf("step %d (%s) wire length %d > 215 bytes (risks BusyBox PTY truncation): %s", i, st.Section, len(wire), wire)
		}
		if strings.Contains(wire, "/dev/null") {
			t.Fatalf("step %d (%s) must NEVER reference /dev/null (breaks uid!=0 routers)", i, st.Section)
		}
		if strings.Contains(wire, "===SEC:"+st.Section+"===") || strings.Contains(wire, stepOKMarker(i)) {
			t.Fatalf("step %d (%s) must split sentinels against telnetd echo", i, st.Section)
		}
	}
}
