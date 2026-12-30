#!/bin/sh
# DOCARA-Lite - Universal Router Compatibility Probe (Read-Only, BusyBox 1.17+ Safe)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Licensed under GNU GPLv3

NULL="/tmp/docara_probe.null"
if [ -w /dev/null ]; then
  NULL="/dev/null"
fi

find_bin() {
  _oldifs="$IFS"
  IFS=:
  for _d in $PATH /bin /sbin /usr/bin /usr/sbin; do
    if [ -x "$_d/$1" ]; then
      IFS="$_oldifs"
      echo "$_d/$1"
      return 0
    fi
  done
  IFS="$_oldifs"
  return 1
}

echo "========================================================"
echo "   DOCARA-Lite Router Compatibility Probe (v7.6.0-public) "
echo "========================================================"

# 1. Architecture & Kernel (with /proc fallbacks for minimal BusyBox like F670L)
ARCH=""
KVER=""
if [ -n "$(find_bin uname)" ]; then
  ARCH=$(uname -m 2>"$NULL")
  KVER=$(uname -rs 2>"$NULL")
fi
if [ -z "$KVER" ] && [ -r /proc/version ]; then
  KVER=$(sed -n '1p' /proc/version 2>"$NULL" | sed 's/^\([^ ]* [^ ]* [^ ]*\).*/\1/')
fi
if [ -z "$ARCH" ] && [ -r /proc/cpuinfo ]; then
  if grep -qiE 'aarch64|armv8' /proc/cpuinfo 2>"$NULL"; then
    ARCH="aarch64"
  elif grep -qi 'armv7' /proc/cpuinfo 2>"$NULL"; then
    ARCH="armv7l"
  elif grep -qiE 'armv6|armv5|arm' /proc/cpuinfo 2>"$NULL"; then
    ARCH="armv5l"
  elif grep -qi 'mips' /proc/cpuinfo 2>"$NULL"; then
    ARCH="mips"
  fi
fi
[ -z "$ARCH" ] && ARCH="unknown"
[ -z "$KVER" ] && KVER="unknown"

GO_HINT="Check /proc/cpuinfo manually"
BIN_REC="Check /proc/cpuinfo"
case "$ARCH" in
  armv5*|armv6*|arm)
    GO_HINT="GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=0"
    BIN_REC="docara_portal_armv5 / docara_vault_armv5"
    ;;
  armv7*)
    if [ -r /proc/cpuinfo ] && grep -qi 'vfpv3' /proc/cpuinfo 2>"$NULL"; then
      GO_HINT="GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=0 (or GOARM=7 - VFPv3 FPU detected)"
      BIN_REC="docara_portal_armv5 / docara_vault_armv5 (or _armv7)"
    else
      GO_HINT="GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=0 (MUST use GOARM=5: no VFPv3 FPU)"
      BIN_REC="docara_portal_armv5 / docara_vault_armv5 ONLY (do NOT use _armv7: no VFPv3 FPU)"
    fi
    ;;
  aarch64|arm64)
    GO_HINT="GOOS=linux GOARCH=arm64 CGO_ENABLED=0"
    BIN_REC="docara_portal_arm64 / docara_vault_arm64"
    ;;
  mips)
    GO_HINT="GOOS=linux GOARCH=mips GOMIPS=softfloat CGO_ENABLED=0 (check LE/BE)"
    BIN_REC="docara_portal_mips (or _mipsle)"
    ;;
  mipsel|mipsle)
    GO_HINT="GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0"
    BIN_REC="docara_portal_mipsle / docara_vault_mipsle"
    ;;
esac
echo "[1] Kernel / Arch : $KVER | $ARCH"
echo "    Download File : $BIN_REC"
echo "    Go Build Hint : $GO_HINT"

# 2. User Privilege (with /proc/self/status fallback when 'id' is missing)
UID_STR=""
IS_ROOT=0
if [ -n "$(find_bin id)" ]; then
  UID_STR=$(id 2>"$NULL")
fi
if [ -n "$UID_STR" ]; then
  echo "$UID_STR" | grep "uid=0(" >"$NULL" 2>&1 && IS_ROOT=1
elif [ -r /proc/self/status ]; then
  _uid=$(grep '^Uid:' /proc/self/status 2>"$NULL" | sed 's/^Uid:[ 	]*//;s/[ 	].*//')
  if [ "$_uid" = "0" ]; then
    UID_STR="uid=0(root) [detected via /proc/self/status]"
    IS_ROOT=1
  elif [ -n "$_uid" ]; then
    UID_STR="uid=${_uid} [detected via /proc/self/status]"
  fi
fi
[ -z "$UID_STR" ] && UID_STR="unknown"
echo "[2] Privilege     : $UID_STR"
if [ "$IS_ROOT" = "1" ]; then
  echo "    -> FULL ROOT: Supports BOTH docara_portal AND docara_vault (DHCP/ARP/OTA)!"
else
  echo "    -> RESTRICTED UID: Suitable for docara_portal (pair with a root router for Vault/DHCP/OTA)."
fi

# 3. CPU & RAM (pure grep/sed, no awk required)
CORES=$(grep -c '^processor' /proc/cpuinfo 2>"$NULL")
[ -z "$CORES" ] || [ "$CORES" = "0" ] && CORES=1
MEM_TOT_KB=$(grep '^MemTotal:' /proc/meminfo 2>"$NULL" | sed 's/[^0-9]//g')
MEM_AV_KB=$(grep '^MemAvailable:' /proc/meminfo 2>"$NULL" | sed 's/[^0-9]//g')
if [ -z "$MEM_AV_KB" ]; then
  _mf=$(grep '^MemFree:' /proc/meminfo 2>"$NULL" | sed 's/[^0-9]//g')
  _mc=$(grep '^Cached:' /proc/meminfo 2>"$NULL" | sed 's/[^0-9]//g')
  MEM_AV_KB=$(( ${_mf:-0} + ${_mc:-0} ))
fi
MEM_TOT=$(( ${MEM_TOT_KB:-0} / 1024 ))
MEM_FREE=$(( ${MEM_AV_KB:-0} / 1024 ))
echo "[3] CPU / RAM     : ${CORES} core(s) | Total: ${MEM_TOT} MB | Free/Avail: ${MEM_FREE} MB"
if [ "${MEM_TOT:-0}" -lt 128 ] && [ -r /proc/sys/vm/overcommit_memory ]; then
  _oc=$(cat /proc/sys/vm/overcommit_memory 2>"$NULL")
  if [ "$_oc" = "0" ]; then
    echo "    -> Low-RAM Tip: overcommit_memory=0 (run 'echo 1 > /proc/sys/vm/overcommit_memory' if Go segfaults)"
  fi
fi

# 4. Storage / USB Mounts
echo "[4] USB / Writable Storage:"
USB_FOUND=$(grep -E '/mnt/usb|/mnt/sd|/media|/tmp/mnt' /proc/mounts 2>"$NULL")
if [ -n "$USB_FOUND" ]; then
  echo "$USB_FOUND" | while read -r _dev _mnt _fs _opts _rest; do
    echo "    -> $_dev on $_mnt ($_fs)"
  done
else
  echo "    -> No USB mounted yet (plug a FAT32 USB flash drive and re-run)."
fi
if [ -w /var ]; then echo "    -> /var is writable (RAM tmpfs ready)"; fi
if [ -w /userconfig ]; then echo "    -> /userconfig is writable (persistent config partition)"; fi

# 5. iptables & Required Modules
echo "[5] Firewall (iptables) Support:"
IPT_OK=0
IPT_BIN=$(find_bin iptables)
if [ -n "$IPT_BIN" ]; then
  if "$IPT_BIN" -L FORWARD -n >"$NULL" 2>&1; then
    echo "    -> iptables filter table : OK ($IPT_BIN)"
    IPT_OK=1
  else
    echo "    -> iptables filter table : FAILED (no permission or missing kernel module)"
  fi
  if "$IPT_BIN" -t nat -L PREROUTING -n >"$NULL" 2>&1; then
    echo "    -> iptables nat table    : OK (Captive Portal REDIRECT & SNI Proxy supported)"
  else
    echo "    -> iptables nat table    : MISSING"
    IPT_OK=0
  fi
else
  echo "    -> iptables binary NOT FOUND!"
fi

# 6. Helper Utilities (Multi-Vendor: ZXIC, Broadcom, MediaTek/EcoNet, Generic)
echo "[6] Helper Tools:"
for bin in curl wget sendcmd brctl iwconfig wlandiagcli wl ethswctl ip arp tc ip6tables fcctl fc archerctl; do
  _p=$(find_bin "$bin")
  if [ -n "$_p" ]; then
    echo "    -> $bin : found ($_p)"
  fi
done

# 7. Multi-Vendor Hardware Offload, WAN, QoS & Thermal Detection
echo "[7] Hardware Offload, WAN & QoS Modules:"
_off_any=0
if [ -e /proc/zte/sys/ffe/ffeinfo ]; then
  echo "    -> Offload : ZTE ZXIC FFE/NPU (/proc/zte/sys/ffe/ffeinfo) - auto-handled"
  _off_any=1
fi
if [ -n "$(find_bin fcctl)" ] || [ -n "$(find_bin fc)" ] || [ -e /proc/fcache ]; then
  echo "    -> Offload : Broadcom Flow Cache (fc/fcctl) - auto-handled"
  _off_any=1
fi
if [ -e /proc/tc3162/hwnat_off ] || [ -e /proc/hwnat/hwnat_enable ]; then
  echo "    -> Offload : MediaTek/EcoNet HWNAT - auto-handled"
  _off_any=1
fi
if [ -e /proc/fast_nat ] || [ -e /proc/sys/net/netfilter/nf_conntrack_fastnat ]; then
  echo "    -> Offload : FastNAT procfs - auto-handled"
  _off_any=1
fi
if [ "$_off_any" = "0" ]; then
  echo "    -> Offload : None detected (standard Linux stack)"
fi
if [ -r /proc/net/route ]; then
  _wan=""
  while read -r _if _dst _gw _flg _rc _use _met _msk _rest; do
    if [ "$_dst" = "00000000" ] && [ "$_msk" = "00000000" ] && [ "$_if" != "lo" ]; then
      _wan="$_if"
      break
    fi
  done < /proc/net/route
  [ -n "$_wan" ] && echo "    -> WAN Iface : $_wan (from /proc/net/route)"
fi
if [ -n "$IPT_BIN" ] && [ "$IPT_OK" = "1" ]; then
  "$IPT_BIN" -N DOCARA_P_TMP >"$NULL" 2>&1
  "$IPT_BIN" -A DOCARA_P_TMP -m mac --mac-source 00:11:22:33:44:55 -j RETURN >"$NULL" 2>&1 && echo "    -> xt_mac      : OK" || echo "    -> xt_mac      : MISSING (IP-only fallback)"
  "$IPT_BIN" -A DOCARA_P_TMP -p udp --dport 443 -j REJECT >"$NULL" 2>&1 && echo "    -> xt_REJECT   : OK" || echo "    -> xt_REJECT   : MISSING (DROP fallback)"
  if "$IPT_BIN" -A DOCARA_P_TMP -m hashlimit --hashlimit-above 125kb/sec --hashlimit-burst 64kb --hashlimit-mode srcip --hashlimit-name dp_t -j DROP >"$NULL" 2>&1; then
    echo "    -> xt_hashlimit: OK (byte-mode kb/sec)"
  elif "$IPT_BIN" -A DOCARA_P_TMP -m hashlimit --hashlimit-above 100/sec --hashlimit-burst 50 --hashlimit-mode srcip --hashlimit-name dp_t -j DROP >"$NULL" 2>&1; then
    echo "    -> xt_hashlimit: OK (packet-mode /sec)"
  else
    echo "    -> xt_hashlimit: MISSING"
  fi
  "$IPT_BIN" -F DOCARA_P_TMP >"$NULL" 2>&1
  "$IPT_BIN" -X DOCARA_P_TMP >"$NULL" 2>&1
fi
if [ -r /proc/tempsensor ]; then
  echo "    -> Thermal     : /proc/tempsensor"
elif [ -r /sys/class/thermal/thermal_zone0/temp ]; then
  echo "    -> Thermal     : /sys/class/thermal/thermal_zone0/temp"
fi

rm -f /tmp/docara_probe.null

echo "========================================================"
if [ "$IPT_OK" = "1" ] && [ "${MEM_TOT:-0}" -ge 64 ]; then
  echo "VERDICT: COMPATIBLE! This router can run DOCARA-Lite."
else
  echo "VERDICT: LIMITED / CHECK WARNINGS ABOVE before deploying."
fi
echo "========================================================"
