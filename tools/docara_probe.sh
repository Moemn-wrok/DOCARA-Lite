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
echo "   DOCARA-Lite Router Compatibility Probe (v7.2-public) "
echo "========================================================"

# 1. Architecture & Recommended Go Build Target
ARCH=$(uname -m 2>"$NULL")
[ -z "$ARCH" ] && ARCH="unknown"
KVER=$(uname -rs 2>"$NULL")
GO_HINT="Check uname -m manually"
case "$ARCH" in
  armv5*|armv6*|arm) GO_HINT="GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=0" ;;
  armv7*)            GO_HINT="GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=0 (or GOARM=7)" ;;
  aarch64|arm64)     GO_HINT="GOOS=linux GOARCH=arm64 CGO_ENABLED=0" ;;
  mips)              GO_HINT="GOOS=linux GOARCH=mips GOMIPS=softfloat CGO_ENABLED=0 (check LE/BE)" ;;
  mipsel|mipsle)     GO_HINT="GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0" ;;
esac
echo "[1] Kernel / Arch : ${KVER:-unknown} | $ARCH"
echo "    Go Build Hint : $GO_HINT"

# 2. User Privilege (root vs restricted uid)
UID_STR=$(id 2>"$NULL")
[ -z "$UID_STR" ] && UID_STR="unknown"
IS_ROOT=0
echo "$UID_STR" | grep "uid=0(" >"$NULL" 2>&1 && IS_ROOT=1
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

# 4. Storage / USB Mounts
echo "[4] USB / Writable Storage:"
USB_FOUND=$(grep -E '/mnt/usb|/media|/tmp/mnt' /proc/mounts 2>"$NULL")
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

# 6. Helper Utilities
echo "[6] Helper Tools:"
for bin in curl wget sendcmd brctl iwconfig ip arp; do
  _p=$(find_bin "$bin")
  if [ -n "$_p" ]; then
    echo "    -> $bin : found ($_p)"
  fi
done

# 7. Hardware Offload Detection (ZTE FFE/NPU)
if [ -e /proc/zte/sys/ffe/ffeinfo ]; then
  echo "[7] ZTE FFE Offload: Detected (/proc/zte/sys/ffe/ffeinfo) - auto-handled by DOCARA-Lite"
fi

rm -f /tmp/docara_probe.null

echo "========================================================"
if [ "$IPT_OK" = "1" ] && [ "${MEM_TOT:-0}" -ge 64 ]; then
  echo "VERDICT: COMPATIBLE! This router can run DOCARA-Lite."
else
  echo "VERDICT: LIMITED / CHECK WARNINGS ABOVE before deploying."
fi
echo "========================================================"