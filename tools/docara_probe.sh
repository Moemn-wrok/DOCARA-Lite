#!/bin/sh
# DOCARA-Lite — Universal Router Compatibility Probe (Read-Only, 100% Safe)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Licensed under GNU GPLv3

echo "========================================================"
echo "   DOCARA-Lite Router Compatibility Probe (v7.2-public) "
echo "========================================================"

# 1. Architecture & Recommended Go Build Target
ARCH=$(uname -m 2>/dev/null || echo "unknown")
ENDIAN="unknown"
if [ -r /proc/cpuinfo ]; then
  if grep -qiE 'little|armv|aarch64' /proc/cpuinfo; then ENDIAN="LE"; fi
fi
GO_HINT="Check uname -m manually"
case "$ARCH" in
  armv5*|armv6*|arm) GO_HINT="GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=0" ;;
  armv7*)            GO_HINT="GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=0  (or GOARM=7)" ;;
  aarch64|arm64)     GO_HINT="GOOS=linux GOARCH=arm64 CGO_ENABLED=0" ;;
  mips)              GO_HINT="GOOS=linux GOARCH=mips GOMIPS=softfloat CGO_ENABLED=0 (check LE/BE!)" ;;
  mipsel|mipsle)     GO_HINT="GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0" ;;
esac
echo "[1] Kernel / Arch : $(uname -rs 2>/dev/null) | $ARCH"
echo "    Go Build Hint : $GO_HINT"

# 2. User Privilege (root vs restricted uid)
UID_STR=$(id 2>/dev/null || echo "unknown")
IS_ROOT=0
echo "$UID_STR" | grep -q "uid=0(" && IS_ROOT=1
echo "[2] Privilege     : $UID_STR"
if [ "$IS_ROOT" = "1" ]; then
  echo "    -> FULL ROOT: Supports BOTH docara_portal AND docara_vault (DHCP/ARP/OTA)!"
else
  echo "    -> RESTRICTED UID: Suitable for docara_portal (pair with a root router for Vault/DHCP/OTA)."
fi

# 3. CPU & RAM
CORES=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)
MEM_TOT=$(awk '/MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null)
MEM_FREE=$(awk '/MemAvailable:/{a=$2} /MemFree:/{f=$2} /Cached:/{c=$2} END{v=(a>0?a:(f+c)); printf "%d", v/1024}' /proc/meminfo 2>/dev/null)
echo "[3] CPU / RAM     : ${CORES} core(s) | Total: ${MEM_TOT:-?} MB | Free/Avail: ${MEM_FREE:-?} MB"

# 4. Storage / USB Mounts
echo "[4] USB / Writable Storage:"
USB_FOUND=$(grep -E '/mnt/usb|/media|/tmp/mnt' /proc/mounts 2>/dev/null)
if [ -n "$USB_FOUND" ]; then
  echo "$USB_FOUND" | awk '{print "    -> " $1 " on " $2 " (" $3 ", " $4 ")"}'
else
  echo "    -> No USB mounted yet (plug a FAT32 USB flash drive and re-run)."
fi
if [ -w /var ]; then echo "    -> /var is writable (RAM tmpfs ready)"; fi
if [ -w /userconfig ]; then echo "    -> /userconfig is writable (persistent config partition)"; fi

# 5. iptables & Required Modules
echo "[5] Firewall (iptables) Support:"
IPT_OK=0
if command -v iptables >/dev/null 2>&1; then
  if iptables -L FORWARD -n >/dev/null 2>&1; then
    echo "    -> iptables filter table : OK"
    IPT_OK=1
  else
    echo "    -> iptables filter table : FAILED (no permission or missing kernel module)"
  fi
  if iptables -t nat -L PREROUTING -n >/dev/null 2>&1; then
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
  if command -v "$bin" >/dev/null 2>&1; then
    echo "    -> $bin : found ($(command -v "$bin"))"
  fi
done

# 7. Hardware Offload Detection (ZTE FFE/NPU)
if [ -e /proc/zte/sys/ffe/ffeinfo ]; then
  echo "[7] ZTE FFE Offload: Detected (/proc/zte/sys/ffe/ffeinfo) — auto-handled by DOCARA-Lite"
fi

echo "========================================================"
if [ "$IPT_OK" = "1" ] && [ "${MEM_TOT:-0}" -ge 64 ]; then
  echo "VERDICT: COMPATIBLE! This router can run DOCARA-Lite."
else
  echo "VERDICT: LIMITED / CHECK WARNINGS ABOVE before deploying."
fi
echo "========================================================"
