#!/bin/sh
# DOCARA-Lite - Single-Router Autoboot Script (RAM Trampoline + Auto fsck.fat Heal)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)

trap '' HUP

RAM_DIR="/var/apps"
TMP_OUT="/tmp/ab_null.tmp"

# Optional: Override br0 MAC ONLY if your ISP/gateway requires it or to fix dual-router MAC flapping
# (e.g., flip the locally-administered bit: 74:XX:XX:XX:XX:XX -> 76:XX:XX:XX:XX:XX). Leave empty by default.
OPTIONAL_BR0_MAC=""

if [ "$0" != "$RAM_DIR/autoboot_ram.sh" ]; then
  APP_DIR="${0%/*}"
  if [ ! -f "$APP_DIR/docara_portal" ]; then
    DET_MNT=$(grep ' /mnt/usb' /proc/mounts 2>"$TMP_OUT" | grep ' vfat ' | sed -n '1p' | sed 's/^[^ ]* \([^ ]*\) .*/\1/')
    APP_DIR="${DET_MNT:-/mnt/usb1_1}/apps"
  fi
  USB_MNT="${APP_DIR%/apps}"
  mkdir -p "$RAM_DIR"
  cp "$0" "$RAM_DIR/autoboot_ram.sh"
  chmod +x "$RAM_DIR/autoboot_ram.sh"
  cd "$RAM_DIR"
  exec sh "$RAM_DIR/autoboot_ram.sh" "$USB_MNT" "$APP_DIR"
fi

USB_MNT="${1:-/mnt/usb1_1}"
USB_APP="${2:-/mnt/usb1_1/apps}"
cd "$RAM_DIR"

if [ -n "$OPTIONAL_BR0_MAC" ]; then
  CUR_MAC=$(ifconfig br0 2>"$TMP_OUT" | grep -i 'HWaddr' | sed 's/.*HWaddr[ ]*\([^ ]*\).*/\1/')
  if ! echo "$CUR_MAC" | grep -qi "$OPTIONAL_BR0_MAC"; then
    ip link set dev br0 address "$OPTIONAL_BR0_MAC" >"$TMP_OUT" 2>&1
  fi
fi

if ps | grep docara_portal | grep -v grep >"$TMP_OUT" 2>&1; then
  rm -f "$TMP_OUT"
  echo "DOCARA Portal is already running."
  exit 0
fi

if [ -f /tmp/docara_boot.lock ]; then
  LP=$(cat /tmp/docara_boot.lock 2>"$TMP_OUT")
  if [ -n "$LP" ] && kill -0 "$LP" 2>"$TMP_OUT"; then
    rm -f "$TMP_OUT"
    exit 0
  fi
  rm -f /tmp/docara_boot.lock
fi
echo $$ > /tmp/docara_boot.lock

T=0
while [ "$T" -lt 30 ]; do
  [ -f "$USB_APP/docara_portal" ] && [ -f "$USB_APP/config.json" ] && break
  sleep 2
  T=$((T + 1))
done
if [ ! -f "$USB_APP/docara_portal" ] || [ ! -f "$USB_APP/config.json" ]; then
  rm -f /tmp/docara_boot.lock "$TMP_OUT"
  echo "ERROR: USB binary or config.json not found in $USB_APP"
  exit 1
fi

cp "$USB_APP/docara_portal" "$RAM_DIR/docara_portal"
chmod +x "$RAM_DIR/docara_portal"
if [ -f "$USB_APP/fsck.fat" ]; then
  cp "$USB_APP/fsck.fat" "$RAM_DIR/fsck.fat"
  chmod +x "$RAM_DIR/fsck.fat"
fi

NEED_HEAL=0
if grep " $USB_MNT " /proc/mounts | grep -E "[,(]ro[,)]" >"$TMP_OUT" 2>&1; then
  NEED_HEAL=1
else
  if ! (echo "ok" > "$USB_APP/.rw_probe" 2>"$TMP_OUT" && rm -f "$USB_APP/.rw_probe" 2>"$TMP_OUT"); then
    NEED_HEAL=1
  fi
fi

if [ "$NEED_HEAL" = "1" ] && [ -x "$RAM_DIR/fsck.fat" ]; then
  USB_DEV=$(grep " $USB_MNT " /proc/mounts 2>"$TMP_OUT" | sed -n '1p' | sed 's/ .*//')
  if [ -n "$USB_DEV" ]; then
    echo "USB is Read-Only/Dirty ($USB_DEV) - repairing with fsck.fat..."
    fuser -km "$USB_MNT" >"$TMP_OUT" 2>&1
    sleep 1
    if umount "$USB_MNT" >"$TMP_OUT" 2>&1; then
      "$RAM_DIR/fsck.fat" -a -w "$USB_DEV" >"$RAM_DIR/usb_heal.log" 2>&1
      mount -t vfat -o rw,nosuid,nodev,noexec,noatime,nodiratime,fmask=0111,dmask=0000,allow_utime=0022,codepage=936,iocharset=utf8,shortname=mixed,errors=remount-ro "$USB_DEV" "$USB_MNT" >"$TMP_OUT" 2>&1
      RC=$?
      if [ "$RC" -ne 0 ]; then
        mount -t vfat "$USB_DEV" "$USB_MNT" >"$TMP_OUT" 2>&1
        RC=$?
      fi
      echo "USB repair done. Remount exit: $RC"
    else
      echo "WARNING: umount $USB_MNT failed, skipping fsck."
    fi
  fi
fi

W=0
while [ "$W" -lt 45 ]; do
  if route -n | grep "^0\.0\.0\.0" >"$TMP_OUT" 2>&1; then
    sleep 2
    break
  fi
  sleep 2
  W=$((W + 1))
done

"$RAM_DIR/docara_portal" -config "$USB_APP/config.json" -daemon
rm -f /tmp/docara_boot.lock "$TMP_OUT"
echo "DOCARA Portal Started!"