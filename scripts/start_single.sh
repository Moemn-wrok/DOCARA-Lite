#!/bin/sh
# DOCARA-Lite - Single-Router USB Mode Launcher (BusyBox 1.17+ Safe)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)

NULL="/tmp/docara_null.tmp"
[ -w /dev/null ] && NULL="/dev/null"

SCRIPT_DIR="${0%/*}"
SRC_DIR=""
if [ -f "$SCRIPT_DIR/docara_portal" ] && [ -f "$SCRIPT_DIR/config.json" ]; then
  SRC_DIR="$SCRIPT_DIR"
else
  USB_MNT=$(grep -E ' /(mnt/usb|mnt/sd|media|tmp/mnt)' /proc/mounts 2>"$NULL" | sed -n '1p' | sed 's/^[^ ]* \([^ ]*\) .*/\1/')
  if [ -n "$USB_MNT" ]; then
    SRC_DIR="$USB_MNT/apps"
  fi
fi

if [ -z "$SRC_DIR" ] || [ ! -f "$SRC_DIR/docara_portal" ] || [ ! -f "$SRC_DIR/config.json" ]; then
  echo "ERROR: Could not find docara_portal and config.json (checked $SCRIPT_DIR and mounted USB drives)."
  exit 1
fi

mkdir -p /var/apps
cp "$SRC_DIR/docara_portal" /var/apps/docara_portal
chmod +x /var/apps/docara_portal

if [ -f /var/apps/docara.pid ]; then
  OLD_PID=$(awk 'NF{print $1; exit}' /var/apps/docara.pid 2>"$NULL")
  case "$OLD_PID" in
    ''|*[!0-9]*)
      ;;
    *)
      kill "$OLD_PID" >"$NULL" 2>&1
      WAIT_PID=0
      while [ "$WAIT_PID" -lt 5 ]; do
        kill -0 "$OLD_PID" >"$NULL" 2>&1 || break
        sleep 1
        WAIT_PID=$((WAIT_PID + 1))
      done
      ;;
  esac
fi

/var/apps/docara_portal -config "$SRC_DIR/config.json" -daemon -log /var/apps/docara.log -pid /var/apps/docara.pid
rm -f /tmp/docara_null.tmp
echo "DOCARA-Lite started! Check log: cat /var/apps/docara.log"