#!/bin/sh
# DOCARA-Lite — Single-Router USB Mode Launcher
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Usage: Place docara_portal + config.json in /mnt/usb1_1/apps/ and run: sh /mnt/usb1_1/apps/start_single.sh

USB_MNT=$(grep -E ' /mnt/usb.* vfat ' /proc/mounts | awk 'NR==1{print $2}')
if [ -z "$USB_MNT" ]; then
  echo "ERROR: No FAT32 USB flash drive found in /proc/mounts!"
  exit 1
fi

SRC_DIR="$USB_MNT/apps"
if [ ! -f "$SRC_DIR/docara_portal" ] || [ ! -f "$SRC_DIR/config.json" ]; then
  echo "ERROR: Place docara_portal and config.json inside $SRC_DIR first."
  exit 1
fi

mkdir -p /var/apps
# Copy binary to RAM (/var/apps) because FAT32 mounts with noexec on most ZTE routers
cp "$SRC_DIR/docara_portal" /var/apps/docara_portal
chmod +x /var/apps/docara_portal

# Stop previous instance if running
if [ -f /var/apps/docara.pid ]; then
  kill "$(cat /var/apps/docara.pid)" 2>/dev/null
  sleep 2
fi

/var/apps/docara_portal -config "$SRC_DIR/config.json" -daemon -log /var/apps/docara.log -pid /var/apps/docara.pid
echo "DOCARA-Lite started! Check log: cat /var/apps/docara.log"
