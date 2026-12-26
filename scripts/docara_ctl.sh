#!/bin/sh
# DOCARA-Lite - Service Controller for Single-Router USB Mode (BusyBox 1.17+ Safe)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Usage: sh docara_ctl.sh {start|stop|restart|status}

PID_FILE="/var/apps/docara.pid"
LOG_FILE="/var/apps/docara.log"
BIN_RUN="/var/apps/docara_portal"
CFG_OPT="/opt/docara/config.json"
ERR_TMP="/tmp/docara_ctl.err"

detect_usb_apps() {
  USB_MNT=$(grep ' /mnt/usb' /proc/mounts 2>"$ERR_TMP" | grep ' vfat ' | sed -n '1p' | sed 's/^[^ ]* \([^ ]*\) .*/\1/')
  rm -f "$ERR_TMP"
  if [ -n "$USB_MNT" ]; then
    echo "$USB_MNT/apps"
  else
    echo "/mnt/usb1_1/apps"
  fi
}

resolve_cfg() {
  APP_DIR="$1"
  if [ -f "$APP_DIR/config.json" ]; then
    echo "$APP_DIR/config.json"
    return 0
  fi
  if [ -f "$CFG_OPT" ]; then
    echo "$CFG_OPT"
    return 0
  fi
  return 1
}

is_running() {
  if [ -f "$PID_FILE" ]; then
    PID=$(cat "$PID_FILE" 2>"$ERR_TMP")
    if [ -n "$PID" ] && kill -0 "$PID" >"$ERR_TMP" 2>&1; then
      rm -f "$ERR_TMP"
      return 0
    fi
  fi
  rm -f "$ERR_TMP"
  return 1
}

start_svc() {
  if is_running; then
    echo "DOCARA portal is already running (PID $(cat "$PID_FILE"))."
    return 0
  fi
  TRIES=0
  APP_DIR=$(detect_usb_apps)
  while [ "$TRIES" -lt 20 ]; do
    APP_DIR=$(detect_usb_apps)
    if [ -f "$APP_DIR/docara_portal" ] && [ -f "$APP_DIR/config.json" ]; then
      break
    fi
    sleep 1
    TRIES=$((TRIES + 1))
  done
  CFG_USE=$(resolve_cfg "$APP_DIR")
  if [ ! -f "$APP_DIR/docara_portal" ] || [ -z "$CFG_USE" ]; then
    echo "ERROR: Required portal binary or config.json missing in $APP_DIR."
    return 1
  fi
  mkdir -p /var/apps
  cp "$APP_DIR/docara_portal" "$BIN_RUN"
  chmod +x "$BIN_RUN"
  "$BIN_RUN" -config "$CFG_USE" -log "$LOG_FILE" -pid "$PID_FILE" -daemon
  echo "DOCARA portal started (config=$CFG_USE)."
  return 0
}

stop_svc() {
  APP_DIR=$(detect_usb_apps)
  if [ -f "$APP_DIR/stop.sh" ]; then
    sh "$APP_DIR/stop.sh"
  elif [ -f "$PID_FILE" ]; then
    PID=$(cat "$PID_FILE" 2>"$ERR_TMP")
    if [ -n "$PID" ]; then
      kill "$PID" >"$ERR_TMP" 2>&1
      sleep 2
      kill -9 "$PID" >"$ERR_TMP" 2>&1
    fi
    rm -f "$PID_FILE" "$ERR_TMP"
    echo "DOCARA portal stopped."
  else
    echo "DOCARA portal is not running."
  fi
}

case "$1" in
  start)   start_svc ;;
  stop)    stop_svc ;;
  restart) stop_svc; sleep 1; start_svc ;;
  status)
    if is_running; then
      echo "RUNNING (PID $(cat "$PID_FILE"))"
    else
      echo "STOPPED"
    fi
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status}"
    exit 1
    ;;
esac