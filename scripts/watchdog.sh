#!/bin/sh
# DOCARA-Lite - Dual-Router Auto-Boot Watchdog (Zero-Leak + Telegram-Ready)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Licensed under GNU GPLv3
#
# Place on Secondary Root Router (Vault) at: /userconfig/watchdog.sh
# Configure credentials in: /userconfig/docara.env (see configs/docara.env.example)

trap "" HUP

# Safe defaults (overridden by /userconfig/docara.env and /userconfig/vf_creds.env)
VF_IP="10.0.0.1"
VF_PORT="8080"
VF_USER="admin"
VF_PASS=""
VAULT_IP="10.0.0.2"
VAULT_PORT="9090"
VAULT_TOKEN=""
TFTP_PORT="0"
OPTIONAL_BR0_MAC=""
FSCK_BIN="/userconfig/fsck.fat"
LOG="/tmp/watchdog_vf.log"
OUTFILE="/tmp/vf_out.tmp"
WDCURL="/tmp/wdcurl"
MNT_OPTS="rw,nosuid,nodev,noexec,noatime,nodiratime,fmask=0111,dmask=0000,allow_utime=0022,codepage=936,iocharset=utf8,shortname=mixed,errors=remount-ro"

[ -r /userconfig/docara.env ] && . /userconfig/docara.env
[ -r /userconfig/vf_creds.env ] && . /userconfig/vf_creds.env

if [ ! -x "$WDCURL" ] && [ -x /bin/curl ]; then
  cp /bin/curl "$WDCURL" && chmod +x "$WDCURL"
fi

if [ ! -f /tmp/unlock.log ] && [ -x /userconfig/unlock.sh ]; then
  sh /userconfig/unlock.sh >/tmp/unlock.log 2>&1
fi

sh_squote() {
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

portal_http_ok() {
  BASE="$1"
  CODE=$("$WDCURL" -s -o /dev/null -w '%{http_code}' --connect-timeout 3 -m 5 "${BASE}/healthz" 2>/dev/null)
  if [ "$CODE" = "200" ]; then
    return 0
  fi
  if [ "$CODE" = "404" ] || [ "$CODE" = "302" ]; then
    "$WDCURL" -s --connect-timeout 3 -m 5 "${BASE}/" >/dev/null 2>&1
    return $?
  fi
  return 1
}

check_portal_up() {
  RETRY=0
  while [ "$RETRY" -lt 3 ]; do
    if portal_http_ok "http://${VF_IP}:${VF_PORT}"; then
      return 0
    fi
    RETRY=$((RETRY + 1))
    if [ "$RETRY" -lt 3 ]; then
      sleep 3
    fi
  done
  return 1
}

log() {
  LINES=$(awk 'END{print NR+0}' "$LOG" 2>/dev/null)
  if [ "${LINES:-0}" -ge 200 ]; then
    awk 'NR>100' "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG"
  fi
  echo "$(date): $1" >> "$LOG"
}

ensure_usb_and_vault() {
  grep -q usb_storage /proc/modules 2>/dev/null || insmod /kmodule/usb-storage.ko >/dev/null 2>&1

  USB_LINE=$(grep ' /mnt/usb.* vfat ' /proc/mounts | sed -n '1p')
  USB_DEV=$(echo "$USB_LINE" | awk '{print $1}')
  USB_MNT=$(echo "$USB_LINE" | awk '{print $2}')

  NEED_HEAL=0
  if [ -z "$USB_MNT" ]; then
    for cand in /dev/sda1 /dev/sdb1 /dev/sdc1; do
      if [ -b "$cand" ]; then
        USB_DEV="$cand"
        USB_MNT="/mnt/usb1_1_1"
        NEED_HEAL=1
        break
      fi
    done
  else
    if echo "$USB_LINE" | grep -qE '[,(]ro[,)]'; then
      NEED_HEAL=1
    elif ! (echo ok > "$USB_MNT/.wd_rw_probe" 2>/dev/null && rm -f "$USB_MNT/.wd_rw_probe" 2>/dev/null); then
      NEED_HEAL=1
    fi
  fi

  if [ "$NEED_HEAL" = "1" ] && [ -n "$USB_DEV" ] && [ -x "$FSCK_BIN" ]; then
    log "USB dirty/RO ($USB_DEV) - running fsck.fat..."
    fuser -km "$USB_MNT" >/dev/null 2>&1
    sleep 1
    umount "$USB_MNT" >/dev/null 2>&1
    "$FSCK_BIN" -a -w "$USB_DEV" >/tmp/usb_heal.log 2>&1
    mkdir -p "$USB_MNT"
    mount -t vfat -o "$MNT_OPTS" "$USB_DEV" "$USB_MNT" >/dev/null 2>&1
    RC_MNT=$?
    log "USB heal finished (remount rc=$RC_MNT)"
    if [ "$RC_MNT" -ne 0 ]; then
      log "USB remount failed (rc=$RC_MNT) - backing off 10s before retry"
      sleep 10
    elif ! (echo ok > "$USB_MNT/.wd_rw_probe" 2>/dev/null && rm -f "$USB_MNT/.wd_rw_probe" 2>/dev/null); then
      log "USB still not writable after heal - backing off 10s before retry"
      sleep 10
    fi
  fi

  if [ "$DOCARA_MODE" = "single_we" ]; then
    P_PID=$(ps | awk '!/awk/ && /docara_portal/{print $1}')
    if [ -z "$P_PID" ] && [ -n "$USB_MNT" ] && [ -f "$USB_MNT/apps/docara_portal" ] && [ -f "$USB_MNT/apps/config.json" ]; then
      mkdir -p /var/apps
      rm -f /var/docara_vault 2>/dev/null
      [ -w /proc/sys/vm/overcommit_memory ] && echo 1 > /proc/sys/vm/overcommit_memory 2>/dev/null
      cp -f "$USB_MNT/apps/docara_portal" /var/apps/docara_portal
      chmod 755 /var/apps/docara_portal
      /var/apps/docara_portal -config "$USB_MNT/apps/config.json" -log /var/apps/docara.log -pid /var/apps/docara.pid -daemon >/tmp/we_portal_boot.log 2>&1
      log "Started local single-router docara_portal on WE (DOCARA_MODE=single_we, USB=$USB_MNT)"
      sleep 3
    fi
    return 0
  fi

  P_CHK=$(ps | awk '!/awk/ && /docara_portal/{print $1}')
  [ -z "$P_CHK" ] && rm -f /var/apps/docara_portal /var/apps/.stg_bin 2>/dev/null
  VAULT_PID=$(ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|sh|ash|docara_ota_apply\.sh)$/){skip=1;break}if($i~/(^|\/)docara_vault$/){hit=1;break}}if(!skip&&hit)print $1}')
  if [ -z "$VAULT_PID" ]; then
    if [ -n "$USB_MNT" ] && [ -f "$USB_MNT/apps/docara_vault" ]; then
      cp "$USB_MNT/apps/docara_vault" /var/docara_vault
      chmod +x /var/docara_vault
      [ -w /proc/sys/vm/overcommit_memory ] && echo 1 > /proc/sys/vm/overcommit_memory 2>/dev/null
      if [ -n "$VAULT_TOKEN" ]; then
        VAULT_TOKEN="$VAULT_TOKEN" /var/docara_vault -http "$VAULT_PORT" -tftp "${TFTP_PORT:-0}" -fsck "$FSCK_BIN" </dev/null >/tmp/vault.log 2>&1 &
      else
        /var/docara_vault -http "$VAULT_PORT" -tftp "${TFTP_PORT:-0}" -fsck "$FSCK_BIN" </dev/null >/tmp/vault.log 2>&1 &
      fi
      log "Started docara_vault from RAM (USB=$USB_MNT)"
      sleep 2
    fi
  fi
}

echo "=== $(date) DOCARA-Lite Watchdog v7.6.0-public started (PID $$) ===" > "$LOG"
LAST_STATE=""
WAIT_CNT=0

while true; do
  DOCARA_MODE="dual"
  [ -r /userconfig/docara.env ] && . /userconfig/docara.env
  [ -r /userconfig/vf_creds.env ] && . /userconfig/vf_creds.env
  [ -r /userconfig/docara_mode.env ] && . /userconfig/docara_mode.env
  if [ -f "$LOG" ]; then
    LOG_BYTES=$(wc -c < "$LOG" 2>/dev/null | awk '{print $1+0}')
    if [ "${LOG_BYTES:-0}" -gt 102400 ]; then
      awk '{a[NR%100]=$0} END{s=NR-99; if(s<1)s=1; for(i=s;i<=NR;i++) print a[i%100]}' "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG"
    fi
  fi
  ensure_usb_and_vault

  if [ "$DOCARA_MODE" = "single_we" ]; then
    if [ "$LAST_STATE" != "SINGLE_WE" ]; then
      log "Running in single_we mode (Vault & Vodafone boot paused by /userconfig/docara_mode.env)"
      LAST_STATE="SINGLE_WE"
    fi
    sleep 15
    continue
  fi

  if [ -z "$VF_PASS" ]; then
    if [ "$LAST_STATE" != "NOCREDS" ]; then
      log "ERROR: VF_PASS is empty! Configure /userconfig/docara.env first."
      LAST_STATE="NOCREDS"
    fi
    sleep 10
    continue
  fi

  if check_portal_up; then
    if [ "$LAST_STATE" != "UP" ]; then
      log "Portal is UP on ${VF_IP}:${VF_PORT}"
      LAST_STATE="UP"
    fi
    WAIT_CNT=0
    sleep 15
    continue
  fi

  if ! ping -c 1 -W 1 "$VF_IP" >/dev/null 2>&1 && ! ping -c 1 -T 1 "$VF_IP" >/dev/null 2>&1; then
    if [ "$LAST_STATE" != "DOWN" ]; then
      log "Primary router $VF_IP unreachable"
      LAST_STATE="DOWN"
    fi
    WAIT_CNT=0
    sleep 2
    continue
  fi

  if [ -n "$VAULT_TOKEN" ]; then
    "$WDCURL" -H "X-Vault-Token: $VAULT_TOKEN" --connect-timeout 2 -m 3 "http://127.0.0.1:${VAULT_PORT}/health" >/dev/null 2>&1
  else
    "$WDCURL" --connect-timeout 2 -m 3 "http://127.0.0.1:${VAULT_PORT}/health" >/dev/null 2>&1
  fi
  if [ $? -ne 0 ]; then
    if [ "$LAST_STATE" != "NOVAULT" ]; then
      log "Waiting for local USB & docara_vault..."
      LAST_STATE="NOVAULT"
    fi
    sleep 2
    continue
  fi

  FORCE_BOOT=0
  if [ "$WAIT_CNT" -ge 12 ]; then
    FORCE_BOOT=1
  fi

  : > "$OUTFILE"
  (
    sleep 2
    printf '%s\r\n' "$VF_USER"
    sleep 1
    printf '%s\r\n' "$VF_PASS"
    sleep 2
    printf "cat << 'WDEOF' > /tmp/wd_boot.sh\r\n"
    printf 'N=/tmp/ab_null.tmp\r\n'
    printf 'FORCE_BOOT=%s\r\n' "$FORCE_BOOT"
    ESC_OPT_MAC=$(sh_squote "$OPTIONAL_BR0_MAC")
    ESC_VF_PORT=$(sh_squote "$VF_PORT")
    printf "OPT_MAC='%s'\r\n" "$ESC_OPT_MAC"
    printf "VF_PORT='%s'\r\n" "$ESC_VF_PORT"
    printf 'local_ok() {\r\n'
    printf '  C=$(curl -s -o $N -w "%%{http_code}" --connect-timeout 3 -m 5 "http://127.0.0.1:${VF_PORT}/healthz" 2>$N)\r\n'
    printf '  [ "$C" = "200" ] && return 0\r\n'
    printf '  if [ "$C" = "404" ] || [ "$C" = "302" ]; then\r\n'
    printf '    curl -s --connect-timeout 3 -m 5 -o $N "http://127.0.0.1:${VF_PORT}/" 2>$N\r\n'
    printf '    return $?\r\n'
    printf '  fi\r\n'
    printf '  return 1\r\n'
    printf '}\r\n'
    printf '%s\r\n' "portal_pids() {"
    printf '%s\r\n' "  ps 2>\$N | awk '"
    printf '%s\r\n' "    { skip=0; hit=0"
    printf '%s\r\n' "      for (i=2; i<=NF; i++) {"
    printf '%s\r\n' "        if (\$i ~ /(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat)\$/) { skip=1; break }"
    printf '%s\r\n' "        if (\$i ~ /(^|\/)(less|more|cp|mv|rm|chmod|ls|sh|ash)\$/) { skip=1; break }"
    printf '%s\r\n' "        if (\$i ~ /(^|\/)docara_portal\$/) { hit=1; break }"
    printf '%s\r\n' "      }"
    printf '%s\r\n' "      if (!skip && hit) print \$1"
    printf '%s\r\n' "    }'"
    printf '%s\r\n' "}"
    printf '%s\r\n' 'PIDS=$(portal_pids)'
    printf 'if [ -n "$PIDS" ]; then\r\n'
    printf '  if local_ok; then\r\n'
    printf '    echo ALREADY_""UP\r\n'
    printf '    exit 0\r\n'
    printf '  fi\r\n'
    printf '  sleep 2\r\n'
    printf '  if local_ok; then\r\n'
    printf '    echo ALREADY_""UP\r\n'
    printf '    exit 0\r\n'
    printf '  fi\r\n'
    printf '  for p in $PIDS; do kill "$p" >$N 2>&1; done\r\n'
    printf '  w=0\r\n'
    printf '  while [ $w -lt 3 ]; do\r\n'
    printf '    sleep 1\r\n'
    printf '%s\r\n' '    ALIVE=$(portal_pids)'
    printf '    [ -z "$ALIVE" ] && break\r\n'
    printf '    w=$((w+1))\r\n'
    printf '  done\r\n'
    printf '%s\r\n' '  for p in $(portal_pids); do kill -9 "$p" >$N 2>&1; done'
    printf 'fi\r\n'
    printf 'if ! iptables -L FORWARD -nv 2>$N | grep "DROP.*br0.*!br0" >$N 2>&1; then\r\n'
    printf '  iptables -I FORWARD 1 -i br0 ! -o br0 -j DROP >$N 2>&1\r\n'
    printf 'fi\r\n'
    printf '[ -f /tmp/wd_fs.pid ] && kill $(cat /tmp/wd_fs.pid) >$N 2>&1\r\n'
    printf '(sleep 90; iptables -D FORWARD -i br0 ! -o br0 -j DROP >$N 2>&1) </dev/null >$N 2>&1 &\r\n'
    printf 'echo $! > /tmp/wd_fs.pid\r\n'
    printf 'if [ -n "$OPT_MAC" ]; then\r\n'
    printf '  if ! ifconfig br0 | grep -i "$OPT_MAC" >$N 2>&1; then\r\n'
    printf '    ip link set dev br0 address "$OPT_MAC" >$N 2>&1\r\n'
    printf '    echo MAC_""FIXED\r\n'
    printf '    exit 0\r\n'
    printf '  fi\r\n'
    printf 'fi\r\n'
    printf 'if [ "$FORCE_BOOT" != "1" ]; then\r\n'
    printf '  if ! route -n 2>$N | grep "^0.0.0.0" >$N 2>&1; then\r\n'
    printf '    echo WAIT_""TG\r\n'
    printf '    exit 0\r\n'
    printf '  fi\r\n'
    printf '  if ! curl -k -s --connect-timeout 2 -m 4 -o $N https://api.telegram.org >$N 2>&1 && ! curl -s --connect-timeout 2 -m 4 -o $N http://api.telegram.org >$N 2>&1; then\r\n'
    printf '    echo WAIT_""TG\r\n'
    printf '    exit 0\r\n'
    printf '  fi\r\n'
    printf 'fi\r\n'
    printf 'mkdir -p /var/apps\r\n'
    printf 'rm -f /var/apps/docara_portal.new /var/apps/config.json.new\r\n'
    if [ -n "$VAULT_TOKEN" ]; then
      ESC_VT=$(sh_squote "$VAULT_TOKEN")
      printf "VAULT_TOKEN='%s'\r\n" "$ESC_VT"
      printf 'if curl -fsS -H "X-Vault-Token: $VAULT_TOKEN" --connect-timeout 3 -m 25 -o /var/apps/docara_portal.new "http://%s:%s/file?name=docara_portal" && curl -fsS -H "X-Vault-Token: $VAULT_TOKEN" --connect-timeout 3 -m 10 -o /var/apps/config.json.new "http://%s:%s/file?name=config.json" && chmod +x /var/apps/docara_portal.new; then\r\n' "$VAULT_IP" "$VAULT_PORT" "$VAULT_IP" "$VAULT_PORT"
    else
      printf 'if curl -fsS --connect-timeout 3 -m 25 -o /var/apps/docara_portal.new "http://%s:%s/file?name=docara_portal" && curl -fsS --connect-timeout 3 -m 10 -o /var/apps/config.json.new "http://%s:%s/file?name=config.json" && chmod +x /var/apps/docara_portal.new; then\r\n' "$VAULT_IP" "$VAULT_PORT" "$VAULT_IP" "$VAULT_PORT"
    fi
    printf '  mv -f /var/apps/docara_portal.new /var/apps/docara_portal && mv -f /var/apps/config.json.new /var/apps/config.json\r\n'
    printf 'else\r\n'
    printf '  rm -f /var/apps/docara_portal.new /var/apps/config.json.new\r\n'
    printf 'fi\r\n'
    printf 'unset VAULT_TOKEN\r\n'
    printf 'if [ -x /var/apps/docara_portal ] && [ -f /var/apps/config.json ]; then\r\n'
    printf '  /var/apps/docara_portal -config /var/apps/config.json -vault http://%s:%s -daemon >/tmp/ab.log 2>&1\r\n' "$VAULT_IP" "$VAULT_PORT"
    printf '  i=0\r\n'
    printf '  while [ $i -lt 25 ]; do\r\n'
    printf '    if iptables -L FORWARD -n 2>$N | grep DOCARA_FWD >$N 2>&1 && local_ok; then break; fi\r\n'
    printf '    sleep 1\r\n'
    printf '    i=$((i+1))\r\n'
    printf '  done\r\n'
    printf '  [ -f /tmp/wd_fs.pid ] && kill $(cat /tmp/wd_fs.pid) >$N 2>&1 && rm -f /tmp/wd_fs.pid\r\n'
    printf '  while iptables -D FORWARD -i br0 ! -o br0 -j DROP >$N 2>&1; do :; done\r\n'
    printf '  echo TRIG_""OK\r\n'
    printf 'else\r\n'
    printf '  echo TRIG_""FAIL\r\n'
    printf 'fi\r\n'
    printf 'WDEOF\r\n'
    sleep 1
    printf 'sh /tmp/wd_boot.sh </dev/null; rm -f /tmp/wd_boot.sh; exit\r\n'
    k=0
    while [ $k -lt 65 ]; do
      sleep 1
      printf '\r\n' 2>/dev/null || break
      k=$((k+1))
    done
  ) | "$WDCURL" --connect-timeout 3 -m 75 "telnet://${VF_IP}:23" >"$OUTFILE" 2>&1
  RC=$?

  CLEAN=$(awk '{gsub(/[^ -~]/, ""); print}' "$OUTFILE" 2>/dev/null)
  if echo "$CLEAN" | grep -q "ALREADY_UP"; then
    if [ "$LAST_STATE" != "UP" ]; then
      log "Portal already running & healthy on $VF_IP (skipped relaunch)"
      LAST_STATE="UP"
    fi
    WAIT_CNT=0
    sleep 10
    continue
  elif echo "$CLEAN" | grep -q "MAC_FIXED"; then
    if [ "$LAST_STATE" != "MACFIX" ]; then
      log "Locked FORWARD & fixed br0 MAC on $VF_IP - refreshing ARP..."
      LAST_STATE="MACFIX"
    fi
    ip neigh del "$VF_IP" dev br0 >/dev/null 2>&1
    arp -d "$VF_IP" >/dev/null 2>&1
    sleep 1
    continue
  elif echo "$CLEAN" | grep -q "WAIT_TG"; then
    WAIT_CNT=$((WAIT_CNT + 1))
    if [ "$LAST_STATE" != "WAIT_TG" ]; then
      log "FORWARD LOCKED - waiting for WAN & Telegram before booting portal..."
      LAST_STATE="WAIT_TG"
    fi
    sleep 2
    continue
  elif echo "$CLEAN" | grep -q "TRIG_OK"; then
    if [ "$FORCE_BOOT" = "1" ]; then
      log "Booted DOCARA-Lite on $VF_IP (offline Vault-only fallback)"
    else
      log "Booted DOCARA-Lite on $VF_IP (Zero-Leak + Telegram-Ready)"
    fi
    WAIT_CNT=0
    LAST_STATE="TRIGGERED"
    sleep 10
    continue
  else
    if [ "$LAST_STATE" != "FAIL_$RC" ]; then
      log "Telnet boot attempt failed on $VF_IP (rc=$RC)"
      LAST_STATE="FAIL_$RC"
    fi
    ip neigh del "$VF_IP" dev br0 >/dev/null 2>&1
    arp -d "$VF_IP" >/dev/null 2>&1
  fi

  sleep 2
done
