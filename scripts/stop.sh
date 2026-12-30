#!/bin/sh
# DOCARA-Lite — Clean Stop & Firewall Teardown Script
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Licensed under GNU GPLv3

LAN_IFACE="${1:-br0}"

ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|sh|ash)$/){skip=1;break}if($i~/(^|\/)docara_portal$/){hit=1;break}}if(!skip&&hit)print $1}' > /tmp/docara_pids.tmp
while read PID REST; do
  if [ -n "$PID" ]; then
    kill "$PID" > /tmp/docara_stop.err 2>&1
  fi
done < /tmp/docara_pids.tmp
sleep 3
ps | awk '{skip=0;hit=0;for(i=2;i<=NF;i++){if($i~/(^|\/)(awk|grep|egrep|fgrep|sed|vi|vim|cat|less|more|cp|mv|rm|chmod|ls|sh|ash)$/){skip=1;break}if($i~/(^|\/)docara_portal$/){hit=1;break}}if(!skip&&hit)print $1}' > /tmp/docara_pids.tmp
while read PID REST; do
  if [ -n "$PID" ]; then
    kill -9 "$PID" > /tmp/docara_stop.err 2>&1
  fi
done < /tmp/docara_pids.tmp
rm -f /tmp/docara_pids.tmp /var/apps/docara.pid /tmp/docara_boot.lock

del_ipt_all() {
  n=0
  while [ "$n" -lt 16 ]; do
    iptables "$@" > /tmp/docara_stop.err 2>&1 || break
    n=$((n + 1))
  done
}

del_ipt_all -D INPUT -i "$LAN_IFACE" -j DOCARA_IN
iptables -F DOCARA_IN > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_IN > /tmp/docara_stop.err 2>&1

del_ipt_all -t nat -D PREROUTING -i "$LAN_IFACE" -j DOCARA_NAT
iptables -t nat -F DOCARA_NAT > /tmp/docara_stop.err 2>&1
iptables -t nat -X DOCARA_NAT > /tmp/docara_stop.err 2>&1

del_ipt_all -D FORWARD -i "$LAN_IFACE" ! -o "$LAN_IFACE" -j DOCARA_FWD
del_ipt_all -D FORWARD -o "$LAN_IFACE" ! -i "$LAN_IFACE" -j DOCARA_FWD_DN
del_ipt_all -D FORWARD -i "$LAN_IFACE" ! -o "$LAN_IFACE" -j DOCARA_ACCT_UP
del_ipt_all -D FORWARD -o "$LAN_IFACE" ! -i "$LAN_IFACE" -j DOCARA_ACCT_DN

iptables -F DOCARA_FWD > /tmp/docara_stop.err 2>&1
iptables -F DOCARA_FWD_DN > /tmp/docara_stop.err 2>&1
iptables -F DOCARA_ACCT_UP > /tmp/docara_stop.err 2>&1
iptables -F DOCARA_ACCT_DN > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_FWD > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_FWD_DN > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_ACCT_UP > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_ACCT_DN > /tmp/docara_stop.err 2>&1

if command -v ip6tables > /tmp/docara_stop.err 2>&1; then
  n6=0
  while [ "$n6" -lt 8 ]; do
    ip6tables -D FORWARD -i "$LAN_IFACE" ! -o "$LAN_IFACE" -j DOCARA_FWD6 > /tmp/docara_stop.err 2>&1 || break
    n6=$((n6 + 1))
  done
  ip6tables -F DOCARA_FWD6 > /tmp/docara_stop.err 2>&1
  ip6tables -X DOCARA_FWD6 > /tmp/docara_stop.err 2>&1
fi

ifconfig "${LAN_IFACE}:1" down > /tmp/docara_stop.err 2>&1
sync
rm -f /tmp/docara_stop.err
echo "DOCARA-Lite stopped and iptables cleaned."
