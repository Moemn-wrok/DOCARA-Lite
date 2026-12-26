#!/bin/sh
# DOCARA-Lite — Clean Stop & Firewall Teardown Script
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Licensed under GNU GPLv3

LAN_IFACE="${1:-br0}"

ps | grep docara_portal | grep -v grep > /tmp/docara_pids.tmp
while read PID REST; do
  if [ -n "$PID" ]; then
    kill "$PID" > /tmp/docara_stop.err 2>&1
  fi
done < /tmp/docara_pids.tmp
sleep 3
ps | grep docara_portal | grep -v grep > /tmp/docara_pids.tmp
while read PID REST; do
  if [ -n "$PID" ]; then
    kill -9 "$PID" > /tmp/docara_stop.err 2>&1
  fi
done < /tmp/docara_pids.tmp
rm -f /tmp/docara_pids.tmp /var/apps/docara.pid /tmp/docara_boot.lock

iptables -D INPUT -i "$LAN_IFACE" -j DOCARA_IN > /tmp/docara_stop.err 2>&1
iptables -F DOCARA_IN > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_IN > /tmp/docara_stop.err 2>&1

iptables -t nat -D PREROUTING -i "$LAN_IFACE" -j DOCARA_NAT > /tmp/docara_stop.err 2>&1
iptables -t nat -F DOCARA_NAT > /tmp/docara_stop.err 2>&1
iptables -t nat -X DOCARA_NAT > /tmp/docara_stop.err 2>&1

iptables -t mangle -D PREROUTING -i "$LAN_IFACE" -j DOCARA_QOS_UP > /tmp/docara_stop.err 2>&1
iptables -t mangle -F DOCARA_QOS_UP > /tmp/docara_stop.err 2>&1
iptables -t mangle -X DOCARA_QOS_UP > /tmp/docara_stop.err 2>&1
iptables -t mangle -D POSTROUTING -o "$LAN_IFACE" -j DOCARA_QOS_DN > /tmp/docara_stop.err 2>&1
iptables -t mangle -F DOCARA_QOS_DN > /tmp/docara_stop.err 2>&1
iptables -t mangle -X DOCARA_QOS_DN > /tmp/docara_stop.err 2>&1

iptables -D FORWARD -i "$LAN_IFACE" ! -o "$LAN_IFACE" -j DOCARA_FWD > /tmp/docara_stop.err 2>&1
iptables -D FORWARD -o "$LAN_IFACE" ! -i "$LAN_IFACE" -j DOCARA_FWD_DN > /tmp/docara_stop.err 2>&1
iptables -D FORWARD -i "$LAN_IFACE" ! -o "$LAN_IFACE" -j DOCARA_ACCT_UP > /tmp/docara_stop.err 2>&1
iptables -D FORWARD -o "$LAN_IFACE" ! -i "$LAN_IFACE" -j DOCARA_ACCT_DN > /tmp/docara_stop.err 2>&1

iptables -F DOCARA_FWD > /tmp/docara_stop.err 2>&1
iptables -F DOCARA_FWD_DN > /tmp/docara_stop.err 2>&1
iptables -F DOCARA_ACCT_UP > /tmp/docara_stop.err 2>&1
iptables -F DOCARA_ACCT_DN > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_FWD > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_FWD_DN > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_ACCT_UP > /tmp/docara_stop.err 2>&1
iptables -X DOCARA_ACCT_DN > /tmp/docara_stop.err 2>&1

tc qdisc del dev "$LAN_IFACE" root > /tmp/docara_stop.err 2>&1
ifconfig "${LAN_IFACE}:1" down > /tmp/docara_stop.err 2>&1
sync
rm -f /tmp/docara_stop.err
echo "DOCARA-Lite stopped and iptables cleaned."
