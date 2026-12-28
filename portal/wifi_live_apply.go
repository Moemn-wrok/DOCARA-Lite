package main

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

var vfWiFiApplyMu sync.Mutex

type wifiDBChange struct {
	Table string
	Row   int
	Key   string
	Val   string
}

// vfAffectedCards maps Vodafone H1601P V9 Wi-Fi DB changes to wlan_mgr card indices:
// Card 0 (DEV.WIFI.RD1 / 2.4GHz): WLANCfg/WLANPSK rows 0,1,2,3,8; WLANBase row 0.
// Card 1 (DEV.WIFI.RD2 / 5GHz):   WLANCfg/WLANPSK rows 4,5,6,7,9; WLANBase row 1.
// WLANSetting (e.g. DualBandSync): both cards 0 and 1.
func vfAffectedCards(changes []wifiDBChange) []int {
	var c0, c1 bool
	for _, ch := range changes {
		switch strings.ToLower(strings.TrimSpace(ch.Table)) {
		case "wlancfg", "wlanpsk":
			switch ch.Row {
			case 0, 1, 2, 3, 8:
				c0 = true
			case 4, 5, 6, 7, 9:
				c1 = true
			}
		case "wlanbase":
			if ch.Row == 0 {
				c0 = true
			} else if ch.Row == 1 {
				c1 = true
			}
		case "wlansetting":
			c0 = true
			c1 = true
		}
	}
	var cards []int
	if c0 {
		cards = append(cards, 0)
	}
	if c1 {
		cards = append(cards, 1)
	}
	return cards
}

func vfBatchDisabledRows(changes []wifiDBChange) map[int]bool {
	res := make(map[int]bool)
	for _, ch := range changes {
		if strings.EqualFold(ch.Table, "WLANCfg") && strings.EqualFold(ch.Key, "Enable") && strings.TrimSpace(ch.Val) == "0" {
			res[ch.Row] = true
		}
	}
	return res
}

func parseVFConfigPidIdle(out string) (idle bool, found bool) {
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "g_bConfigPidIdle") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		v := strings.TrimSpace(parts[1])
		if v == "1" {
			return true, true
		}
		if v == "0" {
			return false, true
		}
	}
	return false, false
}

func vfWaitConfigIdle(execFn func(string, ...string) (string, error), sleepFn func(time.Duration), maxChecks int) bool {
	if maxChecks < 1 {
		maxChecks = 1
	}
	for i := 0; i < maxChecks; i++ {
		out, err := execFn("sendcmd", "1", "wlan_mgr", "status")
		if err == nil {
			if idle, found := parseVFConfigPidIdle(out); found && idle {
				return true
			}
		}
		if i+1 < maxChecks {
			sleepFn(1 * time.Second)
		}
	}
	return false
}

func vfApplyCardsLive(cards []int, execFn func(string, ...string) (string, error), sleepFn func(time.Duration)) (applied []int, failed []int) {
	for _, card := range cards {
		if !vfWaitConfigIdle(execFn, sleepFn, 10) {
			failed = append(failed, card)
			continue
		}
		if _, err := execFn("sendcmd", "1", "wlan_mgr", "wlansetall", strconv.Itoa(card)); err != nil {
			failed = append(failed, card)
			continue
		}
		sleepFn(3 * time.Second)
		if vfWaitConfigIdle(execFn, sleepFn, 22) {
			applied = append(applied, card)
		} else {
			failed = append(failed, card)
		}
	}
	return applied, failed
}

func vfApplyBatchLiveLocal(changes []wifiDBChange, execFn func(string, ...string) (string, error)) (allOK bool, applied []int, failed []int) {
	cards := vfAffectedCards(changes)
	if len(cards) == 0 {
		return false, nil, nil
	}
	vfWiFiApplyMu.Lock()
	defer vfWiFiApplyMu.Unlock()
	applied, failed = vfApplyCardsLive(cards, execFn, time.Sleep)
	return len(applied) > 0 && len(failed) == 0, applied, failed
}
