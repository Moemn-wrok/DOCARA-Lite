package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStage3_AdaptiveMemoryProfileAndSHA256CLI(t *testing.T) {
	lim96 := resolveRuntimeMemoryProfile(96, "auto", 1024, 400)
	if lim96.Name != "compact-96m" || lim96.GoMemLimitMB != 24 || lim96.GCPercent != 15 || lim96.MaxTotalTunnels != 256 || lim96.EventLogMaxRAM != 150 {
		t.Fatalf("unexpected 96MB auto limits: %+v", lim96)
	}

	lim219 := resolveRuntimeMemoryProfile(219, "auto", 1024, 400)
	if lim219.Name != "standard" || lim219.GoMemLimitMB != 48 || lim219.GCPercent != 25 || lim219.MaxTotalTunnels != 1024 || lim219.EventLogMaxRAM != 400 {
		t.Fatalf("unexpected 219MB auto limits: %+v", lim219)
	}

	limForced := resolveRuntimeMemoryProfile(219, "compact-96m", 512, 300)
	if limForced.Name != "compact-96m" || limForced.MaxTotalTunnels != 256 || limForced.EventLogMaxRAM != 150 {
		t.Fatalf("unexpected forced compact limits: %+v", limForced)
	}

	tmp := filepath.Join(t.TempDir(), "sample.bin")
	payload := []byte("DOCARA-Lite v7.9.0 cryptographic migration test payload\n")
	if err := os.WriteFile(tmp, payload, 0600); err != nil {
		t.Fatalf("write tmp failed: %v", err)
	}
	wantRaw := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantRaw[:])
	gotHex, gotSz, err := computeFileSHA256(tmp)
	if err != nil || gotHex != wantHex || gotSz != int64(len(payload)) {
		t.Fatalf("computeFileSHA256 mismatch: got=(%s,%d,%v) want=(%s,%d)", gotHex, gotSz, err, wantHex, len(payload))
	}
	if code := runSHA256CLI([]string{tmp}); code != 0 {
		t.Fatalf("runSHA256CLI valid file returned %d, want 0", code)
	}
	if code := runSHA256CLI([]string{filepath.Join(t.TempDir(), "missing.bin")}); code == 0 {
		t.Fatal("runSHA256CLI missing file must return non-zero")
	}
}

func TestStage3_PreFlightGuardsAllModes(t *testing.T) {
	vfLocal := &NodeProfile{
		IP: "10.0.0.1", IsLocal: true, Reachable: true, RAMTotalMB: 219, EUID: 500,
		BinaryTarget: "armv5", MatchesHostBin: true, HasIPTNat: true, HasIPTFwd: true,
		USBWritable: true, USBMounts: []string{"/mnt/usb1_1"}, USBFreeKB: 14000 * 1024,
		Persistence: PersistenceStatus{Tier: 4},
		Advice:      NodeRoleAdvice{CanBePortal: true},
	}
	weRemote := &NodeProfile{
		IP: "10.0.0.2", IsLocal: false, Reachable: true, RAMTotalMB: 96, EUID: 0,
		BinaryTarget: "armv5", MatchesHostBin: true, HasIPTNat: true, HasIPTFwd: true,
		HasWget: true, HasCurl: true,
		USBWritable: true, USBMounts: []string{"/mnt/usb1_1"}, USBFreeKB: 7194 * 1024,
		Persistence: PersistenceStatus{Tier: 2},
		Advice:      NodeRoleAdvice{CanBePortal: true},
	}

	pWE := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "single-direct", ExecutionScope: "remote_migrate", TargetIP: "10.0.0.2", NewRouterIP: "10.0.0.2",
	}, vfLocal, weRemote, 8080, "http://10.0.0.2:9090")
	if !pWE.Allowed || pWE.ResolvedMemProfile != "compact-96m" || !pWE.StopTargetVault || pWE.TransferTool != "wget" || pWE.HealthzGateURL != "http://10.0.0.2:8080/healthz" {
		t.Fatalf("unexpected WE F670L remote migration plan: %+v", pWE)
	}

	vfNoUSB := *vfLocal
	vfNoUSB.USBWritable = false
	vfNoUSB.USBMounts = nil
	pNoUSB := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "single-direct", ExecutionScope: "local",
	}, &vfNoUSB, nil, 8080, "http://10.0.0.2:9090")
	if pNoUSB.Allowed {
		t.Fatalf("single-direct without writable USB MUST be blocked: %+v", pNoUSB)
	}

	pCollide := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "downstream-router", ExecutionScope: "local", NewRouterIP: "10.0.0.1", UpstreamWANIP: "10.0.0.254",
	}, vfLocal, nil, 8080, "http://10.0.0.2:9090")
	if pCollide.Allowed || len(pCollide.Blockers) == 0 {
		t.Fatalf("downstream-router with same /24 subnet MUST be blocked: %+v", pCollide)
	}

	pDownOK := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "downstream-router", ExecutionScope: "local", NewRouterIP: "10.0.0.1", UpstreamWANIP: "192.168.1.1",
	}, vfLocal, nil, 8080, "http://10.0.0.2:9090")
	if !pDownOK.Allowed || pDownOK.TargetMode != "downstream-router" {
		t.Fatalf("downstream-router with distinct subnets should be allowed: %+v", pDownOK)
	}

	arm64Node := *weRemote
	arm64Node.BinaryTarget = "arm64"
	arm64Node.MatchesHostBin = false
	pCross := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "single-direct", ExecutionScope: "remote_migrate", TargetIP: "10.0.0.5",
	}, vfLocal, &arm64Node, 8080, "")
	if pCross.Allowed {
		t.Fatalf("cross-arch remote migration MUST be blocked: %+v", pCross)
	}

	pDualBad := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "dual-router", ExecutionScope: "local", VaultURL: "http://8.8.8.8:9090",
	}, vfLocal, nil, 8080, "")
	if pDualBad.Allowed {
		t.Fatalf("dual-router with public Vault IP MUST be blocked: %+v", pDualBad)
	}
}

func TestStage3_LosslessConfigTransform(t *testing.T) {
	src := `{
  "router_ip": "10.0.0.1",
  "listen_port": 8080,
  "vault_url": "http://10.0.0.2:9090",
  "vault_token": "tok-keep-me",
  "state_dir": "/var/apps",
  "mikrotik_dir": "/mnt/usb1_1",
  "event_log_max_ram": 400,
  "telegram_token": "123:ABC",
  "bypass_macs": ["AA:BB:CC:DD:EE:FF"],
  "users": [{"username":"ahmed","password":"p1","quota_mb":50000}]
}`
	plan := TopologySwitchPlan{
		TargetMode:         "single-direct",
		NewRouterIP:        "10.0.0.2",
		TargetUSBMount:     "/mnt/usb1_1",
		ResolvedMemProfile: "compact-96m",
	}
	outBytes, err := buildTargetModeConfigJSON([]byte(src), plan)
	if err != nil {
		t.Fatalf("buildTargetModeConfigJSON failed: %v", err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(outBytes, &got); err != nil {
		t.Fatalf("invalid output json: %v", err)
	}
	if got["router_ip"] != "10.0.0.2" || got["vault_url"] != "" || got["state_dir"] != "/mnt/usb1_1/apps" || got["topology_mode"] != "single-direct" || got["memory_profile"] != "compact-96m" {
		t.Fatalf("transformed core fields wrong: %+v", got)
	}
	if int(got["event_log_max_ram"].(float64)) != 150 {
		t.Fatalf("expected event_log_max_ram clamped to 150 for compact-96m, got %v", got["event_log_max_ram"])
	}
	if got["telegram_token"] != "123:ABC" || got["vault_token"] != "tok-keep-me" || !strings.Contains(string(outBytes), `"ahmed"`) || !strings.Contains(string(outBytes), `"AA:BB:CC:DD:EE:FF"`) {
		t.Fatalf("lossless transform dropped user/secret data: %s", string(outBytes))
	}
}

func TestStage3_MigrationStepsWireLengthZeroDevNullAndSHAVerify(t *testing.T) {
	files := []string{"docara_portal", "config.json", "state_A.json", "state_B.json", "vouchers.json", "events_log.json", "docara_a.txt", "docara_b.txt"}
	stageURL := "http://192.168.100.100:8080/topo-stg/0123456789abcdef01234567"

	// Test BOTH noexec ZTE FAT32 (/mnt/usb1_1_1 + /var/apps + preStopVaultForVar) AND standard exec ext4 USB
	for _, tc := range []struct {
		name     string
		usb      string
		runDir   string
		noExec   bool
		preStopV bool
	}{
		{"ZTE_noexec_20MB_var", "/mnt/usb1_1_1", "/var/apps", true, true},
		{"OpenWrt_exec_ext4", "/mnt/usb1_1_part1", "/mnt/usb1_1_part1/apps", false, false},
	} {
		dlSteps, err := buildRemoteMigrationStageSteps(stageURL, tc.usb, tc.runDir, files, true, true, tc.noExec, tc.preStopV)
		if err != nil {
			t.Fatalf("%s buildRemoteMigrationStageSteps failed: %v", tc.name, err)
		}
		for i, st := range dlSteps {
			wire := formatStepWireLine(i, st)
			if len(wire) > 215 {
				t.Fatalf("%s stage step %d (%s) wire length %d > 215: %s", tc.name, i, st.Section, len(wire), wire)
			}
			if strings.Contains(wire, "/dev/null") {
				t.Fatalf("%s stage step %d (%s) must never use /dev/null", tc.name, i, st.Section)
			}
			if st.Section == "M_DL" && !strings.Contains(st.Cmd, "wget -q -O") {
				t.Fatalf("%s M_DL must use quiet wget (-q) to prevent PTY spam: %s", tc.name, st.Cmd)
			}
		}

		cutSteps, err := buildRemoteMigrationCutoverSteps(tc.usb, tc.runDir, true, tc.noExec)
		if err != nil {
			t.Fatalf("%s buildRemoteMigrationCutoverSteps failed: %v", tc.name, err)
		}
		hasWDStop := false
		for i, st := range cutSteps {
			wire := formatStepWireLine(i, st)
			if len(wire) > 215 {
				t.Fatalf("%s cutover step %d (%s) wire length %d > 215: %s", tc.name, i, st.Section, len(wire), wire)
			}
			if strings.Contains(wire, "/dev/null") {
				t.Fatalf("%s cutover step %d (%s) must never use /dev/null", tc.name, i, st.Section)
			}
			if st.Section == "C_STOP_WD" {
				hasWDStop = true
			}
		}
		if !hasWDStop {
			t.Fatalf("%s cutover missing C_STOP_WD before stopping docara_vault", tc.name)
		}
	}

	// Verify real ZTE WE F670L noexec + 20MB /var + watchdog.sh pre-flight planning
	weReal := &NodeProfile{
		IP: "10.0.0.2", IsLocal: false, Reachable: true, RAMTotalMB: 96, EUID: 0,
		BinaryTarget: "armv5", MatchesHostBin: true, HasIPTNat: true, HasIPTFwd: true,
		HasWget: true, HasCurl: true, VaultRunning: true, WatchdogRunning: true,
		USBWritable: true, USBNoExec: true, USBMounts: []string{"/mnt/usb1_1_1"}, USBFreeKB: 7194 * 1024,
		VarFreeKB: 11500, TmpFreeKB: 0,
		Persistence: PersistenceStatus{Tier: 2},
		Advice:      NodeRoleAdvice{CanBePortal: true},
	}
	pRealWE := evaluateTopologySwitchPreFlight(TopologySwitchRequest{
		TargetMode: "single-direct", ExecutionScope: "remote_migrate", TargetIP: "10.0.0.2",
	}, &NodeProfile{IP: "10.0.0.1", IsLocal: true, Reachable: true}, weReal, 8080, "http://10.0.0.2:9090")
	if !pRealWE.Allowed || !pRealWE.USBNoExec || pRealWE.ExecRunDir != "/var/apps" || !pRealWE.PreStopVaultForVar || pRealWE.TargetUSBMount != "/mnt/usb1_1_1" {
		t.Fatalf("unexpected real WE F670L noexec/20MB-var plan: %+v", pRealWE)
	}

	hPortal := strings.Repeat("a", 64)
	hCfg := strings.Repeat("b", 64)
	expected := map[string]string{"docara_portal": hPortal, "config.json": hCfg}
	sizes := map[string]int64{"docara_portal": 11400000, "config.json": 4096}

	rawGood := topologyProbeBegin + "\n===SEC:M_SHA===\n" +
		hPortal + "  /mnt/usb1_1/apps/.stg/docara_portal\n" +
		hCfg + "  /mnt/usb1_1/apps/.stg/config.json\n" + topologyProbeEnd
	obs := parseMigrationSHAResults(rawGood)
	checks, ok := verifyMigrationSHAMap(expected, sizes, obs)
	if !ok || len(checks) != 2 {
		t.Fatalf("expected 100%% SHA match, got ok=%v checks=%+v", ok, checks)
	}

	badCfg := "c" + hCfg[1:]
	rawBad := topologyProbeBegin + "\n===SEC:M_SHA===\n" +
		hPortal + "  /mnt/usb1_1/apps/.stg/docara_portal\n" +
		badCfg + "  /mnt/usb1_1/apps/.stg/config.json\n" + topologyProbeEnd
	obsBad := parseMigrationSHAResults(rawBad)
	_, okBad := verifyMigrationSHAMap(expected, sizes, obsBad)
	if okBad {
		t.Fatal("1-char SHA-256 mismatch MUST fail verification")
	}
}
