package autospread

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func silentTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writeTestArtifact(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-agent.bin")
	if err := os.WriteFile(p, data, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

var childStartRE = regexp.MustCompile(`nohup '([^']+)' -autospread-config '([^']+)'`)

// assertChildInvocation simulates the child process launch by extracting the
// executable/config arguments from the remote start command, reading the
// uploaded config file, and verifying that it is valid, enabled config for the
// same propagation settings.
func assertChildInvocation(t *testing.T, uploads map[string][]byte, cmd string, wantConfig []byte) {
	t.Helper()
	m := childStartRE.FindStringSubmatch(cmd)
	if len(m) != 3 {
		t.Fatalf("start_cmd does not launch child with -autospread-config: %q", cmd)
	}
	execPath, configPath := m[1], m[2]
	if _, ok := uploads[execPath]; !ok {
		t.Fatalf("child executable %q was not uploaded: %v", execPath, uploads)
	}
	if configPath != execPath+RemoteConfigSuffix {
		t.Fatalf("child config path=%q, want %q", configPath, execPath+RemoteConfigSuffix)
	}
	got, ok := uploads[configPath]
	if !ok {
		t.Fatalf("child config %q was not uploaded: %v", configPath, uploads)
	}
	if !bytes.Equal(got, wantConfig) {
		t.Fatalf("uploaded child config differs from selected local config")
	}
	var child Config
	if err := json.Unmarshal(got, &child); err != nil {
		t.Fatalf("uploaded child config is not valid JSON: %v", err)
	}
	if !child.Enabled || len(child.AllowedCIDRs) == 0 || child.RemotePath == "" || child.StartCmd == "" {
		t.Fatalf("uploaded child config missing recursive settings: enabled=%v cidrs=%v remote=%q", child.Enabled, child.AllowedCIDRs, child.RemotePath)
	}
	if child.CredentialMode == "explicit" && len(child.Credentials) == 0 {
		t.Fatal("uploaded child config lost explicit credentials")
	}
}

func testRunnerConfig(artifactPath string, ports []int, protocols []string) Config {
	return Config{
		Enabled:             true,
		AllowedCIDRs:        []string{"127.0.0.1/32"},
		Ports:               ports,
		Protocols:           protocols,
		IntervalSec:         0.05,
		IntervalJitterPct:   intPtr(0),
		ScanTimeoutMS:       400,
		StartTimeoutMS:      1500,
		TargetTimeoutSec:    3,
		MaxConcurrency:      1,
		MaxTargetsPerRound:  10,
		RetryCooldownSec:    0.05,
		MaxRetryCooldownSec: 0.2,
		CredentialMode:      "explicit",
		Credentials:         []ExplicitCredential{{Username: "labuser", Password: "labpass"}},
		Artifact:            ArtifactSpec{Default: artifactPath},
		RemotePath:          "/tmp/.a",
		StartCmd:            DefaultStartCmd,
	}
}

func newFastTestRunner(t *testing.T, cfg Config, opts Options) *Runner {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = silentTestLogger()
	}
	r, err := NewRunner(cfg, opts)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	// Tests focus on autospread orchestration; one credential attempt keeps
	// failure/cooldown tests fast without waiting on production pacing.
	r.policy = propagation.CredentialPolicy{MaxAttemptsPerTarget: 1, StopOnSuccess: true}
	return r
}

func TestRunnerSSHMockUploadStartAndMultiRoundNoRepeat(t *testing.T) {
	artifact := []byte("#!/bin/sh\necho autospread-fake-artifact\n")
	artifactPath := writeTestArtifact(t, artifact)
	srvA := startAutospreadMockSSH(t, "labuser", "labpass", 0, nil)
	srvB := startAutospreadMockSSH(t, "labuser", "labpass", 0, nil)
	cfg := testRunnerConfig(artifactPath, []int{srvA.port(), srvB.port()}, []string{"ssh"})
	cfg.MaxConcurrency = 1
	cfg.MaxTargetsPerRound = 1
	r := newFastTestRunner(t, cfg, Options{LocalIPs: []string{}})
	if len(r.targets) != 2 || r.targets[0].Protocol != "ssh" || r.targets[1].Protocol != "ssh" {
		t.Fatalf("expanded targets wrong: %+v", r.targets)
	}

	ctx := context.Background()
	rep1, err := r.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep1.TotalTargets != 2 || rep1.Eligible != 2 || rep1.Planned != 1 || rep1.Tried != 1 || rep1.Success != 1 || rep1.Failed != 0 || rep1.Skipped != 1 {
		t.Fatalf("round1 report wrong: %+v", rep1)
	}
	uploadsA, startedA, cmdsA := srvA.snapshot()
	modesA := srvA.modeSnapshot()
	uploadsB, _, _ := srvB.snapshot()
	if len(uploadsB) != 0 {
		t.Fatalf("round1 unexpectedly touched second target: %v", uploadsB)
	}
	if !bytes.Equal(uploadsA["/tmp/.a"], artifact) || !bytes.Equal(uploadsA["/tmp/.a.json"], r.configBytes) || !startedA["/tmp/.a"] || len(cmdsA) != 1 {
		t.Fatalf("SSH upload/start assertions failed: uploads=%v started=%v cmds=%v", uploadsA, startedA, cmdsA)
	}
	if modesA["/tmp/.a"] != "0700" || modesA["/tmp/.a.json"] != "0600" {
		t.Fatalf("SSH uploaded modes=%v, want artifact 0700 config 0600", modesA)
	}
	wantCmd := "chmod 0600 '/tmp/.a.json'; chmod 0700 '/tmp/.a'; nohup '/tmp/.a' -autospread-config '/tmp/.a.json' >/dev/null 2>&1 & echo $!"
	if cmdsA[0] != wantCmd {
		t.Fatalf("start cmd=%q want %q", cmdsA[0], wantCmd)
	}
	assertChildInvocation(t, uploadsA, cmdsA[0], r.configBytes)
	acceptsAAfterRound1 := srvA.acceptCount()

	rep2, err := r.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.TotalTargets != 2 || rep2.Eligible != 1 || rep2.Planned != 1 || rep2.Tried != 1 || rep2.Success != 1 || rep2.Failed != 0 || rep2.Skipped != 1 {
		t.Fatalf("round2 report wrong: %+v", rep2)
	}
	if srvA.acceptCount() != acceptsAAfterRound1 {
		t.Fatalf("successful target A was contacted again in round2: accepts %d -> %d", acceptsAAfterRound1, srvA.acceptCount())
	}
	uploadsB, startedB, _ := srvB.snapshot()
	if !bytes.Equal(uploadsB["/tmp/.a"], artifact) || !bytes.Equal(uploadsB["/tmp/.a.json"], r.configBytes) || !startedB["/tmp/.a"] {
		t.Fatalf("round2 did not upload/start on target B: uploads=%v started=%v", uploadsB, startedB)
	}
	acceptsBAfterRound2 := srvB.acceptCount()

	rep3, err := r.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep3.TotalTargets != 2 || rep3.Eligible != 0 || rep3.Planned != 0 || rep3.Tried != 0 || rep3.Success != 0 || rep3.Skipped != 2 {
		t.Fatalf("round3 should skip all successful targets: %+v", rep3)
	}
	if srvA.acceptCount() != acceptsAAfterRound1 || srvB.acceptCount() != acceptsBAfterRound2 {
		t.Fatalf("successful targets were contacted again after all succeeded")
	}
	states := r.Snapshot()
	if len(states) != 2 {
		t.Fatalf("snapshot len=%d", len(states))
	}
	for _, st := range states {
		if st.State != StateSuccess || st.Tried != 1 || st.Successes != 1 || st.Failures != 0 || st.LastOutcome != "success" {
			t.Fatalf("unexpected successful target state: %+v", st)
		}
	}
}

func TestRunnerArtifactSelfUploadsExactConfigAndBuildsRecursiveStart(t *testing.T) {
	selfBytes := []byte("fake-self-executable-with-autospread")
	selfPath := writeTestArtifact(t, selfBytes)
	srv := startAutospreadMockSSH(t, "labuser", "labpass", 0, nil)
	cfg := testRunnerConfig(selfPath, []int{srv.port()}, []string{"ssh"})
	cfg.Artifact = ArtifactSpec{Default: "self"}
	rawConfig, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "parent-autospread.json")
	if err := os.WriteFile(configPath, rawConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig(self artifact): %v", err)
	}
	if loaded.raw == nil || !bytes.Equal(loaded.raw, rawConfig) {
		t.Fatal("LoadConfig did not retain exact original config bytes")
	}
	r, err := NewRunner(loaded, Options{LocalIPs: []string{}, Logger: silentTestLogger(), SelfExecutablePath: selfPath})
	if err != nil {
		t.Fatalf("NewRunner(self artifact): %v", err)
	}
	if !bytes.Equal(r.artifact, selfBytes) {
		t.Fatalf("artifact=self did not load supplied current executable bytes")
	}
	r.policy = propagation.CredentialPolicy{MaxAttemptsPerTarget: 1, StopOnSuccess: true}
	rep, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Success != 1 || rep.Failed != 0 {
		t.Fatalf("self-artifact recursive round report=%+v", rep)
	}
	uploads, started, cmds := srv.snapshot()
	modes := srv.modeSnapshot()
	if !bytes.Equal(uploads["/tmp/.a"], selfBytes) {
		t.Fatalf("remote artifact is not the self executable")
	}
	if !bytes.Equal(uploads["/tmp/.a.json"], rawConfig) {
		t.Fatalf("remote config differs from exact local autospread config file")
	}
	if !started["/tmp/.a"] || len(cmds) != 1 {
		t.Fatalf("child was not started: started=%v cmds=%v", started, cmds)
	}
	if modes["/tmp/.a"] != "0700" || modes["/tmp/.a.json"] != "0600" {
		t.Fatalf("recursive upload modes=%v, want 0700/0600", modes)
	}
	if !strings.Contains(cmds[0], "nohup '/tmp/.a' -autospread-config '/tmp/.a.json'") {
		t.Fatalf("recursive start command missing child flag: %q", cmds[0])
	}
	assertChildInvocation(t, uploads, cmds[0], rawConfig)
	var childConfig Config
	if err := json.Unmarshal(uploads["/tmp/.a.json"], &childConfig); err != nil {
		t.Fatal(err)
	}
	if !childConfig.Enabled || childConfig.AllowedCIDRs[0] != "127.0.0.1/32" || childConfig.CredentialMode != "explicit" {
		t.Fatalf("child config did not preserve recursive policy: %+v", childConfig)
	}
	if selected, err := childConfig.Artifact.Resolve("amd64"); err != nil || selected != "self" {
		t.Fatalf("child artifact selector=%q err=%v, want self", selected, err)
	}
}

func TestRunnerTelnetMockUploadStartAndLargeArtifactGuard(t *testing.T) {
	artifact := []byte("#!/bin/sh\necho telnet-fake-artifact\n")
	artifactPath := writeTestArtifact(t, artifact)
	srv := startAutospreadMockTelnet(t, "labuser", "labpass")
	cfg := testRunnerConfig(artifactPath, []int{srv.port()}, []string{"telnet"})
	cfg.TargetTimeoutSec = 5
	r := newFastTestRunner(t, cfg, Options{LocalIPs: []string{}})
	rep, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Planned != 1 || rep.Success != 1 || rep.Failed != 0 {
		t.Fatalf("telnet round report=%+v", rep)
	}
	uploads, started, cmds := srv.snapshot()
	modes := srv.modeSnapshot()
	if !bytes.Equal(uploads["/tmp/.a"], artifact) || !bytes.Equal(uploads["/tmp/.a.json"], r.configBytes) || !started["/tmp/.a"] || len(cmds) != 1 {
		t.Fatalf("Telnet upload/start assertions failed: uploads=%v started=%v cmds=%v", uploads, started, cmds)
	}
	if modes["/tmp/.a"] != "0700" || modes["/tmp/.a.json"] != "0600" {
		t.Fatalf("Telnet uploaded modes=%v, want artifact 0700 config 0600", modes)
	}
	if !strings.Contains(cmds[0], "nohup '/tmp/.a' -autospread-config '/tmp/.a.json'") || !strings.Contains(cmds[0], "echo $!") {
		t.Fatalf("telnet start command unexpected: %q", cmds[0])
	}
	assertChildInvocation(t, uploads, cmds[0], r.configBytes)

	// propagation.TelnetExecutor.Upload has a 4 MiB limit. Autospread refuses
	// oversized Telnet targets before any TCP dial.
	large := bytes.Repeat([]byte{'A'}, MaxTelnetArtifactBytes+1)
	largePath := writeTestArtifact(t, large)
	cfg2 := testRunnerConfig(largePath, []int{srv.port()}, []string{"telnet"})
	r2 := newFastTestRunner(t, cfg2, Options{LocalIPs: []string{}})
	before := srv.acceptCount()
	rep2, err := r2.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Tried != 1 || rep2.Failed != 1 || rep2.Success != 0 {
		t.Fatalf("oversized telnet report=%+v", rep2)
	}
	if srv.acceptCount() != before {
		t.Fatalf("oversized Telnet artifact opened %d new connections", srv.acceptCount()-before)
	}
	st := r2.Snapshot()[0]
	if st.State != StateCooldown || st.Failures != 1 || !strings.Contains(st.LastError, "Telnet upload limit") {
		t.Fatalf("oversized Telnet status=%+v", st)
	}
}

func TestRunnerConcurrencyIsBounded(t *testing.T) {
	artifactPath := writeTestArtifact(t, []byte("fake-artifact"))
	tracker := &activityTracker{}
	var servers []*mockSSH
	var ports []int
	for i := 0; i < 4; i++ {
		s := startAutospreadMockSSH(t, "labuser", "labpass", 150*time.Millisecond, tracker)
		servers = append(servers, s)
		ports = append(ports, s.port())
	}
	cfg := testRunnerConfig(artifactPath, ports, []string{"ssh"})
	cfg.MaxConcurrency = 2
	cfg.MaxTargetsPerRound = 10
	cfg.TargetTimeoutSec = 5
	r := newFastTestRunner(t, cfg, Options{LocalIPs: []string{}})
	start := time.Now()
	rep, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if rep.Success != 4 || rep.Failed != 0 || rep.Tried != 4 {
		t.Fatalf("concurrency round report=%+v", rep)
	}
	maxActive := tracker.maximum()
	if maxActive > 2 {
		t.Fatalf("concurrent authenticated attempts=%d, exceeds max_concurrency=2", maxActive)
	}
	if maxActive < 2 {
		t.Fatalf("expected at least two overlapping mock authentications, got %d (elapsed=%v)", maxActive, elapsed)
	}
	for i, s := range servers {
		uploads, started, _ := s.snapshot()
		if len(uploads) != 2 || !bytes.Equal(uploads["/tmp/.a.json"], r.configBytes) || !started["/tmp/.a"] {
			t.Fatalf("server %d not infected: uploads=%v started=%v", i, uploads, started)
		}
	}
}

func TestRunnerTimeoutCancellationAndNoDial(t *testing.T) {
	artifactPath := writeTestArtifact(t, []byte("fake-artifact"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c) // accept TCP, never send SSH banner
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	cfg := testRunnerConfig(artifactPath, []int{port}, []string{"ssh"})
	cfg.TargetTimeoutSec = 0.15
	cfg.ScanTimeoutMS = 100
	r := newFastTestRunner(t, cfg, Options{LocalIPs: []string{}})
	start := time.Now()
	rep, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("target timeout should be recorded as failure, not round error: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("target timeout elapsed=%v, want ~150ms and bounded", elapsed)
	}
	if accepts.Load() == 0 || rep.Tried != 1 || rep.Failed != 1 || rep.Success != 0 {
		t.Fatalf("timeout report=%+v accepts=%d", rep, accepts.Load())
	}
	st := r.Snapshot()[0]
	if st.State != StateCooldown || st.Failures != 1 || st.LastError == "" {
		t.Fatalf("timeout target state=%+v", st)
	}

	// Already-cancelled context: no network I/O at all.
	before := accepts.Load()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	repCancel, err := r.RunOnce(ctx)
	if err == nil {
		t.Fatal("cancelled RunOnce should return context error")
	}
	if accepts.Load() != before || repCancel.Tried != 0 || repCancel.Success != 0 {
		t.Fatalf("cancelled run performed work: report=%+v accepts %d -> %d", repCancel, before, accepts.Load())
	}

	// Cancellation during in-flight stalled authentication returns promptly.
	cfg2 := testRunnerConfig(artifactPath, []int{port}, []string{"ssh"})
	cfg2.TargetTimeoutSec = 3
	r2 := newFastTestRunner(t, cfg2, Options{LocalIPs: []string{}})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel2()
	start = time.Now()
	repInFlight, err := r2.RunOnce(ctx2)
	if err == nil {
		t.Fatal("in-flight cancellation should return context error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("in-flight cancellation took too long: %v", elapsed)
	}
	if repInFlight.Tried > 1 || repInFlight.Success != 0 {
		t.Fatalf("in-flight cancellation report=%+v", repInFlight)
	}
}

func TestRunnerScopeAndSelfExclusionFailClosed(t *testing.T) {
	artifactPath := writeTestArtifact(t, []byte("fake-artifact"))
	srv := startAutospreadMockSSH(t, "labuser", "labpass", 0, nil)

	cfg := testRunnerConfig(artifactPath, []int{srv.port()}, []string{"ssh"})
	cfg.ProtectedIPs = []string{"127.0.0.1"}
	r := newFastTestRunner(t, cfg, Options{LocalIPs: []string{}})
	if len(r.targets) != 0 {
		t.Fatalf("protected target was expanded: %+v", r.targets)
	}
	rep, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalTargets != 0 || rep.Tried != 0 || srv.acceptCount() != 0 {
		t.Fatalf("protected scope dialed target: report=%+v accepts=%d", rep, srv.acceptCount())
	}

	// Automatically/local-IP override also excludes self, even if config does
	// not explicitly list protected_ips.
	cfg2 := testRunnerConfig(artifactPath, []int{srv.port()}, []string{"ssh"})
	r2 := newFastTestRunner(t, cfg2, Options{LocalIPs: []string{"127.0.0.1"}})
	if len(r2.targets) != 0 {
		t.Fatalf("self IP was not excluded: %+v", r2.targets)
	}

	// A direct call with an out-of-scope target is rejected before any probe.
	cfg3 := testRunnerConfig(artifactPath, []int{srv.port()}, []string{"ssh"})
	r3 := newFastTestRunner(t, cfg3, Options{LocalIPs: []string{}})
	out := r3.processTarget(context.Background(), propagation.Target{Address: "127.0.0.2", Port: srv.port(), Protocol: "ssh"})
	if out.Success || !strings.HasPrefix(out.Error, "scope:") {
		t.Fatalf("out-of-scope target result=%+v", out)
	}
	if srv.acceptCount() != 0 {
		t.Fatalf("out-of-scope target caused %d connections", srv.acceptCount())
	}
}

func TestRunnerFailureCooldownSkipsThenRetriesWhenDue(t *testing.T) {
	artifactPath := writeTestArtifact(t, []byte("fake-artifact"))
	srv := startAutospreadMockSSH(t, "labuser", "correct-password", 0, nil)
	cfg := testRunnerConfig(artifactPath, []int{srv.port()}, []string{"ssh"})
	cfg.Credentials = []ExplicitCredential{{Username: "labuser", Password: "wrong-password"}}
	cfg.RetryCooldownSec = 1
	cfg.MaxRetryCooldownSec = 4
	r := newFastTestRunner(t, cfg, Options{LocalIPs: []string{}})
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }

	rep1, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep1.Tried != 1 || rep1.Failed != 1 || rep1.Success != 0 {
		t.Fatalf("first failure report=%+v", rep1)
	}
	st := r.Snapshot()[0]
	if st.State != StateCooldown || st.Tried != 1 || st.Failures != 1 || st.Successes != 0 || st.LastOutcome != "fail" {
		t.Fatalf("failed target state=%+v", st)
	}
	if !st.NextRetry.Equal(now.Add(time.Second)) {
		t.Fatalf("next retry=%v want %v", st.NextRetry, now.Add(time.Second))
	}
	acceptsAfterFirst := srv.acceptCount()

	rep2, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Eligible != 0 || rep2.Planned != 0 || rep2.Tried != 0 || srv.acceptCount() != acceptsAfterFirst {
		t.Fatalf("cooldown target was retried too early: report=%+v accepts %d -> %d", rep2, acceptsAfterFirst, srv.acceptCount())
	}

	now = now.Add(2 * time.Second)
	rep3, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep3.Planned != 1 || rep3.Tried != 1 || rep3.Failed != 1 {
		t.Fatalf("retry after cooldown report=%+v", rep3)
	}
	st = r.Snapshot()[0]
	if st.Tried != 2 || st.Failures != 2 || !st.NextRetry.Equal(now.Add(2*time.Second)) {
		t.Fatalf("second failure state=%+v", st)
	}
}

func TestRunnerRunLoopStopsOnlyOnContextCancellation(t *testing.T) {
	artifactPath := writeTestArtifact(t, []byte("fake-artifact"))
	srv := startAutospreadMockSSH(t, "labuser", "labpass", 0, nil)
	cfg := testRunnerConfig(artifactPath, []int{srv.port()}, []string{"ssh"})
	r := newFastTestRunner(t, cfg, Options{LocalIPs: []string{}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sleepCalls := 0
	r.sleep = func(ctx context.Context, d time.Duration) error {
		sleepCalls++
		cancel()
		return context.Canceled
	}
	if err := r.Run(ctx); err != nil {
		t.Fatalf("Run should return nil on local cancellation, got %v", err)
	}
	if sleepCalls != 1 {
		t.Fatalf("loop did not complete a round and wait for next interval: sleepCalls=%d", sleepCalls)
	}
	st := r.Snapshot()[0]
	if st.State != StateSuccess || st.Tried != 1 {
		t.Fatalf("loop did not perform autonomous round: %+v", st)
	}
}

func TestIntervalWithJitter(t *testing.T) {
	base := 10 * time.Second
	if got := intervalWithJitter(base, 20, 0); got != 10*time.Second {
		t.Fatalf("low sample=%v", got)
	}
	if got := intervalWithJitter(base, 20, 0.5); got != 11*time.Second {
		t.Fatalf("mid sample=%v", got)
	}
	if got := intervalWithJitter(base, 20, 1); got != 12*time.Second {
		t.Fatalf("high sample=%v", got)
	}
	if got := intervalWithJitter(base, 0, 1); got != base {
		t.Fatalf("zero jitter=%v", got)
	}
}
