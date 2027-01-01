package selfheal

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// helperCommand returns the args/env that make the test binary act as a
// helper child process for Supervise.
func helperCommand(mode string, extra ...string) ([]string, []string) {
	args := []string{"-test.run=TestHelperProcess", "--"}
	env := []string{"GO_SELFHEAL_HELPER=" + mode}
	env = append(env, extra...)
	return args, env
}

type supResult struct {
	rep SuperviseReport
	err error
}

func waitStart(t *testing.T, ch <-chan int, timeout time.Duration) int {
	t.Helper()
	select {
	case pid := <-ch:
		return pid
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for child start")
		return 0
	}
}

func TestSuperviseRestartsWithExponentialBackoffAndCap(t *testing.T) {
	args, env := helperCommand("exit", "SH_EXIT_CODE=7")
	starts := make(chan int, 64)
	ctx, cancel := context.WithCancel(context.Background())
	resCh := make(chan supResult, 1)
	go func() {
		rep, err := Supervise(ctx, SuperviseConfig{
			Binary:      os.Args[0],
			Args:        args,
			Env:         env,
			Logger:      discardLogger(),
			BackoffMin:  50 * time.Millisecond,
			BackoffMax:  250 * time.Millisecond,
			StableAfter: 10 * time.Second,
			StopGrace:   time.Second,
			Stdout:      io.Discard,
			Stderr:      io.Discard,
			OnStart:     func(pid int) { starts <- pid },
		})
		resCh <- supResult{rep, err}
	}()
	for i := 0; i < 6; i++ {
		waitStart(t, starts, 20*time.Second)
	}
	cancel()
	var res supResult
	select {
	case res = <-resCh:
	case <-time.After(10 * time.Second):
		t.Fatalf("Supervise did not return after cancel")
	}
	if res.err != nil {
		t.Fatalf("Supervise error: %v", res.err)
	}
	if res.rep.Starts < 6 {
		t.Fatalf("expected >= 6 child starts, got %d", res.rep.Starts)
	}
	var delays []time.Duration
	for _, r := range res.rep.Runs {
		if r.RestartDelay > 0 {
			delays = append(delays, r.RestartDelay)
		}
	}
	want := []time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond, 250 * time.Millisecond, 250 * time.Millisecond}
	if len(delays) < len(want) {
		t.Fatalf("expected at least %d restart delays, got %v", len(want), delays)
	}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("backoff sequence = %v, want prefix %v", delays, want)
		}
	}
	// Exited children must have reported exit code 7.
	exited := 0
	for _, r := range res.rep.Runs {
		if r.RestartDelay > 0 {
			if r.ExitCode != 7 {
				t.Fatalf("exited run exit code = %d, want 7 (%+v)", r.ExitCode, r)
			}
			exited++
		}
	}
	if exited < 5 {
		t.Fatalf("expected >= 5 exited runs, got %d", exited)
	}
}

func TestSuperviseStopsChildOnCancel(t *testing.T) {
	args, env := helperCommand("sleep")
	starts := make(chan int, 4)
	ctx, cancel := context.WithCancel(context.Background())
	resCh := make(chan supResult, 1)
	go func() {
		rep, err := Supervise(ctx, SuperviseConfig{
			Binary: os.Args[0], Args: args, Env: env, Logger: discardLogger(),
			BackoffMin: 10 * time.Millisecond, BackoffMax: 20 * time.Millisecond,
			StableAfter: time.Minute, StopGrace: 2 * time.Second,
			Stdout: io.Discard, Stderr: io.Discard,
			OnStart: func(pid int) { starts <- pid },
		})
		resCh <- supResult{rep, err}
	}()
	waitStart(t, starts, 15*time.Second)
	begin := time.Now()
	cancel()
	var res supResult
	select {
	case res = <-resCh:
	case <-time.After(8 * time.Second):
		t.Fatalf("Supervise did not stop child after cancel")
	}
	if res.err != nil {
		t.Fatalf("Supervise error: %v", res.err)
	}
	if res.rep.Starts != 1 {
		t.Fatalf("cancelled supervisor must not restart child: starts=%d", res.rep.Starts)
	}
	if time.Since(begin) > 6*time.Second {
		t.Fatalf("cancel took too long: %s", time.Since(begin))
	}
}

func TestSuperviseRestartsChildKilledExternally(t *testing.T) {
	args, env := helperCommand("sleep")
	starts := make(chan int, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resCh := make(chan supResult, 1)
	go func() {
		rep, err := Supervise(ctx, SuperviseConfig{
			Binary: os.Args[0], Args: args, Env: env, Logger: discardLogger(),
			BackoffMin: 20 * time.Millisecond, BackoffMax: 100 * time.Millisecond,
			StableAfter: time.Minute, StopGrace: 2 * time.Second,
			Stdout: io.Discard, Stderr: io.Discard,
			OnStart: func(pid int) { starts <- pid },
		})
		resCh <- supResult{rep, err}
	}()
	pid1 := waitStart(t, starts, 15*time.Second)
	p1, err := os.FindProcess(pid1)
	if err != nil {
		t.Fatalf("find child: %v", err)
	}
	if err := p1.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	pid2 := waitStart(t, starts, 15*time.Second)
	if pid2 == pid1 {
		t.Fatalf("expected a new child pid after kill, got %d twice", pid1)
	}
	cancel()
	var res supResult
	select {
	case res = <-resCh:
	case <-time.After(10 * time.Second):
		t.Fatalf("Supervise did not return after cancel")
	}
	if res.err != nil {
		t.Fatalf("Supervise error: %v", res.err)
	}
	if res.rep.Starts < 2 {
		t.Fatalf("expected >= 2 starts after external kill, got %d", res.rep.Starts)
	}
	if res.rep.Runs[0].ExitCode == 0 {
		t.Fatalf("killed child should not report exit code 0: %+v", res.rep.Runs[0])
	}
}

func TestSuperviseResetsBackoffAfterStableRun(t *testing.T) {
	counter := filepath.Join(t.TempDir(), "counter")
	args, env := helperCommand("flaky", "SH_COUNTER="+counter)
	starts := make(chan int, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resCh := make(chan supResult, 1)
	go func() {
		rep, err := Supervise(ctx, SuperviseConfig{
			Binary: os.Args[0], Args: args, Env: env, Logger: discardLogger(),
			BackoffMin: 40 * time.Millisecond, BackoffMax: 160 * time.Millisecond,
			StableAfter: 150 * time.Millisecond, StopGrace: 2 * time.Second,
			Stdout: io.Discard, Stderr: io.Discard,
			OnStart: func(pid int) { starts <- pid },
		})
		resCh <- supResult{rep, err}
	}()
	for i := 0; i < 4; i++ {
		waitStart(t, starts, 20*time.Second)
	}
	cancel()
	var res supResult
	select {
	case res = <-resCh:
	case <-time.After(10 * time.Second):
		t.Fatalf("Supervise did not return after cancel")
	}
	if res.err != nil {
		t.Fatalf("Supervise error: %v", res.err)
	}
	var delays []time.Duration
	for _, r := range res.rep.Runs {
		if r.RestartDelay > 0 {
			delays = append(delays, r.RestartDelay)
		}
	}
	want := []time.Duration{40 * time.Millisecond, 80 * time.Millisecond, 160 * time.Millisecond}
	if len(delays) < len(want) {
		t.Fatalf("expected >= %d delays, got %v (runs %+v)", len(want), delays, res.rep.Runs)
	}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("delays after stable run = %v, want prefix %v", delays, want)
		}
	}
	if res.rep.Runs[0].Ran < 150*time.Millisecond {
		t.Fatalf("first run should have been stable: ran=%s", res.rep.Runs[0].Ran)
	}
}

func TestSuperviseStartFailureBacksOff(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-binary")
	ctx, cancel := context.WithTimeout(context.Background(), 260*time.Millisecond)
	defer cancel()
	rep, err := Supervise(ctx, SuperviseConfig{
		Binary: missing, Logger: discardLogger(),
		BackoffMin: 20 * time.Millisecond, BackoffMax: 40 * time.Millisecond,
		StableAfter: time.Second, StopGrace: time.Second,
		Stdout: io.Discard, Stderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("Supervise error: %v", err)
	}
	if rep.Starts != 0 {
		t.Fatalf("no child could start, Starts=%d", rep.Starts)
	}
	if len(rep.Runs) < 3 {
		t.Fatalf("expected >= 3 failed start attempts, got %+v", rep.Runs)
	}
	wantDelays := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 40 * time.Millisecond}
	for i := 0; i < 3; i++ {
		r := rep.Runs[i]
		if r.PID != 0 || r.ExitCode != -1 || r.ExitErr == "" {
			t.Fatalf("failed start record %d unexpected: %+v", i, r)
		}
		if r.RestartDelay != wantDelays[i] {
			t.Fatalf("failed start delays = [%s %s %s], want %v", rep.Runs[0].RestartDelay, rep.Runs[1].RestartDelay, rep.Runs[2].RestartDelay, wantDelays)
		}
	}
}

// TestGuardianIntegration exercises the full guardian on the host OS (Windows
// in this environment): PID registry, child env/args, artifact installation,
// healing of a deleted guard script, and clean stop on context cancellation.
func TestGuardianIntegration(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	dump := filepath.Join(root, "dump.json")
	helperArgs, helperEnv := helperCommand("dump-sleep", "SH_DUMP="+dump)
	fakeFlags := []string{
		"-c2", "10.0.2.2:1995", "-heartbeat", "10s",
		"-watchdog", "-selfheal", "-selfheal-name", "old", "-selfheal-root", "/old", "-child",
	}
	gArgs := append(append([]string{}, helperArgs...), fakeFlags...)
	starts := make(chan int, 16)
	ctx, cancel := context.WithCancel(context.Background())
	resCh := make(chan supResult, 1)
	go func() {
		rep, err := Guardian(ctx, GuardianConfig{
			Name: "guard-test", Root: root, StateDir: state, AgentID: "agent-xyz",
			LockPath: filepath.Join(state, "test.lock"),
			Binary:   os.Args[0], Args: gArgs, LockDirFlag: "",
			SelfHeal: true, HealInterval: 25 * time.Millisecond,
			BackoffMin: 30 * time.Millisecond, BackoffMax: 60 * time.Millisecond,
			StableAfter: time.Second, StopGrace: 2 * time.Second,
			Logger: discardLogger(), Stdout: io.Discard, Stderr: io.Discard,
			OnStart:  func(pid int) { starts <- pid },
			ExtraEnv: helperEnv,
		})
		resCh <- supResult{rep, err}
	}()
	waitStart(t, starts, 15*time.Second)

	// Registry must name this guardian PID.
	reg, err := ReadRegistry(state, "guard-test")
	if err != nil {
		t.Fatalf("ReadRegistry: %v", err)
	}
	if reg.PID != os.Getpid() || reg.AgentID != "agent-xyz" || reg.LockPath == "" {
		t.Fatalf("unexpected registry: %+v", reg)
	}

	// Wait for the child's dump.
	var dumpData struct {
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if data, rerr := os.ReadFile(dump); rerr == nil {
			if jerr := json.Unmarshal(data, &dumpData); jerr == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("child did not write dump file")
		}
		time.Sleep(30 * time.Millisecond)
	}
	env := dumpData.Env
	if env["ATOMIC_SELFHEAL_CHILD"] != "1" || env["ATOMIC_SELFHEAL_ACTIVE"] != "1" ||
		env["ATOMIC_SELFHEAL_NAME"] != "guard-test" || env["ATOMIC_SELFHEAL_ROOT"] != root ||
		env["ATOMIC_SELFHEAL_PARENT_PID"] != strconv.Itoa(os.Getpid()) {
		t.Fatalf("child env markers wrong: %+v", env)
	}
	joined := "\x00" + strings.Join(dumpData.Args, "\x00") + "\x00"
	if !strings.Contains(joined, "\x00-child\x00") {
		t.Fatalf("child args missing -child: %q", dumpData.Args)
	}
	if strings.Contains(joined, "\x00-watchdog\x00") {
		t.Fatalf("child args must not contain -watchdog: %q", dumpData.Args)
	}
	if !strings.Contains(joined, "\x00-agent-id\x00agent-xyz\x00") {
		t.Fatalf("child args missing pinned -agent-id agent-xyz: %q", dumpData.Args)
	}
	if strings.Contains(joined, "\x00old\x00") || strings.Contains(joined, "\x00/old\x00") {
		t.Fatalf("stale self-heal control flags/values leaked into child args: %q", dumpData.Args)
	}
	if !strings.Contains(joined, "\x00-c2\x0010.0.2.2:1995\x00-heartbeat\x0010s\x00") {
		t.Fatalf("original agent flags not preserved: %q", dumpData.Args)
	}

	// Artifacts installed by the initial heal.
	opts := Options{Name: "guard-test", Root: root, Binary: os.Args[0], GuardianArgs: GuardianArgs(gArgs, "guard-test", root, "")}
	for _, st := range opts.Status() {
		if !st.Present || !st.Intact {
			t.Fatalf("expected intact artifact after guardian start: %+v", st)
		}
	}
	// Guard script embeds canonical guardian args (including -watchdog -selfheal).
	guardData, _ := os.ReadFile(opts.GuardScriptPath())
	if !strings.Contains(string(guardData), "-watchdog -selfheal -selfheal-name guard-test -selfheal-root ") {
		t.Fatalf("installed guard script lacks canonical args:\n%s", guardData)
	}

	// Self-heal: delete the guard script, the periodic healer must restore it.
	if err := os.Remove(opts.GuardScriptPath()); err != nil {
		t.Fatal(err)
	}
	restoreBy := time.Now().Add(5 * time.Second)
	for {
		if data, rerr := os.ReadFile(opts.GuardScriptPath()); rerr == nil && string(data) == opts.GuardScriptContent() {
			break
		}
		if time.Now().After(restoreBy) {
			t.Fatalf("guard script was not restored by periodic healer")
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	var res supResult
	select {
	case res = <-resCh:
	case <-time.After(10 * time.Second):
		t.Fatalf("Guardian did not return after cancel")
	}
	if res.err != nil {
		t.Fatalf("Guardian error: %v", res.err)
	}
	if res.rep.Starts < 1 {
		t.Fatalf("expected at least one child start, got %d", res.rep.Starts)
	}
	if _, err := os.Stat(RegistryPath(state, "guard-test")); !os.IsNotExist(err) {
		t.Fatalf("registry should be removed after guardian exit, stat err=%v", err)
	}
}
