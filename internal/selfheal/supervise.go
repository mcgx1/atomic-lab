package selfheal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"
)

// SuperviseConfig configures the guardian supervision loop.
type SuperviseConfig struct {
	Binary string
	Args   []string
	// Env entries ("KEY=VALUE") override the inherited environment.
	Env    []string
	Logger *slog.Logger
	// BackoffMin is the delay before the first restart; it doubles after each
	// fast exit up to BackoffMax and resets after a run lasting StableAfter.
	BackoffMin  time.Duration
	BackoffMax  time.Duration
	StableAfter time.Duration
	// StopGrace is how long a cancelled context waits after SIGTERM before
	// the child process group is SIGKILLed.
	StopGrace time.Duration
	Stdout    io.Writer
	Stderr    io.Writer
	// OnStart / OnExit are optional hooks (tests, metrics).
	OnStart func(pid int)
	OnExit  func(RunRecord)
}

// RunRecord describes one child execution attempt.
type RunRecord struct {
	PID          int           `json:"pid"`
	ExitCode     int           `json:"exit_code"`
	ExitErr      string        `json:"exit_err,omitempty"`
	Ran          time.Duration `json:"ran"`
	RestartDelay time.Duration `json:"restart_delay,omitempty"`
}

// SuperviseReport summarises a Supervise call.
type SuperviseReport struct {
	Starts int         `json:"starts"`
	Runs   []RunRecord `json:"runs,omitempty"`
}

func nextBackoff(cur, max time.Duration) time.Duration {
	if cur <= 0 {
		cur = DefaultBackoffMin
	}
	next := cur * 2
	if next > max {
		next = max
	}
	return next
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func stringifyErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// mergeEnv returns the current environment with the supplied KEY=VALUE
// entries overriding existing keys.
func mergeEnv(extra []string) []string {
	env := os.Environ()
	if len(extra) == 0 {
		return env
	}
	override := make(map[string]string, len(extra))
	order := make([]string, 0, len(extra))
	for _, kv := range extra {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		k := kv[:i]
		if _, seen := override[k]; !seen {
			order = append(order, k)
		}
		override[k] = kv[i+1:]
	}
	out := make([]string, 0, len(env)+len(order))
	for _, kv := range env {
		i := strings.IndexByte(kv, '=')
		if i > 0 {
			if _, ok := override[kv[:i]]; ok {
				continue
			}
		}
		out = append(out, kv)
	}
	for _, k := range order {
		out = append(out, k+"="+override[k])
	}
	return out
}

// Supervise runs cfg.Binary as a child, waits for it, and restarts it with
// exponential backoff whenever it exits unexpectedly. Cancelling ctx (SIGTERM
// / SIGINT to the guardian, or local uninstall) stops the child gracefully and
// returns without restarting. A child killed by SIGTERM/SIGKILL (or any other
// exit) is restarted.
func Supervise(ctx context.Context, cfg SuperviseConfig) (SuperviseReport, error) {
	var rep SuperviseReport
	if strings.TrimSpace(cfg.Binary) == "" {
		return rep, errors.New("selfheal: supervise: Binary required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = DefaultBackoffMin
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = DefaultBackoffMax
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		cfg.BackoffMax = cfg.BackoffMin
	}
	if cfg.StableAfter <= 0 {
		cfg.StableAfter = DefaultStableAfter
	}
	if cfg.StopGrace <= 0 {
		cfg.StopGrace = DefaultStopGrace
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	backoff := cfg.BackoffMin
	for {
		if ctx.Err() != nil {
			return rep, nil
		}
		cmd := exec.Command(cfg.Binary, cfg.Args...)
		cmd.Env = mergeEnv(cfg.Env)
		cmd.Stdin = nil
		cmd.Stdout = cfg.Stdout
		cmd.Stderr = cfg.Stderr
		setChildProcAttr(cmd)
		started := time.Now()
		if err := cmd.Start(); err != nil {
			rec := RunRecord{PID: 0, ExitCode: -1, ExitErr: err.Error(), RestartDelay: backoff}
			rep.Runs = append(rep.Runs, rec)
			if cfg.OnExit != nil {
				cfg.OnExit(rec)
			}
			logger.Error("watchdog: cannot start child; will retry", "err", err, "retry_in", backoff)
			if !sleepCtx(ctx, backoff) {
				return rep, nil
			}
			backoff = nextBackoff(backoff, cfg.BackoffMax)
			continue
		}
		rep.Starts++
		pid := cmd.Process.Pid
		if cfg.OnStart != nil {
			cfg.OnStart(pid)
		}
		logger.Info("watchdog: child started", "pid", pid, "start", rep.Starts)

		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()

		var werr error
		interrupted := false
		select {
		case werr = <-waitCh:
		case <-ctx.Done():
			interrupted = true
			requestStop(cmd)
			select {
			case werr = <-waitCh:
			case <-time.After(cfg.StopGrace):
				forceKill(cmd)
				werr = <-waitCh
			}
		}
		ran := time.Since(started)
		code := exitCodeOf(werr)
		if interrupted || ctx.Err() != nil {
			rec := RunRecord{PID: pid, ExitCode: code, ExitErr: stringifyErr(werr), Ran: ran}
			rep.Runs = append(rep.Runs, rec)
			if cfg.OnExit != nil {
				cfg.OnExit(rec)
			}
			logger.Info("watchdog: stop requested; child stopped", "pid", pid, "exit_code", code)
			return rep, nil
		}
		if ran >= cfg.StableAfter {
			// The child was healthy long enough: treat the next exit as the
			// first failure again instead of continuing an old penalty.
			backoff = cfg.BackoffMin
		}
		rec := RunRecord{PID: pid, ExitCode: code, ExitErr: stringifyErr(werr), Ran: ran, RestartDelay: backoff}
		rep.Runs = append(rep.Runs, rec)
		if cfg.OnExit != nil {
			cfg.OnExit(rec)
		}
		logger.Warn("watchdog: child exited; restarting", "pid", pid, "exit_code", code, "ran", ran.Round(time.Millisecond), "restart_in", backoff)
		if !sleepCtx(ctx, backoff) {
			return rep, nil
		}
		backoff = nextBackoff(backoff, cfg.BackoffMax)
	}
}

// ---- child argument filtering ----

var selfHealBoolFlags = map[string]bool{
	"watchdog":  true,
	"selfheal":  true,
	"child":     true,
	"uninstall": true,
}

var selfHealValueFlags = map[string]bool{
	"selfheal-name": true,
	"selfheal-root": true,
	"lock-dir":      true,
}

// flagName parses "-name", "--name", "-name=value" forms.
func flagName(a string) (name string, hasEq, ok bool) {
	if len(a) < 2 || a[0] != '-' {
		return "", false, false
	}
	s := strings.TrimPrefix(a, "-")
	s = strings.TrimPrefix(s, "-")
	if s == "" || s[0] == '-' {
		return "", false, false
	}
	if i := strings.IndexByte(s, '='); i >= 0 {
		return s[:i], true, true
	}
	return s, false, true
}

// HasArgFlag reports whether args explicitly contain -name (any form).
func HasArgFlag(args []string, name string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return false
		}
		n, _, ok := flagName(a)
		if ok && n == name {
			return true
		}
	}
	return false
}

// stripSelfHealFlags removes every self-heal control flag (and its value) from
// args so they can be re-applied canonically for the guardian or child.
func stripSelfHealFlags(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		n, hasEq, ok := flagName(a)
		if !ok {
			out = append(out, a)
			continue
		}
		if selfHealBoolFlags[n] {
			continue
		}
		if selfHealValueFlags[n] {
			if !hasEq && i+1 < len(args) {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// ChildArgs builds the argument list for the supervised child: all original
// flags except the self-heal control flags, plus the internal -child marker.
// Removing -watchdog prevents recursive guardians.
func ChildArgs(args []string) []string {
	out := stripSelfHealFlags(args)
	return append(out, "-child")
}

// GuardianArgs builds the canonical argument list embedded in the installed
// launcher: the original flags minus self-heal control flags, followed by
// -watchdog -selfheal -selfheal-name <name> and optional root/lock-dir.
func GuardianArgs(args []string, name, root, lockDir string) []string {
	out := stripSelfHealFlags(args)
	out = append(out, "-watchdog", "-selfheal", "-selfheal-name", SanitizeName(name))
	if root != "" {
		out = append(out, "-selfheal-root", root)
	}
	if lockDir != "" {
		out = append(out, "-lock-dir", lockDir)
	}
	return out
}

// FormatArgs is a small helper for logs/tests.
func FormatArgs(args []string) string { return fmt.Sprintf("%q", args) }
