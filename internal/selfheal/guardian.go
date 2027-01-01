package selfheal

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strconv"
	"time"
)

// GuardianConfig configures Guardian. The caller must already hold the
// single-instance lock for LockPath.
type GuardianConfig struct {
	Name     string
	Root     string
	StateDir string
	AgentID  string
	LockPath string
	// Binary is the agent executable (usually os.Executable()).
	Binary string
	// Args are the guardian's own arguments (os.Args[1:]). Self-heal control
	// flags are stripped and re-applied canonically for child and launcher.
	Args []string
	// LockDirFlag is the explicit -lock-dir value (may be empty) that should
	// be baked into the installed launcher so it resolves the same state dir.
	LockDirFlag string
	SelfHeal    bool
	// HealInterval defaults to DefaultHealInterval (30s).
	HealInterval time.Duration
	BackoffMin   time.Duration
	BackoffMax   time.Duration
	StableAfter  time.Duration
	StopGrace    time.Duration
	Logger       *slog.Logger
	Stdout       io.Writer
	Stderr       io.Writer
	OnStart      func(pid int)
	OnExit       func(RunRecord)
	// ExtraEnv entries ("KEY=VALUE") are added to the child environment on
	// top of the ATOMIC_SELFHEAL_* markers (tests, diagnostics).
	ExtraEnv []string
}

// Guardian is the parent-process supervisor. It records its PID for local
// uninstall, optionally runs the self-heal loop, and supervises the child
// agent (exec of the same binary with -child). The guardian never connects to
// the C2 itself.
func Guardian(ctx context.Context, cfg GuardianConfig) (SuperviseReport, error) {
	name := SanitizeName(cfg.Name)
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	reg := Registry{PID: os.Getpid(), Name: name, AgentID: cfg.AgentID, LockPath: cfg.LockPath, StartedAt: time.Now().UTC()}
	if err := WriteRegistry(cfg.StateDir, reg); err != nil {
		logger.Warn("watchdog: cannot write pid registry", "err", err, "state_dir", cfg.StateDir)
	}
	defer RemoveRegistry(cfg.StateDir, name, os.Getpid())

	childArgs := ChildArgs(cfg.Args)
	// A random/build-time default agent id is not part of os.Args; pin the
	// value the guardian resolved so every restart presents the same identity
	// (and the same single-instance lock key).
	if cfg.AgentID != "" && !HasArgFlag(cfg.Args, "agent-id") {
		childArgs = append(childArgs, "-agent-id", cfg.AgentID)
	}
	env := []string{
		"ATOMIC_SELFHEAL_CHILD=1",
		"ATOMIC_SELFHEAL_PARENT_PID=" + strconv.Itoa(os.Getpid()),
	}
	env = append(env, cfg.ExtraEnv...)
	if cfg.SelfHeal {
		env = append(env,
			"ATOMIC_SELFHEAL_ACTIVE=1",
			"ATOMIC_SELFHEAL_NAME="+name,
			"ATOMIC_SELFHEAL_ROOT="+cfg.Root,
		)
		opts := Options{
			Name:         name,
			Root:         cfg.Root,
			Binary:       cfg.Binary,
			GuardianArgs: GuardianArgs(cfg.Args, name, cfg.Root, cfg.LockDirFlag),
		}
		go RunHealer(ctx, opts, cfg.HealInterval, logger)
	}
	return Supervise(ctx, SuperviseConfig{
		Binary:      cfg.Binary,
		Args:        childArgs,
		Env:         env,
		Logger:      logger,
		BackoffMin:  cfg.BackoffMin,
		BackoffMax:  cfg.BackoffMax,
		StableAfter: cfg.StableAfter,
		StopGrace:   cfg.StopGrace,
		Stdout:      cfg.Stdout,
		Stderr:      cfg.Stderr,
		OnStart:     cfg.OnStart,
		OnExit:      cfg.OnExit,
	})
}

// RunHealer installs/repairs the artifacts immediately and then every
// interval until ctx is cancelled. It blocks; run it in a goroutine.
func RunHealer(ctx context.Context, opts Options, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		interval = DefaultHealInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	heal := func() {
		changes, err := opts.Ensure()
		for _, c := range changes {
			if c.Kind == "unchanged" {
				continue
			}
			logger.Info("self-heal: artifact ensured", "path", c.Path, "action", c.Kind, "detail", c.Detail)
		}
		if err != nil {
			logger.Warn("self-heal: incomplete", "err", err)
		}
	}
	heal()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			heal()
		}
	}
}
