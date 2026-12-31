// Command c2 starts the Atomic-Lab C2 agent gateway and HTTPS API.
// Admin SSH and other services are added in later milestones.
package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"atomic-lab/internal/admin"
	"atomic-lab/internal/api"
	"atomic-lab/internal/artifacts"
	"atomic-lab/internal/automation"
	"atomic-lab/internal/autopilot"
	"atomic-lab/internal/config"
	"atomic-lab/internal/gateway"
	"atomic-lab/internal/hub"
	"atomic-lab/internal/labcert"
	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagatorrpc"
	"atomic-lab/internal/store"
	"atomic-lab/internal/toxnet"
)

func parseLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func main() {
	configPath := flag.String("config", "configs/c2.toml", "path to C2 TOML config")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("load config", "err", err)
		os.Exit(2)
	}
	var handler slog.Handler
	opts := &slog.HandlerOptions{Level: parseLevel(cfg.Log.Level)}
	var logWriter io.Writer = os.Stderr
	if cfg.Log.File != "" {
		if dir := filepath.Dir(cfg.Log.File); dir != "." && dir != "" {
			_ = os.MkdirAll(dir, 0o700)
		}
		f, err := os.OpenFile(cfg.Log.File, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			slog.Error("open log file", "err", err, "path", cfg.Log.File)
			os.Exit(2)
		}
		defer f.Close()
		logWriter = io.MultiWriter(os.Stderr, f)
	}
	if cfg.Log.Format == "text" {
		handler = slog.NewTextHandler(logWriter, opts)
	} else {
		handler = slog.NewJSONHandler(logWriter, opts)
	}
	logger := slog.New(handler).With("component", "c2")
	slog.SetDefault(logger)

	st, err := store.Open(cfg.Database.Path)
	if err != nil {
		logger.Error("open database", "err", err)
		os.Exit(1)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		logger.Error("migrate database", "err", err)
		os.Exit(1)
	}
	agentTLS, err := labcert.TLSConfigFromFiles(cfg.Agent.TLSCert, cfg.Agent.TLSKey)
	if err != nil {
		logger.Error("load agent TLS", "err", err)
		os.Exit(1)
	}
	apiTLS, err := labcert.TLSConfigFromFiles(cfg.API.TLSCert, cfg.API.TLSKey)
	if err != nil {
		logger.Error("load API TLS", "err", err)
		os.Exit(1)
	}
	h := hub.New(logger, cfg.Agent.SendQueue, cfg.Agent.MaxAgents)
	gw := gateway.NewServer(st, h, logger, agentTLS)
	gw.MaxFrameBytes = cfg.Agent.MaxFrameBytes
	gw.HeartbeatInterval = cfg.Agent.HeartbeatIntervalSec
	gw.IdleTimeout = time.Duration(cfg.Agent.IdleTimeoutSec) * time.Second
	gw.WriteTimeout = time.Duration(cfg.Hub.WriteDeadlineSec) * time.Second
	gw.HandshakeTimeout = 10 * time.Second

	apiSrv := api.NewServer(st, h, logger, apiTLS)
	apiSrv.MaxBodyBytes = cfg.API.MaxBodyBytes
	apiSrv.ReadHeaderTimeout = time.Duration(cfg.API.ReadHeaderTimeoutSec) * time.Second
	apiSrv.ReadTimeout = time.Duration(cfg.API.ReadTimeoutSec) * time.Second
	apiSrv.WriteTimeout = time.Duration(cfg.API.WriteTimeoutSec) * time.Second
	// Always build a real Scope for the control plane. An empty
	// lab.allowed_cidrs yields a deny-all policy (fail closed) instead of a nil
	// policy that silently skips every API/autopilot scope check.
	p, perr := propagation.NewScope(cfg.Lab.AllowedCIDRs, cfg.Lab.ProtectedIPs)
	if perr != nil {
		logger.Error("build C2 lab policy", "err", perr)
		os.Exit(1)
	}
	policy := p
	apiSrv.Policy = p
	if len(cfg.Lab.AllowedCIDRs) > 0 {
		logger.Info("C2 lab policy enabled", "allowed_cidrs", cfg.Lab.AllowedCIDRs, "protected_ips", cfg.Lab.ProtectedIPs)
	} else {
		logger.Warn("C2 lab.allowed_cidrs is empty: control-plane policy denies all targets (fail closed); configure lab.allowed_cidrs to enable API/autopilot job creation")
	}
	if cfg.Artifacts.Dir != "" && fileExists(cfg.Artifacts.PublicKeyFile) {
		pub, err := artifacts.LoadPublicKey(cfg.Artifacts.PublicKeyFile)
		if err != nil {
			logger.Error("load artifact public key", "err", err)
			os.Exit(1)
		}
		artifactStore, err := artifacts.NewStore(cfg.Artifacts.Dir, pub, nil)
		if err != nil {
			logger.Error("open artifact store", "err", err)
			os.Exit(1)
		}
		apiSrv.Artifacts = artifactStore
		logger.Info("artifact store enabled", "dir", cfg.Artifacts.Dir)
	} else {
		logger.Warn("artifact store disabled: dir or public key file missing", "dir", cfg.Artifacts.Dir, "public_key_file", cfg.Artifacts.PublicKeyFile)
	}

	adminSrv := admin.NewServer(st, h, logger, cfg.AdminSSH.Listen, cfg.AdminSSH.HostKeyFile, cfg.AdminSSH.AuthorizedKeysFile)
	adminSrv.MaxSessions = cfg.AdminSSH.MaxSessions

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.Autopilot.Enabled {
		sched := autopilot.New(st, logger, cfg.Autopilot)
		sched.Policy = policy
		if len(cfg.Autopilot.CIDRs) > 0 {
			if scope, serr := propagation.NewScope(cfg.Autopilot.CIDRs, nil); serr == nil {
				if key := os.Getenv("SHODAN_API_KEY"); key != "" && len(cfg.Autopilot.ShodanQueries) > 0 {
					sched.Shodan = &automation.ShodanClient{APIKey: key, Scope: scope}
				}
				if id, sec := os.Getenv("CENSYS_API_ID"), os.Getenv("CENSYS_API_SECRET"); id != "" && sec != "" && len(cfg.Autopilot.CensysQueries) > 0 {
					sched.Censys = &automation.CensysClient{APIID: id, Secret: sec, Scope: scope}
				}
			} else {
				logger.Warn("autopilot discovery scope invalid", "err", serr)
			}
		}
		go func() {
			if err := sched.Run(ctx); err != nil {
				logger.Error("autopilot scheduler stopped", "err", err)
			}
		}()
		logger.Info("autopilot scheduler enabled", "cidrs", cfg.Autopilot.CIDRs, "interval_sec", cfg.Autopilot.IntervalSec, "check_only", cfg.Autopilot.CheckOnly, "follow_discovered_subnets", cfg.Autopilot.FollowDiscoveredSubnets)
	}

	services := []func(context.Context) error{
		func(ctx context.Context) error { return gw.ListenAndServe(ctx, cfg.Agent.Listen) },
		func(ctx context.Context) error { return apiSrv.ListenAndServe(ctx, cfg.API.Listen) },
		adminSrv.ListenAndServe,
	}
	if cfg.ToxNet.Enabled {
		tcfg := toxnet.Config{
			Store:             st,
			Hub:               h,
			Admins:            cfg.ToxNet.Admins,
			ReadOnlyAdmins:    cfg.ToxNet.ReadOnlyAdmins,
			RateLimitPerMin:   cfg.ToxNet.RateLimitPerMin,
			RateBurst:         cfg.ToxNet.RateBurst,
			RequireEnvelopeID: cfg.ToxNet.RequireEnvelopeID,
			Workers:           cfg.ToxNet.Workers,
			MaxReplyBytes:     cfg.ToxNet.MaxReplyBytes,
			TaskTTLSeconds:    cfg.ToxNet.TaskTTLSeconds,
			Logger:            logger.With("component", "toxnet"),
		}
		transportBin := cfg.ToxNet.TransportBin
		transportArgs := cfg.ToxNet.TransportArgs
		// Keep the transport-side friend allowlist aligned with both relay-side
		// roles. Appending last also overrides any stale value the operator may
		// have left in transport_args.
		if transportBin != "" {
			allowKeys := append(append([]string(nil), cfg.ToxNet.Admins...), cfg.ToxNet.ReadOnlyAdmins...)
			transportArgs = append(append([]string(nil), transportArgs...), "-allow-pubkeys", strings.Join(allowKeys, ","))
		}
		services = append(services, func(ctx context.Context) error {
			if transportBin != "" {
				return toxnet.RunWithTransport(ctx, tcfg, transportBin, transportArgs)
			}
			return toxnet.Run(ctx, tcfg, os.Stdin, os.Stdout)
		})
		logger.Info("toxnet operator channel enabled", "admins", len(cfg.ToxNet.Admins), "readonly_admins", len(cfg.ToxNet.ReadOnlyAdmins), "transport_bin", transportBin, "workers", cfg.ToxNet.Workers, "rate_limit_per_min", cfg.ToxNet.RateLimitPerMin, "rate_burst", cfg.ToxNet.RateBurst, "require_envelope_id", cfg.ToxNet.RequireEnvelopeID)
	}
	rpcCfg := cfg.PropagatorRPC
	if rpcCfg.Listen != "" && fileExists(rpcCfg.ServerCert) && fileExists(rpcCfg.ServerKey) && fileExists(rpcCfg.ClientCA) {
		rpcSrv := propagatorrpc.NewServer(st, logger, rpcCfg.Listen, rpcCfg.ServerCert, rpcCfg.ServerKey, rpcCfg.ClientCA)
		services = append(services, rpcSrv.ListenAndServe)
	} else {
		logger.Warn("propagator RPC disabled: server cert/key or client CA missing", "listen", rpcCfg.Listen)
	}
	errCh := make(chan error, len(services))
	for _, svc := range services {
		go func(fn func(context.Context) error) { errCh <- fn(ctx) }(svc)
	}
	logger.Info("c2 services started", "agent_listen", cfg.Agent.Listen, "api_listen", cfg.API.Listen, "admin_ssh_listen", cfg.AdminSSH.Listen)

	var firstErr error
	for i := 0; i < len(services); i++ {
		err := <-errCh
		if err != nil && firstErr == nil {
			firstErr = err
			logger.Error("service stopped with error", "err", err)
			stop()
		}
	}
	if firstErr != nil {
		os.Exit(1)
	}
	logger.Info("c2 stopped cleanly")
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
