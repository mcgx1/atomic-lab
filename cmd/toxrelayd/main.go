// Command toxrelayd is the standalone stdin/stdout JSONL control-plane bridge
// for ToxNetV2. It shares C2's SQLite database and relies on agents leasing
// queued assignments on their next TaskPoll or registration. Live hub push is
// only possible in-process; wire internal/toxnet's HubNotifier from cmd/c2 for
// immediate delivery.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"atomic-lab/internal/store"
	"atomic-lab/internal/toxnet"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toxrelayd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "data/c2.sqlite3", "path to the SQLite database shared with C2")
	storeAlias := fs.String("store", "data/c2.sqlite3", "alias for -db; if both are set they must match (only SQLite is supported)")
	adminsFlag := fs.String("admins", "", "comma-separated 64-hex Tox public keys allowed to run commands; empty denies all")
	readonlyAdminsFlag := fs.String("readonly-admins", "", "comma-separated 64-hex Tox public keys limited to help/stats/list/tasks")
	rateLimitPerMin := fs.Int("rate-limit-per-min", toxnet.DefaultRateLimitPerMin, "per-admin sustained command rate per minute (1-600)")
	rateBurst := fs.Int("rate-burst", toxnet.DefaultRateBurst, "per-admin command burst allowance (1-1000)")
	requireEnvelopeID := fs.Bool("require-envelope-id", false, "require {\"id\":\"...\",\"cmd\":\"...\"} envelopes for exec/mass/masslinux/masswin/cancel")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn, error")
	maxReply := fs.Int("max-reply-bytes", toxnet.DefaultMaxReplyBytes, "maximum total reply size in bytes (chunks are capped at 1200 bytes)")
	workers := fs.Int("workers", toxnet.DefaultWorkers, "number of concurrent command workers (1-64)")
	taskTTL := fs.Int("task-ttl-sec", toxnet.DefaultTaskTTLSeconds, "default task lifetime in seconds")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *workers < 1 || *workers > toxnet.MaxWorkers {
		fmt.Fprintf(stderr, "toxrelayd: -workers must be between 1 and %d\n", toxnet.MaxWorkers)
		return 2
	}
	if *maxReply < 1 {
		fmt.Fprintln(stderr, "toxrelayd: -max-reply-bytes must be positive")
		return 2
	}
	if *taskTTL < 1 || *taskTTL > 86400 {
		fmt.Fprintln(stderr, "toxrelayd: -task-ttl-sec must be between 1 and 86400")
		return 2
	}
	if *rateLimitPerMin < 1 || *rateLimitPerMin > toxnet.MaxRateLimitPerMin {
		fmt.Fprintf(stderr, "toxrelayd: -rate-limit-per-min must be between 1 and %d\n", toxnet.MaxRateLimitPerMin)
		return 2
	}
	if *rateBurst < 1 || *rateBurst > toxnet.MaxRateBurst {
		fmt.Fprintf(stderr, "toxrelayd: -rate-burst must be between 1 and %d\n", toxnet.MaxRateBurst)
		return 2
	}

	db := *dbPath
	seenDB, seenStore := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "db":
			seenDB = true
		case "store":
			seenStore = true
		}
	})
	if seenStore && !seenDB {
		db = *storeAlias
	} else if seenStore && seenDB && *storeAlias != *dbPath {
		fmt.Fprintln(stderr, "toxrelayd: -store and -db are aliases for the same SQLite path and must match")
		return 2
	}
	if strings.TrimSpace(db) == "" {
		fmt.Fprintln(stderr, "toxrelayd: database path must not be empty")
		return 2
	}

	level := parseLevel(*logLevel)
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level})).With("component", "toxrelayd")
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	admins := splitAdmins(*adminsFlag)
	readonlyAdmins := splitAdmins(*readonlyAdminsFlag)

	st, err := store.Open(db)
	if err != nil {
		logger.Error("open database", "err", err, "db", db)
		return 1
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		logger.Error("migrate database", "err", err, "db", db)
		return 1
	}

	cfg := toxnet.Config{
		Store:             st,
		Admins:            admins,
		ReadOnlyAdmins:    readonlyAdmins,
		RateLimitPerMin:   *rateLimitPerMin,
		RateBurst:         *rateBurst,
		RequireEnvelopeID: *requireEnvelopeID,
		Workers:           *workers,
		MaxReplyBytes:     *maxReply,
		TaskTTLSeconds:    *taskTTL,
		Logger:            logger,
	}
	logger.Info("toxrelayd starting", "db", db, "admins", len(admins), "readonly_admins", len(readonlyAdmins), "workers", *workers, "max_reply_bytes", *maxReply, "task_ttl_sec", *taskTTL, "rate_limit_per_min", *rateLimitPerMin, "rate_burst", *rateBurst, "require_envelope_id", *requireEnvelopeID)
	logger.Info("toxrelayd standalone mode: live hub push is unavailable; assignments are delivered on the next agent TaskPoll or registration")

	if err := toxnet.Run(ctx, cfg, stdin, stdout); err != nil {
		logger.Error("toxrelayd stopped with error", "err", err)
		return 1
	}
	logger.Info("toxrelayd stopped cleanly")
	return 0
}

func splitAdmins(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
