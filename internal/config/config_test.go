package config

import (
	"fmt"
	"strings"
	"testing"
)

const minimalConfig = `
[log]
level = "debug"
format = "text"

[database]
path = "data/test.sqlite3"

[agent]
listen = "127.0.0.1:1995"
heartbeat_interval_sec = 20
idle_timeout_sec = 60
max_frame_bytes = 1048576
max_agents = 50
send_queue = 32

[admin_ssh]
listen = "127.0.0.1:2222"

[api]
listen = "127.0.0.1:8443"

[propagator_rpc]
listen = "127.0.0.1:7443"

[lab]
allowed_cidrs = ["192.168.56.0/24", "127.0.0.0/8"]
protected_ips = ["192.168.56.10"]
max_targets_per_job = 256
`

func TestParseValidAndDefaults(t *testing.T) {
	cfg, err := Parse([]byte(minimalConfig))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.Log.Level != "debug" || cfg.Agent.MaxAgents != 50 || cfg.Lab.MaxTargetsPerJob != 256 {
		t.Fatalf("values not applied: %+v", cfg)
	}
	if cfg.Agent.SendQueue != 32 || cfg.API.ReadTimeoutSec != 15 || cfg.Hub.WriteDeadlineSec != 10 {
		t.Fatalf("defaults missing: %+v", cfg)
	}
	if len(cfg.Lab.AllowedCIDRs) != 2 || len(cfg.Lab.ProtectedIPs) != 1 {
		t.Fatalf("lab lists wrong: %+v", cfg.Lab)
	}
}

func TestParseRejectsUnknownKeys(t *testing.T) {
	bad := strings.Replace(minimalConfig, `level = "debug"`, "level = \"debug\"\nsurprise = true", 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("expected unknown key error, got %v", err)
	}
}

func TestParseRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
	}{
		{"bad log level", `level = "debug"`, `level = "verbose"`},
		{"bad format", `format = "text"`, `format = "xml"`},
		{"bad heartbeat", `heartbeat_interval_sec = 20`, `heartbeat_interval_sec = 1`},
		{"idle below heartbeat", `idle_timeout_sec = 60`, `idle_timeout_sec = 10`},
		{"bad cidr", `"192.168.56.0/24"`, `"192.168.56.0/99"`},
		{"bad protected ip", `"192.168.56.10"`, `"not-an-ip"`},
		{"bad listen", `listen = "127.0.0.1:8443"`, `listen = "127.0.0.1"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(strings.Replace(minimalConfig, tc.old, tc.new, 1))); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestToxNetConfigDefaultsAndValidation(t *testing.T) {
	cfg, err := Parse([]byte(minimalConfig))
	if err != nil {
		t.Fatalf("parse minimal: %v", err)
	}
	if cfg.ToxNet.Enabled || cfg.ToxNet.Workers != 8 || cfg.ToxNet.MaxReplyBytes != 32<<10 || cfg.ToxNet.TaskTTLSeconds != 300 ||
		cfg.ToxNet.RateLimitPerMin != 30 || cfg.ToxNet.RateBurst != 10 || cfg.ToxNet.RequireEnvelopeID ||
		len(cfg.ToxNet.ReadOnlyAdmins) != 0 {
		t.Fatalf("unexpected toxnet defaults: %+v", cfg.ToxNet)
	}
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const readonlyKey = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	enabled := minimalConfig + `
[toxnet]
enabled = true
admins = ["0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"]
readonly_admins = ["` + readonlyKey + `"]
transport_bin = "C:/tools/tox-transport.exe"
transport_args = ["-savedata", "data/tox.data"]
workers = 4
max_reply_bytes = 4096
task_ttl_sec = 120
rate_limit_per_min = 120
rate_burst = 20
require_envelope_id = true
`
	cfg, err = Parse([]byte(enabled))
	if err != nil {
		t.Fatalf("parse enabled: %v", err)
	}
	if !cfg.ToxNet.Enabled || len(cfg.ToxNet.Admins) != 1 || cfg.ToxNet.Workers != 4 || len(cfg.ToxNet.TransportArgs) != 2 {
		t.Fatalf("toxnet values not applied: %+v", cfg.ToxNet)
	}
	if len(cfg.ToxNet.ReadOnlyAdmins) != 1 || cfg.ToxNet.ReadOnlyAdmins[0] != readonlyKey {
		t.Fatalf("toxnet readonly_admins not applied: %+v", cfg.ToxNet)
	}
	if cfg.ToxNet.RateLimitPerMin != 120 || cfg.ToxNet.RateBurst != 20 || !cfg.ToxNet.RequireEnvelopeID {
		t.Fatalf("toxnet policy values not applied: %+v", cfg.ToxNet)
	}
	badCases := []struct {
		name string
		body string
	}{
		{"enabled without admins", "[toxnet]\nenabled = true\n"},
		{"short admin", "[toxnet]\nadmins = [\"abcd\"]\n"},
		{"non-hex admin", "[toxnet]\nadmins = [\"" + strings.Repeat("z", 64) + "\"]\n"},
		{"duplicate admin", "[toxnet]\nadmins = [\"" + key + "\", \"" + key + "\"]\n"},
		{"short readonly admin", "[toxnet]\nreadonly_admins = [\"abcd\"]\n"},
		{"non-hex readonly admin", "[toxnet]\nreadonly_admins = [\"" + strings.Repeat("z", 64) + "\"]\n"},
		{"duplicate readonly admin", "[toxnet]\nreadonly_admins = [\"" + readonlyKey + "\", \"" + readonlyKey + "\"]\n"},
		{"overlap admin readonly", "[toxnet]\nadmins = [\"" + key + "\"]\nreadonly_admins = [\"" + strings.ToUpper(key) + "\"]\n"},
		{"workers high", "[toxnet]\nworkers = 65\n"},
		{"reply low", "[toxnet]\nmax_reply_bytes = 10\n"},
		{"ttl high", "[toxnet]\ntask_ttl_sec = 86401\n"},
		{"rate limit low", "[toxnet]\nrate_limit_per_min = 0\n"},
		{"rate limit high", "[toxnet]\nrate_limit_per_min = 601\n"},
		{"rate burst low", "[toxnet]\nrate_burst = 0\n"},
		{"rate burst high", "[toxnet]\nrate_burst = 1001\n"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(minimalConfig + "\n" + tc.body)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	var many []string
	for i := 0; i < 65; i++ {
		many = append(many, fmt.Sprintf("%q", fmt.Sprintf("%064x", i)))
	}
	if _, err := Parse([]byte(minimalConfig + "\n[toxnet]\nadmins = [" + strings.Join(many, ",") + "]\n")); err == nil {
		t.Fatal("expected error for more than 64 admins")
	}
	if _, err := Parse([]byte(minimalConfig + "\n[toxnet]\nadmins = [" + strings.Join(many[:33], ",") + "]\nreadonly_admins = [" + strings.Join(many[33:], ",") + "]\n")); err == nil {
		t.Fatal("expected error for more than 64 combined admins and readonly_admins")
	}
	// A read-only-only channel is valid: it can serve read commands and denies
	// every mutation because no full admin is configured.
	if _, err := Parse([]byte(minimalConfig + "\n[toxnet]\nenabled = true\nreadonly_admins = [\"" + readonlyKey + "\"]\n")); err != nil {
		t.Fatalf("readonly-only channel rejected: %v", err)
	}
}
