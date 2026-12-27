package config

import (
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
