package config

import (
	"strings"
	"testing"
)

func TestParseAutopilotSection(t *testing.T) {
	data := minimalConfig + `
[autopilot]
enabled = true
interval_sec = 30
cidrs = ["192.168.56.0/24"]
ports = [22, 80, 443]
check_only = false
max_exploit_attempts = 2
concurrency = 4
artifact_id = "agent-amd64"
name_prefix = "pipe"
follow_discovered_subnets = true
`
	cfg, err := Parse([]byte(data))
	if err != nil {
		t.Fatalf("parse autopilot: %v", err)
	}
	if !cfg.Autopilot.Enabled || cfg.Autopilot.IntervalSec != 30 || cfg.Autopilot.CheckOnly || cfg.Autopilot.Concurrency != 4 || !cfg.Autopilot.FollowDiscoveredSubnets || cfg.Autopilot.ArtifactID != "agent-amd64" {
		t.Fatalf("autopilot values wrong: %+v", cfg.Autopilot)
	}
	if len(cfg.Autopilot.Ports) != 3 || len(cfg.Autopilot.CIDRs) != 1 || cfg.Autopilot.NamePrefix != "pipe" {
		t.Fatalf("autopilot lists wrong: %+v", cfg.Autopilot)
	}
	// Enabled with no CIDRs must fail closed.
	bad := strings.Replace(data, `cidrs = ["192.168.56.0/24"]`, `cidrs = []`, 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "autopilot.cidrs is empty") {
		t.Fatalf("expected empty cidr error, got %v", err)
	}
	badCIDR := strings.Replace(data, `cidrs = ["192.168.56.0/24"]`, `cidrs = ["192.168.56.0/99"]`, 1)
	if _, err := Parse([]byte(badCIDR)); err == nil || !strings.Contains(err.Error(), "invalid autopilot cidr") {
		t.Fatalf("expected invalid cidr error, got %v", err)
	}
}
