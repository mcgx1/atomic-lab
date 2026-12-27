// Package config loads and validates Atomic-Lab TOML configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is the root C2 configuration.
type Config struct {
	Log           LogConfig          `toml:"log"`
	Database      DatabaseConfig     `toml:"database"`
	Agent         AgentConfig        `toml:"agent"`
	AdminSSH      AdminSSHConfig     `toml:"admin_ssh"`
	API           APIConfig          `toml:"api"`
	PropagatorRPC RPCConfig          `toml:"propagator_rpc"`
	Orchestrator  OrchestratorConfig `toml:"orchestrator"`
	Vault         VaultConfig        `toml:"vault"`
	Hub           HubConfig          `toml:"hub"`
	Lab           LabConfig          `toml:"lab"`
	Artifacts     ArtifactsConfig    `toml:"artifacts"`
	Autopilot     AutopilotConfig    `toml:"autopilot"`
}

type LogConfig struct {
	Level  string `toml:"level"`
	Format string `toml:"format"`
	File   string `toml:"file"`
}

type DatabaseConfig struct {
	Path string `toml:"path"`
}

type AgentConfig struct {
	Listen               string `toml:"listen"`
	TLSCert              string `toml:"tls_cert"`
	TLSKey               string `toml:"tls_key"`
	ClientCA             string `toml:"client_ca"`
	CertPinSHA256        string `toml:"cert_pin_sha256"`
	EnrollTokenTTLHours  int    `toml:"enroll_token_ttl_hours"`
	HeartbeatIntervalSec int    `toml:"heartbeat_interval_sec"`
	IdleTimeoutSec       int    `toml:"idle_timeout_sec"`
	MaxFrameBytes        int    `toml:"max_frame_bytes"`
	MaxAgents            int    `toml:"max_agents"`
	SendQueue            int    `toml:"send_queue"`
}

type AdminSSHConfig struct {
	Listen             string `toml:"listen"`
	HostKeyFile        string `toml:"host_key_file"`
	AuthorizedKeysFile string `toml:"authorized_keys_file"`
	MaxSessions        int    `toml:"max_sessions"`
}

type APIConfig struct {
	Listen               string `toml:"listen"`
	TLSCert              string `toml:"tls_cert"`
	TLSKey               string `toml:"tls_key"`
	ReadHeaderTimeoutSec int    `toml:"read_header_timeout_sec"`
	ReadTimeoutSec       int    `toml:"read_timeout_sec"`
	WriteTimeoutSec      int    `toml:"write_timeout_sec"`
	MaxBodyBytes         int64  `toml:"max_body_bytes"`
}

type RPCConfig struct {
	Listen     string `toml:"listen"`
	ClientCA   string `toml:"client_ca"`
	ServerCert string `toml:"server_cert"`
	ServerKey  string `toml:"server_key"`
}

type OrchestratorConfig struct {
	MaxActiveTasks  int `toml:"max_active_tasks"`
	TaskTimeoutSec  int `toml:"task_timeout_sec"`
	RequeueAfterSec int `toml:"requeue_after_sec"`
}

type VaultConfig struct {
	MasterKeyFile string `toml:"master_key_file"`
}

type HubConfig struct {
	MaxFrameBytes    int `toml:"max_frame_bytes"`
	WriteDeadlineSec int `toml:"write_deadline_sec"`
	ReadDeadlineSec  int `toml:"read_deadline_sec"`
}

type LabConfig struct {
	AllowedCIDRs     []string `toml:"allowed_cidrs"`
	ProtectedIPs     []string `toml:"protected_ips"`
	MaxTargetsPerJob int      `toml:"max_targets_per_job"`
	AutoExpand       bool     `toml:"auto_expand"`
}

type ArtifactsConfig struct {
	Dir            string `toml:"dir"`
	PublicKeyFile  string `toml:"public_key_file"`
	SigningKeyFile string `toml:"signing_key_file"`
}

// AutopilotConfig controls the lab-only C2 scheduler that continuously creates
// mode=auto propagation jobs for the configured lab CIDRs.
type AutopilotConfig struct {
	Enabled                 bool     `toml:"enabled"`
	IntervalSec             int      `toml:"interval_sec"`
	CIDRs                   []string `toml:"cidrs"`
	Ports                   []int    `toml:"ports"`
	PluginIDs               []string `toml:"plugin_ids"`
	CheckOnly               bool     `toml:"check_only"`
	MaxExploitAttempts      int      `toml:"max_exploit_attempts"`
	Concurrency             int      `toml:"concurrency"`
	ArtifactID              string   `toml:"artifact_id"`
	NamePrefix              string   `toml:"name_prefix"`
	FollowDiscoveredSubnets bool     `toml:"follow_discovered_subnets"`
	ShodanQueries           []string `toml:"shodan_queries"`
	CensysQueries           []string `toml:"censys_queries"`
	MaxTargets              int      `toml:"max_targets"`
	DiscoveryCacheSec       int      `toml:"discovery_cache_sec"`
	JobStaleSec             int      `toml:"job_stale_sec"`
	CallbackListen          string   `toml:"callback_listen"`
	CallbackAdvertiseHost   string   `toml:"callback_advertise_host"`
}

// Default returns sane loopback-only defaults.
func Default() *Config {
	c := &Config{}
	c.Log = LogConfig{Level: "info", Format: "json"}
	c.Database = DatabaseConfig{Path: "data/c2.sqlite3"}
	c.Agent = AgentConfig{
		Listen: "127.0.0.1:1995", HeartbeatIntervalSec: 30, IdleTimeoutSec: 90,
		MaxFrameBytes: 1 << 20, MaxAgents: 1000, SendQueue: 256,
	}
	c.AdminSSH = AdminSSHConfig{Listen: "127.0.0.1:2222", HostKeyFile: "certs/ssh_host_ed25519_key", AuthorizedKeysFile: "configs/admin_authorized_keys", MaxSessions: 16}
	c.API = APIConfig{Listen: "127.0.0.1:8443", ReadHeaderTimeoutSec: 5, ReadTimeoutSec: 15, WriteTimeoutSec: 30, MaxBodyBytes: 1 << 20}
	c.PropagatorRPC = RPCConfig{Listen: "127.0.0.1:7443"}
	c.Orchestrator = OrchestratorConfig{MaxActiveTasks: 100, TaskTimeoutSec: 300, RequeueAfterSec: 60}
	c.Vault = VaultConfig{MasterKeyFile: "secrets/vault.key"}
	c.Hub = HubConfig{MaxFrameBytes: 1 << 20, WriteDeadlineSec: 10, ReadDeadlineSec: 120}
	c.Lab = LabConfig{MaxTargetsPerJob: 4096, AutoExpand: false}
	c.Artifacts = ArtifactsConfig{Dir: "artifacts", PublicKeyFile: "secrets/artifact-signing.pub", SigningKeyFile: "secrets/artifact-signing.key"}
	c.Autopilot = AutopilotConfig{
		Enabled: false, IntervalSec: 60, CheckOnly: true, MaxExploitAttempts: 1, Concurrency: 8,
		NamePrefix: "auto-pipeline", MaxTargets: 8192, DiscoveryCacheSec: 300, JobStaleSec: 600,
		CallbackListen: "127.0.0.1:0", CallbackAdvertiseHost: "127.0.0.1",
		Ports: []int{22, 23, 80, 443, 8009, 9999, 6379, 2375, 8080, 8443, 8888, 2222},
	}
	return c
}

// Parse decodes TOML into defaults and rejects unknown keys.
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	md, err := toml.Decode(string(data), cfg)
	if err != nil {
		return nil, fmt.Errorf("config: decode: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("config: unknown keys: %s", strings.Join(keys, ", "))
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Load reads and parses a TOML config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return Parse(b)
}

func validateListen(name, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return fmt.Errorf("config: %s listen address is empty", name)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("config: %s listen %q: %w", name, addr, err)
	}
	return nil
}

// Validate performs structural validation; runtime TLS/files checks live in ValidateFiles.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config: nil")
	}
	switch strings.ToLower(c.Log.Level) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("config: invalid log level %q", c.Log.Level)
	}
	switch strings.ToLower(c.Log.Format) {
	case "json", "text":
	default:
		return fmt.Errorf("config: invalid log format %q", c.Log.Format)
	}
	if strings.TrimSpace(c.Database.Path) == "" {
		return errors.New("config: database path is empty")
	}
	if err := validateListen("agent", c.Agent.Listen); err != nil {
		return err
	}
	if err := validateListen("admin_ssh", c.AdminSSH.Listen); err != nil {
		return err
	}
	if err := validateListen("api", c.API.Listen); err != nil {
		return err
	}
	if err := validateListen("propagator_rpc", c.PropagatorRPC.Listen); err != nil {
		return err
	}
	if c.Agent.HeartbeatIntervalSec < 5 || c.Agent.HeartbeatIntervalSec > 3600 {
		return errors.New("config: agent heartbeat_interval_sec out of range")
	}
	if c.Agent.IdleTimeoutSec < c.Agent.HeartbeatIntervalSec {
		return errors.New("config: agent idle_timeout_sec must be >= heartbeat_interval_sec")
	}
	if c.Agent.MaxFrameBytes < 1024 || c.Agent.MaxFrameBytes > 16<<20 {
		return errors.New("config: agent max_frame_bytes out of range")
	}
	if c.Agent.MaxAgents < 1 || c.Agent.SendQueue < 1 {
		return errors.New("config: agent max_agents/send_queue must be positive")
	}
	if c.Hub.MaxFrameBytes < 1024 || c.Hub.MaxFrameBytes > 16<<20 {
		return errors.New("config: hub max_frame_bytes out of range")
	}
	if c.API.MaxBodyBytes < 0 || c.API.MaxBodyBytes > 64<<20 {
		return errors.New("config: api max_body_bytes out of range")
	}
	if c.API.ReadHeaderTimeoutSec < 1 || c.API.ReadTimeoutSec < 1 || c.API.WriteTimeoutSec < 1 {
		return errors.New("config: api timeouts must be positive")
	}
	if c.Orchestrator.MaxActiveTasks < 1 || c.Orchestrator.TaskTimeoutSec < 1 {
		return errors.New("config: orchestrator limits out of range")
	}
	if c.AdminSSH.MaxSessions < 1 {
		return errors.New("config: admin_ssh max_sessions out of range")
	}
	for _, cidr := range c.Lab.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("config: invalid allowed_cidrs entry %q: %w", cidr, err)
		}
	}
	for _, ip := range c.Lab.ProtectedIPs {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("config: invalid protected_ips entry %q", ip)
		}
	}
	if c.Lab.MaxTargetsPerJob < 1 || c.Lab.MaxTargetsPerJob > 1<<20 {
		return errors.New("config: lab max_targets_per_job out of range")
	}
	if c.Autopilot.Enabled {
		if len(c.Autopilot.CIDRs) == 0 {
			return errors.New("config: autopilot enabled but autopilot.cidrs is empty")
		}
		for _, cidr := range c.Autopilot.CIDRs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("config: invalid autopilot cidr %q: %w", cidr, err)
			}
		}
		if c.Autopilot.IntervalSec < 1 || c.Autopilot.IntervalSec > 24*3600 {
			return errors.New("config: autopilot interval_sec out of range")
		}
		for _, p := range c.Autopilot.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("config: invalid autopilot port %d", p)
			}
		}
		if c.Autopilot.Concurrency < 0 || c.Autopilot.Concurrency > 100 {
			return errors.New("config: autopilot concurrency out of range")
		}
		if c.Autopilot.MaxExploitAttempts < 0 || c.Autopilot.MaxExploitAttempts > 10 {
			return errors.New("config: autopilot max_exploit_attempts out of range")
		}
		if c.Autopilot.MaxTargets < 1 || c.Autopilot.MaxTargets > 1<<20 {
			return errors.New("config: autopilot max_targets out of range")
		}
		if c.Autopilot.DiscoveryCacheSec < 0 || c.Autopilot.DiscoveryCacheSec > 86400 {
			return errors.New("config: autopilot discovery_cache_sec out of range")
		}
		if c.Autopilot.JobStaleSec < 30 || c.Autopilot.JobStaleSec > 86400 {
			return errors.New("config: autopilot job_stale_sec out of range")
		}
	}
	return nil
}

// ValidateFiles checks that runtime files referenced by enabled listeners exist.
func (c *Config) ValidateFiles() error {
	for name, p := range map[string]string{
		"database directory": c.Database.Path,
	} {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("config: %s empty", name)
		}
	}
	required := map[string]string{
		"agent tls_cert":                 c.Agent.TLSCert,
		"agent tls_key":                  c.Agent.TLSKey,
		"api tls_cert":                   c.API.TLSCert,
		"api tls_key":                    c.API.TLSKey,
		"admin_ssh host_key_file":        c.AdminSSH.HostKeyFile,
		"admin_ssh authorized_keys_file": c.AdminSSH.AuthorizedKeysFile,
	}
	for name, p := range required {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("config: %s is empty", name)
		}
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("config: %s %q: %w", name, p, err)
		}
	}
	return nil
}
