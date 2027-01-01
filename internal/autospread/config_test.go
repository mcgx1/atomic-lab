package autospread

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func intPtr(v int) *int { return &v }

func baseTestConfig() Config {
	return Config{
		Enabled:        true,
		AllowedCIDRs:   []string{"127.0.0.1/32"},
		Ports:          []int{22},
		Protocols:      []string{"ssh"},
		IntervalSec:    1,
		CredentialMode: "explicit",
		Credentials:    []ExplicitCredential{{Username: "labuser", Password: "labpass"}},
		Artifact:       ArtifactSpec{Default: "artifact.bin"},
		MaxConcurrency: 1,
	}
}

func writeAutospreadJSON(t *testing.T, dir, name string, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfigDefaultsAndArtifactSelection(t *testing.T) {
	dir := t.TempDir()
	raw := `{
		"enabled": true,
		"allowed_cidrs": ["127.0.0.0/8"],
		"artifact": {"amd64": "payload-amd64", "arm64": "payload-arm64", "default": "payload-default"}
	}`
	path := filepath.Join(dir, "autospread.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSec != DefaultIntervalSec || cfg.intervalJitter() != DefaultIntervalJitterPercent {
		t.Fatalf("interval defaults wrong: interval=%v jitter=%d", cfg.IntervalSec, cfg.intervalJitter())
	}
	if cfg.ScanTimeoutMS != DefaultScanTimeoutMS || cfg.StartTimeoutMS != DefaultStartTimeoutMS || cfg.TargetTimeoutSec != DefaultTargetTimeoutSec {
		t.Fatalf("timeout defaults wrong: %+v", cfg)
	}
	if cfg.MaxConcurrency != DefaultMaxConcurrency || cfg.MaxTargetsPerRound != DefaultMaxTargetsPerRound {
		t.Fatalf("concurrency defaults wrong: %+v", cfg)
	}
	if cfg.RetryCooldownSec != DefaultRetryCooldownSec || cfg.MaxRetryCooldownSec != DefaultMaxRetryCooldownSec {
		t.Fatalf("cooldown defaults wrong: %+v", cfg)
	}
	if cfg.RemotePath != DefaultRemotePath || cfg.StartCmd != DefaultStartCmd {
		t.Fatalf("remote path/start cmd defaults wrong: path=%q cmd=%q", cfg.RemotePath, cfg.StartCmd)
	}
	if strings.Join(cfg.Protocols, ",") != "ssh,telnet" {
		t.Fatalf("protocol defaults=%v", cfg.Protocols)
	}
	if len(cfg.Ports) != 3 || cfg.Ports[0] != 22 || cfg.Ports[1] != 23 || cfg.Ports[2] != 2323 {
		t.Fatalf("port defaults=%v", cfg.Ports)
	}
	if cfg.CredentialMode != "builtin" {
		t.Fatalf("credential mode default=%q", cfg.CredentialMode)
	}
	for arch, want := range map[string]string{"amd64": "payload-amd64", "arm64": "payload-arm64", "386": "payload-default"} {
		got, err := cfg.Artifact.Resolve(arch)
		if err != nil || got != want {
			t.Fatalf("artifact resolve(%s)=%q err=%v want %q", arch, got, err, want)
		}
	}
	// A single string artifact form is also accepted.
	var spec ArtifactSpec
	if err := json.Unmarshal([]byte(`"single.bin"`), &spec); err != nil {
		t.Fatal(err)
	}
	if got, err := spec.Resolve("amd64"); err != nil || got != "single.bin" {
		t.Fatalf("single artifact resolve=%q err=%v", got, err)
	}
}

func TestConfigRejectsUnsafeOrInvalidValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"missing allowed_cidrs", func(c *Config) { c.AllowedCIDRs = nil }},
		{"public CIDR default denied", func(c *Config) { c.AllowedCIDRs = []string{"8.8.8.0/24"} }},
		{"partly public CIDR denied", func(c *Config) { c.AllowedCIDRs = []string{"172.0.0.0/8"} }},
		{"ipv6 denied", func(c *Config) { c.AllowedCIDRs = []string{"::1/128"} }},
		{"invalid CIDR", func(c *Config) { c.AllowedCIDRs = []string{"not-a-cidr"} }},
		{"invalid protected IP", func(c *Config) { c.ProtectedIPs = []string{"not-an-ip"} }},
		{"invalid remote path", func(c *Config) { c.RemotePath = "/tmp/.a b;id" }},
		{"relative remote path", func(c *Config) { c.RemotePath = "tmp/.a" }},
		{"start cmd missing placeholder", func(c *Config) { c.StartCmd = "nohup /tmp/.a &" }},
		{"start cmd missing remote_config placeholder", func(c *Config) {
			c.StartCmd = "chmod 0700 {{remote_path}}; nohup {{remote_path}} -autospread-config /tmp/.a.json &"
		}},
		{"start cmd does not pass autospread config", func(c *Config) {
			c.StartCmd = "chmod 0600 {{remote_config}}; chmod 0700 {{remote_path}}; nohup {{remote_path}} >/dev/null 2>&1 &"
		}},
		{"start cmd newline", func(c *Config) { c.StartCmd = "chmod 700 {{remote_path}}\nnohup {{remote_path}} &" }},
		{"unsupported protocol", func(c *Config) { c.Protocols = []string{"http"} }},
		{"ambiguous custom port with two protocols", func(c *Config) {
			c.Ports = []int{8023}
			c.Protocols = []string{"ssh", "telnet"}
		}},
		{"bad port", func(c *Config) { c.Ports = []int{0} }},
		{"unknown credential mode", func(c *Config) { c.CredentialMode = "magic" }},
		{"explicit without creds", func(c *Config) { c.CredentialMode = "explicit"; c.Credentials = nil }},
		{"empty explicit password", func(c *Config) { c.Credentials[0].Password = "" }},
		{"negative interval", func(c *Config) { c.IntervalSec = -1 }},
		{"jitter out of range", func(c *Config) { c.IntervalJitterPct = intPtr(101) }},
		{"max concurrency too high", func(c *Config) { c.MaxConcurrency = 65 }},
		{"max targets too high", func(c *Config) { c.MaxTargetsPerRound = 4097 }},
		{"cooldown max below base", func(c *Config) { c.RetryCooldownSec = 10; c.MaxRetryCooldownSec = 5 }},
		{"artifact absent", func(c *Config) { c.Artifact = ArtifactSpec{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseTestConfig()
			tc.mutate(&cfg)
			if err := cfg.Normalize(); err == nil {
				t.Fatalf("%s: Normalize accepted invalid config: %+v", tc.name, cfg)
			}
		})
	}

	// Explicit operator override permits a non-private lab range, but only
	// when the option is present and the CIDR is still valid IPv4.
	cfg := baseTestConfig()
	cfg.AllowedCIDRs = []string{"198.51.100.0/30"}
	cfg.AllowNonPrivateCIDRs = true
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("explicit non-private override rejected: %v", err)
	}
}

func TestConfigPortProtocolMapping(t *testing.T) {
	cfg := baseTestConfig()
	cfg.Ports = []int{22, 23, 2323, 2222, 8023}
	cfg.Protocols = []string{"ssh", "telnet"}
	if err := cfg.Normalize(); err == nil {
		// 8023 is unknown while two protocols are allowed -> fail closed.
		t.Fatal("ambiguous custom port with two protocols should be rejected")
	}

	cfg = baseTestConfig()
	cfg.Ports = []int{22, 23, 2323, 2222}
	cfg.Protocols = []string{"ssh", "telnet"}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	pp, err := cfg.portProtocols()
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, x := range pp {
		got[x.port] = x.protocol
	}
	if got[22] != "ssh" || got[2222] != "ssh" || got[23] != "telnet" || got[2323] != "telnet" {
		t.Fatalf("mapping=%v", got)
	}

	// With exactly one configured protocol, unknown custom ports inherit it.
	cfg = baseTestConfig()
	cfg.Ports = []int{22, 2200}
	cfg.Protocols = []string{"ssh"}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	pp, _ = cfg.portProtocols()
	if len(pp) != 2 || pp[0].protocol != "ssh" || pp[1].protocol != "ssh" {
		t.Fatalf("single-protocol custom port mapping=%v", pp)
	}
}

func TestLoadConfigStrictDecodeAndNoSecretInErrors(t *testing.T) {
	dir := t.TempDir()
	badUnknown := filepath.Join(dir, "unknown.json")
	_ = os.WriteFile(badUnknown, []byte(`{"enabled":true,"allowed_cidrs":["127.0.0.1/32"],"artifact":"a","typo_field":1}`), 0o600)
	if _, err := LoadConfig(badUnknown); err == nil {
		t.Fatal("unknown field should be rejected")
	}
	badTrailing := filepath.Join(dir, "trailing.json")
	_ = os.WriteFile(badTrailing, []byte(`{"enabled":true,"allowed_cidrs":["127.0.0.1/32"],"artifact":"a"} {}`), 0o600)
	if _, err := LoadConfig(badTrailing); err == nil {
		t.Fatal("trailing JSON should be rejected")
	}

	cfg := baseTestConfig()
	cfg.CredentialMode = "explicit"
	cfg.Credentials = []ExplicitCredential{{Username: "user", Password: "SECRET-PASSWORD-MUST-NOT-LEAK\x00"}}
	err := cfg.Normalize()
	if err == nil {
		t.Fatal("control chars in credential should be rejected")
	}
	if strings.Contains(err.Error(), "SECRET-PASSWORD-MUST-NOT-LEAK") {
		t.Fatalf("validation error leaked password: %v", err)
	}
}

func TestRenderStartCommandQuotesRemotePath(t *testing.T) {
	got := renderStartCommand(DefaultStartCmd, "/tmp/.a", "/tmp/.a.json")
	want := "chmod 0600 '/tmp/.a.json'; chmod 0700 '/tmp/.a'; nohup '/tmp/.a' -autospread-config '/tmp/.a.json' >/dev/null 2>&1 & echo $!"
	if got != want {
		t.Fatalf("rendered start cmd=%q want %q", got, want)
	}
	if !strings.Contains(got, "nohup") || !strings.Contains(got, ">/dev/null 2>&1 &") || !strings.Contains(got, "-autospread-config '/tmp/.a.json'") {
		t.Fatalf("default start cmd missing recursion/noop/redirection: %q", got)
	}
}

func TestExampleConfigIsValidAndDisabledByDefault(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join("..", "..", "configs", "autospread.example.json"))
	if err != nil {
		t.Fatalf("example config failed strict load/validation: %v", err)
	}
	if cfg.Enabled {
		t.Fatal("example config must be disabled by default")
	}
	if _, err := cfg.ResolveArtifactPath("amd64"); err != nil {
		t.Fatalf("example amd64 artifact path does not resolve: %v", err)
	}
	if _, err := cfg.Artifact.Resolve("arm64"); err != nil {
		t.Fatalf("example arm64 artifact mapping missing: %v", err)
	}
}

func TestNewRunnerIsDisabledUnlessExplicitlyEnabled(t *testing.T) {
	cfg := baseTestConfig()
	cfg.Enabled = false
	if _, err := NewRunner(cfg, Options{LocalIPs: []string{}}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled config error=%v, want ErrDisabled", err)
	}
	cfg.Enabled = true
	cfg.Artifact = ArtifactSpec{ByArch: map[string]string{"amd64": "does-not-exist"}}
	if _, err := NewRunner(cfg, Options{GOARCH: "amd64", LocalIPs: []string{}}); err == nil {
		t.Fatal("missing selected artifact should fail setup")
	}
	cfg.Artifact = ArtifactSpec{ByArch: map[string]string{"amd64": "does-not-exist"}}
	if _, err := NewRunner(cfg, Options{GOARCH: "arm64", LocalIPs: []string{}}); err == nil {
		t.Fatal("missing architecture mapping without default should fail setup")
	}
}
