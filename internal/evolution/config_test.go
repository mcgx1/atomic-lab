package evolution

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigAndPartialOverlay(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	partial := []byte(`{
		"policy":{"max_generations":3,"max_agents_per_generation":1},
		"selector":{"strategy":"ucb1","window_size":12},
		"c2":{"enabled":false,"timeout_seconds":4}
	}`)
	got, err := DecodeConfigStrict(partial)
	if err != nil {
		t.Fatalf("partial overlay: %v", err)
	}
	if got.Schema != ConfigSchema {
		t.Fatal("omitted schema should retain default")
	}
	if got.Policy.ExecutionMode != "dry-run" || got.Policy.MaxGenerations != 3 || got.Policy.MaxAgentsPerGeneration != 1 {
		t.Fatalf("policy overlay mismatch: %+v", got.Policy)
	}
	if got.Selector.Strategy != "ucb1" || got.Selector.WindowSize != 12 || got.Selector.PriorAlpha != 1 || got.Selector.BaselineProbability != 0.10 {
		t.Fatalf("selector overlay did not preserve omitted defaults: %+v", got.Selector)
	}
	if got.C2.TimeoutSeconds != 4 || got.C2.BaseURL != "https://127.0.0.1:8443" || got.C2.TokenEnv != "ATOMIC_C2_API_TOKEN" {
		t.Fatalf("c2 overlay did not preserve defaults: %+v", got.C2)
	}
}

func TestConfigRejectsUnsafeOrUnknownValues(t *testing.T) {
	for name, body := range map[string]string{
		"live execute":       `{"policy":{"execution_mode":"execute"}}`,
		"unknown policy key": `{"policy":{"max_generations":4,"raw_ldflags":"-w"}}`,
		"unknown top key":    `{"api_token":"should-not-be-a-config-field"}`,
		"raw token in c2":    `{"c2":{"token":"inline-secret"}}`,
		"invalid strategy":   `{"selector":{"strategy":"greedy"}}`,
		"zero window":        `{"selector":{"window_size":0}}`,
		"nan-ish prior":      `{"selector":{"prior_alpha":0}}`,
		"bad c2 scheme":      `{"c2":{"base_url":"http://127.0.0.1:8443"}}`,
		"wrong schema":       `{"schema":"other"}`,
		"trailing json":      `{"policy":{"max_generations":3}} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeConfigStrict([]byte(body)); err == nil {
				t.Fatal("unsafe config accepted")
			}
		})
	}
}

func TestLoadConfigFileAndMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"policy":{"max_generations":2}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.MaxGenerations != 2 || cfg.Selector.Strategy != StrategyThompson {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}
	_, err = LoadConfig(filepath.Join(dir, "missing.json"))
	if err == nil || !strings.Contains(err.Error(), "read") {
		t.Fatalf("missing config should error, got %v", err)
	}
}
