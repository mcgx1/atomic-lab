package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func parseMySQLDSNForTest(dsn string) (*mysql.Config, error) {
	return mysql.ParseDSN(dsn)
}

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func requiredDBEnv() map[string]string {
	return map[string]string{
		"MIRAI_DB_USER":     "mirai",
		"MIRAI_DB_PASSWORD": "s3cr3t-pass",
		"MIRAI_DB_NAME":     "mirai",
	}
}

func testConfig(t *testing.T) *Config {
	t.Helper()
	cfg, err := LoadConfig(nil, envMap(requiredDBEnv()))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

func TestLoadConfigDefaultsAreLoopbackAndMissingDBCredentialsFail(t *testing.T) {
	cfg, err := LoadConfig(nil, envMap(requiredDBEnv()))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.AdminListen != "127.0.0.1:23" {
		t.Errorf("AdminListen = %q, want 127.0.0.1:23", cfg.AdminListen)
	}
	if cfg.APIListen != "127.0.0.1:101" {
		t.Errorf("APIListen = %q, want 127.0.0.1:101", cfg.APIListen)
	}
	if cfg.MaxAttackDuration != 300 {
		t.Errorf("MaxAttackDuration = %d, want 300", cfg.MaxAttackDuration)
	}
	if cfg.MaxConcurrentAttacks != 4 {
		t.Errorf("MaxConcurrentAttacks = %d, want 4", cfg.MaxConcurrentAttacks)
	}
	if cfg.MaxBots != 100000 || cfg.MaxBotsPerAttack != 100000 {
		t.Errorf("MaxBots/MaxBotsPerAttack = %d/%d, want 100000/100000", cfg.MaxBots, cfg.MaxBotsPerAttack)
	}
	parsed, err := parseMySQLDSNForTest(cfg.dbDSN)
	if err != nil {
		t.Fatalf("generated DSN does not parse: %v", err)
	}
	if parsed.Addr != "127.0.0.1:3306" || parsed.User != "mirai" || parsed.Passwd != "s3cr3t-pass" || parsed.DBName != "mirai" {
		t.Errorf("unexpected generated DSN fields: addr=%q user=%q db=%q", parsed.Addr, parsed.User, parsed.DBName)
	}

	_, err = LoadConfig(nil, envMap(map[string]string{}))
	if err == nil {
		t.Fatal("LoadConfig with no DB settings succeeded, want error")
	}
	for _, name := range []string{"MIRAI_DB_USER", "MIRAI_DB_PASSWORD", "MIRAI_DB_NAME"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not mention %s", err, name)
		}
	}
	if strings.Contains(err.Error(), "root") {
		t.Errorf("error %q mentions insecure default root", err)
	}
}

func TestLoadConfigDSNPrecedenceAndValidation(t *testing.T) {
	env := requiredDBEnv()
	env["MIRAI_DB_DSN"] = "dsnuser:dsnpass@tcp(10.0.0.5:3307)/labdb"
	cfg, err := LoadConfig(nil, envMap(env))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.dbDSN != env["MIRAI_DB_DSN"] {
		t.Errorf("DSN env was not used")
	}

	flagDSN := "flaguser:flagpass@tcp(10.0.0.6:3308)/flagdb"
	cfg, err = LoadConfig([]string{"-db-dsn", flagDSN}, envMap(env))
	if err != nil {
		t.Fatalf("LoadConfig with -db-dsn: %v", err)
	}
	if cfg.dbDSN != flagDSN {
		t.Errorf("-db-dsn did not override MIRAI_DB_DSN")
	}

	for _, bad := range []string{"not-a-dsn", "user:pass@tcp(127.0.0.1:3306)/"} {
		_, err := LoadConfig(nil, envMap(map[string]string{"MIRAI_DB_DSN": bad}))
		if err == nil {
			t.Errorf("DSN %q accepted, want error", bad)
		}
		if err != nil && strings.Contains(err.Error(), "pass") {
			t.Errorf("DSN error leaked password: %v", err)
		}
	}
}

func TestLoadConfigFlagsOverrideEnvironment(t *testing.T) {
	env := requiredDBEnv()
	env["MIRAI_ADMIN_LISTEN"] = "127.0.0.1:2222"
	env["MIRAI_API_LISTEN"] = "127.0.0.1:2223"
	env["MIRAI_MAX_ATTACK_DURATION"] = "200"
	env["MIRAI_MAX_CONCURRENT_ATTACKS"] = "9"
	env["MIRAI_MAX_BOTS"] = "900"
	env["MIRAI_MAX_BOTS_PER_ATTACK"] = "90"
	args := []string{
		"-admin-listen", "127.0.0.1:2323",
		"-api-listen", "127.0.0.1:10101",
		"-max-attack-duration", "60",
		"-max-concurrent-attacks", "2",
		"-max-bots", "500",
		"-max-bots-per-attack", "50",
		"-prompt-file", "custom-prompt.txt",
		"-init-schema",
		"-schema-file", "custom-schema.sql",
	}
	cfg, err := LoadConfig(args, envMap(env))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.AdminListen != "127.0.0.1:2323" || cfg.APIListen != "127.0.0.1:10101" {
		t.Errorf("listen flags not applied: %q %q", cfg.AdminListen, cfg.APIListen)
	}
	if cfg.MaxAttackDuration != 60 || cfg.MaxConcurrentAttacks != 2 {
		t.Errorf("attack caps not applied: %d %d", cfg.MaxAttackDuration, cfg.MaxConcurrentAttacks)
	}
	if cfg.MaxBots != 500 || cfg.MaxBotsPerAttack != 50 {
		t.Errorf("bot caps not applied: %d %d", cfg.MaxBots, cfg.MaxBotsPerAttack)
	}
	if !cfg.InitSchema || cfg.SchemaFile != "custom-schema.sql" || cfg.PromptFile != "custom-prompt.txt" {
		t.Errorf("init/prompt flags not applied: init=%v schema=%q prompt=%q", cfg.InitSchema, cfg.SchemaFile, cfg.PromptFile)
	}
}

func TestLoadConfigRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"zero duration cap", map[string]string{"MIRAI_MAX_ATTACK_DURATION": "0"}, nil},
		{"duration cap over 3600", map[string]string{"MIRAI_MAX_ATTACK_DURATION": "3601"}, nil},
		{"non numeric duration cap", map[string]string{"MIRAI_MAX_ATTACK_DURATION": "abc"}, nil},
		{"bad admin listen", map[string]string{"MIRAI_ADMIN_LISTEN": "nope"}, nil},
		{"bad api port", map[string]string{"MIRAI_API_LISTEN": "127.0.0.1:99999"}, nil},
		{"bad db port", map[string]string{"MIRAI_DB_PORT": "70000"}, nil},
		{"max bots per attack above max bots", map[string]string{"MIRAI_MAX_BOTS": "500", "MIRAI_MAX_BOTS_PER_ATTACK": "600"}, nil},
		{"idle above open", map[string]string{"MIRAI_DB_MAX_OPEN_CONNS": "2", "MIRAI_DB_MAX_IDLE_CONNS": "3"}, nil},
		{"bad timeout", map[string]string{"MIRAI_HANDSHAKE_TIMEOUT": "forever"}, nil},
		{"zero concurrency", map[string]string{"MIRAI_MAX_CONCURRENT_ATTACKS": "0"}, nil},
		{"unknown flag", nil, []string{"-does-not-exist"}},
		{"positional argument", nil, []string{"extra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := requiredDBEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			if _, err := LoadConfig(tc.args, envMap(env)); err == nil {
				t.Fatalf("LoadConfig succeeded, want error")
			}
		})
	}
}

func TestConfigRenderingRedactsPasswordAndDSN(t *testing.T) {
	cfg := testConfig(t)
	rendered := fmt.Sprintf("%v %+v %#v %s", cfg, cfg, cfg, cfg)
	for _, secret := range []string{"s3cr3t-pass", cfg.dbDSN} {
		if strings.Contains(rendered, secret) {
			t.Errorf("rendered config leaked secret %q: %s", secret, rendered)
		}
	}
	if !strings.Contains(rendered, "<redacted>") {
		t.Errorf("rendered config does not mark DSN as redacted: %s", rendered)
	}
}

func TestLoadConfigPasswordFlagAndEnv(t *testing.T) {
	env := requiredDBEnv()
	delete(env, "MIRAI_DB_PASSWORD")
	_, err := LoadConfig(nil, envMap(env))
	if err == nil {
		t.Fatal("LoadConfig without DB password succeeded, want error")
	}
	cfg, err := LoadConfig([]string{"-db-password", "flag-secret"}, envMap(env))
	if err != nil {
		t.Fatalf("LoadConfig with -db-password: %v", err)
	}
	parsed, err := parseMySQLDSNForTest(cfg.dbDSN)
	if err != nil || parsed.Passwd != "flag-secret" {
		t.Fatalf("flag password not used: err=%v", err)
	}
	if strings.Contains(cfg.String(), "flag-secret") {
		t.Errorf("Config.String leaked password")
	}
}
