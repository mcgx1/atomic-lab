package evolution

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestC2ConfigValidation(t *testing.T) {
	cfg := DefaultC2Config()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default C2 config invalid: %v", err)
	}
	if cfg.Enabled || cfg.BaseURL != "https://127.0.0.1:8443" || cfg.TokenEnv != "ATOMIC_C2_API_TOKEN" {
		t.Fatalf("unexpected default C2 config: %+v", cfg)
	}
	for name, mutate := range map[string]func(*C2Config){
		"plaintext http": func(c *C2Config) { c.BaseURL = "http://127.0.0.1:8443" },
		"missing host":   func(c *C2Config) { c.BaseURL = "https:///api" },
		"userinfo":       func(c *C2Config) { c.BaseURL = "https://user:pass@127.0.0.1:8443" },
		"query":          func(c *C2Config) { c.BaseURL = "https://127.0.0.1:8443/?token=x" },
		"fragment":       func(c *C2Config) { c.BaseURL = "https://127.0.0.1:8443/#x" },
		"path prefix":    func(c *C2Config) { c.BaseURL = "https://127.0.0.1:8443/prefix" },
		"zero timeout":   func(c *C2Config) { c.TimeoutSeconds = 0 },
		"huge timeout":   func(c *C2Config) { c.TimeoutSeconds = 61 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cfg
			mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("invalid C2 config accepted")
			}
		})
	}
}

func TestTLSVerificationExceptionOnlyForLiteralLoopbackIPv4(t *testing.T) {
	cfg := DefaultC2Config()
	for host, wantSkip := range map[string]bool{
		"https://127.0.0.1:8443": true,
		"https://localhost:8443": false, // hostname is not the literal loopback IP
		"https://127.0.0.2:8443": false, // different loopback address
		"https://example.test":   false,
	} {
		u, _ := url.Parse(host)
		tc, err := tlsConfigForC2(cfg, u)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if tc.InsecureSkipVerify != wantSkip {
			t.Fatalf("%s: InsecureSkipVerify=%v want %v", host, tc.InsecureSkipVerify, wantSkip)
		}
		if tc.MinVersion == 0 {
			t.Fatalf("%s: minimum TLS version not pinned", host)
		}
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	withCA := cfg
	withCA.CAFile = caPath
	u, _ := url.Parse("https://127.0.0.1:8443")
	tc, err := tlsConfigForC2(withCA, u)
	if err != nil {
		t.Fatal(err)
	}
	if tc.InsecureSkipVerify || tc.RootCAs == nil {
		t.Fatalf("explicit CA should restore verification even on loopback: %+v", tc)
	}
	badPEM := cfg
	bad := filepath.Join(t.TempDir(), "bad-ca.pem")
	_ = os.WriteFile(bad, []byte("not a certificate"), 0o600)
	badPEM.CAFile = bad
	if _, err := tlsConfigForC2(badPEM, u); err == nil || !strings.Contains(err.Error(), "usable PEM") {
		t.Fatalf("invalid CA file should be rejected, got %v", err)
	}
	missing := cfg
	missing.CAFile = filepath.Join(t.TempDir(), "missing.pem")
	if _, err := tlsConfigForC2(missing, u); err == nil {
		t.Fatal("missing CA file should fail closed")
	}
}

func TestResolveTokenPrecedenceAndNoEmbeddedToken(t *testing.T) {
	const envName = "EVOLUTION_TEST_RESOLVE_TOKEN"
	t.Setenv(envName, "env-token-value")
	file := filepath.Join(t.TempDir(), "token.txt")
	if err := os.WriteFile(file, []byte("file-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultC2Config()
	cfg.TokenEnv = envName
	cfg.TokenFile = file
	got, err := cfg.ResolveToken()
	if err != nil || got != "env-token-value" {
		t.Fatalf("environment token should take precedence (err=%v)", err)
	}
	// An unset environment variable falls back to the configured file.
	t.Setenv(envName, "")
	got, err = cfg.ResolveToken()
	if err != nil || got != "file-token-value" {
		t.Fatalf("token file fallback failed (err=%v)", err)
	}
	cfg.TokenFile = ""
	if _, err := cfg.ResolveToken(); err == nil || !strings.Contains(err.Error(), envName) {
		t.Fatalf("missing token should name the env var, got %v", err)
	}
	cfg.TokenEnv = ""
	if _, err := cfg.ResolveToken(); err == nil {
		t.Fatal("missing token configuration should error")
	}
	if _, err := newC2Client(DefaultC2Config(), "  "); err == nil {
		t.Fatal("empty token must be rejected before any request")
	}
}
