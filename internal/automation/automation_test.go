package automation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"atomic-lab/internal/propagation"
)

func testScope(t *testing.T) *propagation.Scope {
	t.Helper()
	s, err := propagation.NewScope([]string{"192.168.56.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExternalRunnerScopeAndArgs(t *testing.T) {
	scope := testScope(t)
	// No scope fails closed.
	if _, err := (&HydraRunner{}).Args([]string{"192.168.56.21"}, "ssh", "u.txt", "p.txt"); !errors.Is(err, ErrScopeRequired) {
		t.Fatalf("missing scope: %v", err)
	}
	// Out-of-scope target rejected before any command runs.
	if _, err := (&MasscanRunner{Scope: scope}).Args([]string{"8.8.8.8"}, []int{80}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope masscan: %v", err)
	}
	if _, err := (&ZmapRunner{Scope: scope}).Args([]string{"8.8.4.4"}, 80); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope zmap: %v", err)
	}
	// Masscan argv.
	args, err := (&MasscanRunner{Scope: scope, Rate: 50}).Args([]string{"192.168.56.21"}, []int{22, 80})
	if err != nil || !strings.Contains(strings.Join(args, " "), "-p 22,80") || !strings.Contains(strings.Join(args, " "), "--rate 50") || !strings.Contains(strings.Join(args, " "), "-oL -") {
		t.Fatalf("masscan args=%v err=%v", args, err)
	}
	// Zmap argv.
	args, err = (&ZmapRunner{Scope: scope, Rate: 25}).Args([]string{"192.168.56.21"}, 22)
	if err != nil || !strings.Contains(strings.Join(args, " "), "-p 22") || !strings.Contains(strings.Join(args, " "), "-r 25") {
		t.Fatalf("zmap args=%v err=%v", args, err)
	}
	// Hydra argv + invalid service.
	h := &HydraRunner{Scope: scope}
	args, err = h.Args([]string{"192.168.56.21"}, "ssh", "users.txt", "pass.txt")
	if err != nil || !strings.Contains(strings.Join(args, " "), "-L users.txt") || !strings.Contains(strings.Join(args, " "), "ssh://192.168.56.21") {
		t.Fatalf("hydra args=%v err=%v", args, err)
	}
	if _, err := h.Args([]string{"192.168.56.21"}, "http", "u", "p"); err == nil {
		t.Fatal("unsupported hydra service should fail")
	}
	// Medusa argv.
	args, err = (&MedusaRunner{Scope: scope}).Args([]string{"192.168.56.21"}, "ssh", "users.txt", "pass.txt")
	if err != nil || !strings.Contains(strings.Join(args, " "), "-M ssh") || !strings.Contains(strings.Join(args, " "), "-h 192.168.56.21") {
		t.Fatalf("medusa args=%v err=%v", args, err)
	}
	// Missing external binary returns ErrBinaryMissing (no process spawned).
	if _, err := (&MasscanRunner{Binary: "definitely-not-a-real-masscan-binary", Scope: scope}).RunTargets(context.Background(), []string{"192.168.56.21"}, []int{80}); !errors.Is(err, ErrBinaryMissing) {
		t.Fatalf("missing binary: %v", err)
	}
}

func TestShodanAndCensysScopeFiltering(t *testing.T) {
	scope := testScope(t)
	shodanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "test-key" || r.URL.Query().Get("query") != "port:22" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"matches": []map[string]any{
			{"ip_str": "192.168.56.21", "port": 22, "data": "SSH-2.0-OpenSSH_9.6p1"},
			{"ip_str": "8.8.8.8", "port": 22, "data": "outside scope"},
		}})
	}))
	defer shodanSrv.Close()
	sh, err := (&ShodanClient{BaseURL: shodanSrv.URL, APIKey: "test-key", Scope: scope}).Search(context.Background(), "port:22")
	if err != nil || len(sh) != 1 || sh[0].Host != "192.168.56.21" || sh[0].Port != 22 {
		t.Fatalf("shodan filtered=%+v err=%v", sh, err)
	}
	censysSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "id" || secret != "sec" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"hits": []map[string]any{
			{"ip": "192.168.56.22", "services": []map[string]any{{"port": 80}, {"port": 443}}},
			{"ip": "1.1.1.1", "services": []map[string]any{{"port": 53}}},
		}}})
	}))
	defer censysSrv.Close()
	ce, err := (&CensysClient{BaseURL: censysSrv.URL, APIID: "id", Secret: "sec", Scope: scope}).Search(context.Background(), "services.port:80")
	if err != nil || len(ce) != 2 || ce[0].Host != "192.168.56.22" || ce[1].Port != 443 {
		t.Fatalf("censys filtered=%+v err=%v", ce, err)
	}
	// Missing scope fails closed even with good credentials.
	if _, err := (&ShodanClient{BaseURL: shodanSrv.URL, APIKey: "test-key"}).Search(context.Background(), "port:22"); !errors.Is(err, ErrScopeRequired) {
		t.Fatalf("shodan missing scope: %v", err)
	}
}
