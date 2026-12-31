package toxnet

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestHelperTransportProcess is not a normal test. It is a minimal JSONL
// transport sidecar launched as a child test process by
// TestRunWithTransportHelper; it calls os.Exit so the testing package never
// writes PASS (or anything else) to the protocol stdout.
func TestHelperTransportProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	admin := os.Getenv("TOXNET_HELPER_ADMIN")
	outPath := os.Getenv("TOXNET_HELPER_OUT")
	if admin == "" || outPath == "" {
		fmt.Fprintln(os.Stderr, "helper: missing TOXNET_HELPER_ADMIN/TOXNET_HELPER_OUT")
		os.Exit(2)
	}
	request, err := json.Marshal(map[string]string{
		"type":    "message",
		"from":    admin,
		"message": "stats",
	})
	if err != nil {
		os.Exit(2)
	}
	fmt.Fprintln(os.Stdout, string(request))

	// Wait for the router's reply, persist it for the parent test, then exit so
	// the parent's Run sees EOF and RunWithTransport can reap the child.
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper: read reply: %v\n", err)
		os.Exit(2)
	}
	if err := os.WriteFile(outPath, []byte(line), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "helper: write reply: %v\n", err)
		os.Exit(2)
	}
	os.Exit(0)
}

func TestRunWithTransportHelper(t *testing.T) {
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	outPath := filepath.Join(t.TempDir(), "transport-reply.jsonl")
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("TOXNET_HELPER_ADMIN", testAdmin)
	t.Setenv("TOXNET_HELPER_OUT", outPath)

	cfg := Config{
		Store:   st,
		Admins:  []string{testAdmin},
		Workers: 1,
		Logger:  discardLogger(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := RunWithTransport(ctx, cfg, os.Args[0], []string{"-test.run=^TestHelperTransportProcess$"}); err != nil {
		t.Fatalf("RunWithTransport: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read helper reply: %v", err)
	}
	sends := decodeSendLines(t, raw)
	if len(sends) != 1 {
		t.Fatalf("helper captured %d sends, want 1: %+v", len(sends), sends)
	}
	if sends[0].To != testAdmin || !strings.Contains(sends[0].Message, "online: 1") {
		t.Fatalf("unexpected reply through transport: %+v", sends[0])
	}
}

func TestRunWithTransportValidation(t *testing.T) {
	cfg := Config{Store: newFakeStore(), Admins: []string{testAdmin}, Logger: discardLogger()}
	if err := RunWithTransport(context.Background(), cfg, "", nil); err == nil {
		t.Fatal("empty transport path accepted")
	}
	badCfg := Config{Store: newFakeStore(), Admins: []string{"not-a-key"}, Logger: discardLogger()}
	if err := RunWithTransport(context.Background(), badCfg, "definitely-not-a-real-transport", nil); err == nil {
		t.Fatal("invalid config accepted")
	}
}
