package selfheal

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess is not a real test: the supervisor tests re-exec the test
// binary with GO_SELFHEAL_HELPER set to act as a child process on both Windows
// and Linux.
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("GO_SELFHEAL_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "hold-lock":
		lk, err := AcquireLock(os.Getenv("SH_STATE"), os.Getenv("SH_KEY"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "helper: acquire failed:", err)
			os.Exit(2)
		}
		fmt.Println("locked")
		// Hold until killed (or stdin closes, which never happens).
		time.Sleep(120 * time.Second)
		lk.Release()
		os.Exit(0)
	case "exit":
		code, _ := strconv.Atoi(os.Getenv("SH_EXIT_CODE"))
		os.Exit(code)
	case "sleep":
		fmt.Println("started")
		time.Sleep(120 * time.Second)
		os.Exit(0)
	case "flaky":
		// First run is stable (long), every later run crashes immediately.
		counter := os.Getenv("SH_COUNTER")
		if _, err := os.Stat(counter); err != nil {
			_ = os.WriteFile(counter, []byte("1"), 0o600)
			time.Sleep(250 * time.Millisecond)
		}
		os.Exit(5)
	case "dump-sleep":
		dump := map[string]any{"args": os.Args, "env": map[string]string{}}
		for _, kv := range os.Environ() {
			if i := strings.IndexByte(kv, '='); i > 0 && strings.HasPrefix(kv[:i], "ATOMIC_SELFHEAL_") {
				dump["env"].(map[string]string)[kv[:i]] = kv[i+1:]
			}
		}
		data, _ := json.Marshal(dump)
		_ = os.WriteFile(os.Getenv("SH_DUMP"), data, 0o600)
		time.Sleep(120 * time.Second)
		os.Exit(0)
	}
	fmt.Fprintln(os.Stderr, "helper: unknown mode", mode)
	os.Exit(97)
}
