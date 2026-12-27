package evasion

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestInspectReturnsChecks(t *testing.T) {
	r := Inspect()
	if r.Platform == "" || len(r.Checks) == 0 {
		t.Fatalf("inspect returned no checks: %+v", r)
	}
	t.Logf("inspect: %s", r.Describe())
}

func TestCleanLogsAndHistories(t *testing.T) {
	dir := t.TempDir()
	authLog := filepath.Join(dir, "auth.log")
	hist := filepath.Join(dir, ".bash_history")
	keep := filepath.Join(dir, "keep.txt")
	for _, f := range []string{authLog, hist, keep} {
		if err := os.WriteFile(f, []byte("sensitive log line\nsecond line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep := CleanLogs(context.Background(), CleanOptions{Root: dir, LogPaths: []string{"/" + "auth.log"}, HistoryPaths: []string{hist}, Extra: []string{"/does-not-exist"}, Secure: true})
	if len(rep.Wiped) != 2 || rep.Bytes <= 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	for _, f := range []string{authLog, hist} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("%s should be removed", f)
		}
	}
	if data, err := os.ReadFile(keep); err != nil || !strings.Contains(string(data), "sensitive") {
		t.Fatalf("unrelated file modified: %v %q", err, data)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", rep.Errors)
	}
}

func TestCleanLogsRefusesDirectories(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "var", "log")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	rep := CleanLogs(context.Background(), CleanOptions{LogPaths: []string{sub}, Secure: true})
	if len(rep.Wiped) != 0 || len(rep.Errors) == 0 {
		t.Fatalf("directory should be refused: %+v", rep)
	}
	if fi, err := os.Stat(sub); err != nil || !fi.IsDir() {
		t.Fatalf("directory disappeared: %v", err)
	}
}

func TestTimestompAndSpoof(t *testing.T) {
	dir := t.TempDir()
	ref := filepath.Join(dir, "ref")
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(ref, []byte("r"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2021, 3, 4, 5, 6, 7, 0, time.UTC)
	if err := os.Chtimes(ref, old, old); err != nil {
		t.Fatal(err)
	}
	if err := SpoofTimesFrom(target, ref); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if d := fi.ModTime().Sub(old); d < -2*time.Second || d > 2*time.Second {
		t.Fatalf("mtime not spoofed: got %v want ~%v", fi.ModTime(), old)
	}
}

func TestWipeFileOverwritesThenRemoves(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(p, []byte("top secret credential material"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := WipeFile(p)
	if err != nil || n <= 0 {
		t.Fatalf("wipe: %v n=%d", err, n)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("file still exists: %v", err)
	}
}

func TestMasquerade(t *testing.T) {
	orig := append([]string(nil), os.Args...)
	t.Cleanup(func() { os.Args = orig })
	if err := Masquerade("kworker/u8:2"); err != nil {
		t.Fatalf("masquerade: %v", err)
	}
	if os.Args[0] != "kworker/u8:2" {
		t.Fatalf("argv not rewritten: %q", os.Args[0])
	}
	if runtime.GOOS == "linux" {
		comm, err := os.ReadFile("/proc/self/comm")
		if err != nil || strings.TrimSpace(string(comm)) != "kworker/u8:2" {
			t.Fatalf("comm not changed: %q %v", comm, err)
		}
	}
}
