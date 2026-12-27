package keylog

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestKeystrokeBufferFlushAndStats(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "logs", "keys.log")
	k, err := New(Config{LogPath: logPath, BufferBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	k.WindowMarker("\n[window: lab.txt]\n")
	for _, s := range []string{"h", "i", " ", "[ENTER]"} {
		k.Keystroke(s)
	}
	if err := k.Flush(); err != nil {
		t.Fatal(err)
	}
	st := k.Stats()
	if st.Keystrokes != 4 || st.WindowTitles != 1 || st.BytesWritten == 0 || st.LogPath != logPath {
		t.Fatalf("unexpected stats: %+v", st)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "\n[window: lab.txt]\nhi [ENTER]"
	if string(data) != want {
		t.Fatalf("log content = %q, want %q", data, want)
	}
	if fi, _ := os.Stat(logPath); runtime.GOOS != "windows" && fi.Mode().Perm()&0o777 != 0o600 {
		t.Fatalf("log mode = %v, want 0600", fi.Mode().Perm())
	}
	// Buffer auto-flush threshold.
	k2, err := New(Config{LogPath: filepath.Join(t.TempDir(), "auto.log"), BufferBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Close()
	for i := 0; i < 10; i++ {
		k2.Keystroke("ab")
	}
	data, _ = os.ReadFile(k2.Stats().LogPath)
	if !strings.Contains(string(data), "abababab") {
		t.Fatalf("auto flush did not write buffer: %q", data)
	}
}

func TestRunStopsOnContextCancel(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "run.log")
	k, err := New(Config{LogPath: logPath, FlushInterval: 30 * time.Millisecond, PollInterval: 5 * time.Millisecond, WindowTitles: false})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- k.Run(ctx) }()
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop after context cancel")
	}
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("log file missing: %v", err)
	}
}
