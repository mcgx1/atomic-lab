package selfheal

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUninstallLocalRemovesArtifactsAndRegistry(t *testing.T) {
	root := t.TempDir()
	state := ResolveStateDir("", root)
	o := testOptions(root)
	o.Name = "local-test"
	if changes, err := o.Ensure(); err != nil || len(changes) != 3 {
		t.Fatalf("Ensure: changes=%+v err=%v", changes, err)
	}
	if err := os.WriteFile(o.LogPath(), []byte("log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Registry with no real PID (0) simulates an already-dead guardian.
	if err := WriteRegistry(state, Registry{PID: 0, Name: "local-test", LockPath: ""}); err != nil {
		t.Fatal(err)
	}
	rep, err := UninstallLocal(context.Background(), LocalOptions{
		Name: "local-test", Root: root, StateDir: state, Binary: "/root/agent", Grace: time.Second,
	})
	if err != nil {
		t.Fatalf("UninstallLocal: %v", err)
	}
	if rep.StoppedPID != 0 {
		t.Fatalf("no live process expected, StoppedPID=%d", rep.StoppedPID)
	}
	if !rep.RegistryRemoved {
		t.Fatalf("registry should be removed: %+v", rep)
	}
	for _, p := range []string{o.GuardScriptPath(), o.LocalDPath(), o.LogPath(), RegistryPath(state, "local-test")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still exists, stat err=%v", p, err)
		}
	}
	if _, err := os.Stat(o.CrontabPath()); !os.IsNotExist(err) {
		t.Fatalf("crontab with only our block should be gone, stat err=%v", err)
	}
}

func TestUninstallLocalKeepsForeignCrontab(t *testing.T) {
	root := t.TempDir()
	state := ResolveStateDir("", root)
	o := testOptions(root)
	o.Name = "local-test2"
	if err := os.MkdirAll(filepath.Dir(o.CrontabPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := "0 3 * * * /usr/local/bin/backup\n"
	if err := os.WriteFile(o.CrontabPath(), []byte(foreign), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Ensure(); err != nil {
		t.Fatal(err)
	}
	// No registry at all: uninstall must still remove artifacts.
	if _, err := UninstallLocal(context.Background(), LocalOptions{Name: "local-test2", Root: root, StateDir: state}); err != nil {
		t.Fatalf("UninstallLocal: %v", err)
	}
	data, err := os.ReadFile(o.CrontabPath())
	if err != nil {
		t.Fatalf("foreign crontab removed: %v", err)
	}
	if string(data) != foreign {
		t.Fatalf("crontab = %q, want %q", data, foreign)
	}
	if strings.Contains(string(data), "atomic-lab-selfheal") {
		t.Fatalf("managed block left behind: %s", data)
	}
}

func TestResolveStateDir(t *testing.T) {
	root := t.TempDir()
	if got, want := ResolveStateDir("", root), filepath.Join(root, "run", "atomic-lab"); got != want {
		t.Fatalf("ResolveStateDir root: got %q want %q", got, want)
	}
	if got, want := ResolveStateDir(filepath.Join(root, "custom"), root), filepath.Join(root, "custom"); got != want {
		t.Fatalf("ResolveStateDir override: got %q want %q", got, want)
	}
	if got := ResolveStateDir("", ""); got == "" {
		t.Fatalf("ResolveStateDir real host returned empty")
	}
}
