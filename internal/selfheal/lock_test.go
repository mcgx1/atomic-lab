package selfheal

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestLockKeyAndPath(t *testing.T) {
	if LockKey("agent-1", "atomic-agent") != "agent:agent-1" {
		t.Fatalf("unexpected lock key")
	}
	if LockKey("agent-1", "x") != LockKey("agent-1", "y") {
		t.Fatalf("same agent-id must share a lock key regardless of name")
	}
	if LockKey("agent-1", "n") == LockKey("agent-2", "n") {
		t.Fatalf("different agent-ids must not share a lock key")
	}
	if LockKey("", "weird name") != "name:weird-name" {
		t.Fatalf("empty agent-id should fall back to sanitized name")
	}
	dir := t.TempDir()
	p1 := LockPath(dir, "agent:agent-1")
	p2 := LockPath(dir, "agent:agent-2")
	if p1 == p2 {
		t.Fatalf("different keys mapped to the same lock path")
	}
	if LockPath(dir, "agent:agent-1") != p1 {
		t.Fatalf("lock path not deterministic")
	}
}

func TestAcquireLockExclusive(t *testing.T) {
	dir := t.TempDir()
	key := LockKey("agent-1", "atomic-agent")
	l1, err := AcquireLock(dir, key)
	if err != nil {
		t.Fatalf("first AcquireLock: %v", err)
	}
	defer l1.Release()
	if got := readLockPID(l1.Path()); got != os.Getpid() {
		t.Fatalf("lock file records pid %d, want %d", got, os.Getpid())
	}
	// Same process, second handle: the OS lock must still conflict.
	_, err = AcquireLock(dir, key)
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second AcquireLock error = %v, want ErrAlreadyRunning", err)
	}
	var ar *AlreadyRunningError
	if !errors.As(err, &ar) {
		t.Fatalf("expected *AlreadyRunningError, got %T", err)
	}
	if ar.PID != os.Getpid() {
		t.Fatalf("AlreadyRunningError.PID = %d, want %d", ar.PID, os.Getpid())
	}
	// A different agent-id is independent and may run concurrently.
	lOther, err := AcquireLock(dir, LockKey("agent-2", "atomic-agent"))
	if err != nil {
		t.Fatalf("different key should lock independently: %v", err)
	}
	defer lOther.Release()
	lOther.Release()

	l1.Release()
	l3, err := AcquireLock(dir, key)
	if err != nil {
		t.Fatalf("AcquireLock after release: %v", err)
	}
	defer l3.Release()
	l3.Release()
}

func TestLockCrossProcess(t *testing.T) {
	dir := t.TempDir()
	key := LockKey("agent-cross", "atomic-agent")
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess", "--")
	cmd.Env = append(os.Environ(),
		"GO_SELFHEAL_HELPER=hold-lock",
		"SH_STATE="+dir,
		"SH_KEY="+key,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	scanCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			scanCh <- sc.Text()
		}
	}()
	select {
	case line := <-scanCh:
		if line != "locked" {
			t.Fatalf("helper said %q, want locked", line)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("helper did not acquire the lock in time")
	}
	_, err = AcquireLock(dir, key)
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("lock must be held by helper process, got %v", err)
	}
	var ar *AlreadyRunningError
	if errors.As(err, &ar) && ar.PID != cmd.Process.Pid {
		t.Fatalf("AlreadyRunningError.PID = %d, want helper pid %d", ar.PID, cmd.Process.Pid)
	}
	// Killing the helper (the guardian's SIGKILL case) must release the OS
	// lock automatically, without any stale-PID cleanup.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper: %v", err)
	}
	_ = cmd.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l, err := AcquireLock(dir, key)
		if err == nil {
			l.Release()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lock not released after helper death: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
