package selfheal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ErrAlreadyRunning is wrapped by AlreadyRunningError when another process
// holds the single-instance lock.
var ErrAlreadyRunning = errors.New("selfheal: another instance is already running")

// errLockBusy is returned by the platform lock helper when the lock is held.
var errLockBusy = errors.New("selfheal: lock busy")

// AlreadyRunningError reports which lock is held and, when readable, the PID
// recorded by its holder.
type AlreadyRunningError struct {
	Path string
	PID  int
}

func (e *AlreadyRunningError) Error() string {
	if e.PID > 0 {
		return fmt.Sprintf("selfheal: another instance is already running (pid %d, lock %s)", e.PID, e.Path)
	}
	return fmt.Sprintf("selfheal: another instance is already running (lock %s)", e.Path)
}

// Unwrap allows errors.Is(err, ErrAlreadyRunning).
func (e *AlreadyRunningError) Unwrap() error { return ErrAlreadyRunning }

// LockKey derives the single-instance key. The same agent-id always maps to
// the same lock file, so a second launcher for that agent exits instead of
// registering a duplicate session that kicks the first one. When no agent-id
// is configured the instance name is used.
func LockKey(agentID, name string) string {
	if id := strings.TrimSpace(agentID); id != "" {
		return "agent:" + id
	}
	return "name:" + SanitizeName(name)
}

// LockPath returns the lock file path inside stateDir for key.
func LockPath(stateDir, key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(stateDir, "lock-"+hex.EncodeToString(sum[:8])+".lock")
}

// ResolveStateDir chooses where lock and PID registry files live: the explicit
// override, <root>/run/atomic-lab for a test root, /run/atomic-lab on a real
// host when writable, otherwise <tmp>/atomic-lab.
func ResolveStateDir(override, root string) string {
	if override != "" {
		return filepath.Clean(override)
	}
	if root != "" {
		return filepath.Join(root, "run", "atomic-lab")
	}
	if runtime.GOOS != "windows" {
		if dirWritable("/run/atomic-lab") {
			return "/run/atomic-lab"
		}
	}
	return filepath.Join(os.TempDir(), "atomic-lab")
}

func dirWritable(dir string) bool {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// Lock is a held single-instance lock.
type Lock struct {
	f    *os.File
	path string
}

// Path returns the lock file path.
func (l *Lock) Path() string { return l.path }

// Release unlocks and closes the lock file. The file itself is left in place
// (its PID content is informational); unlinking a lock file while another
// process may open it is racy.
func (l *Lock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = unlockFile(l.f)
	_ = l.f.Close()
	l.f = nil
}

func readLockPID(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	pid, err := strconv.Atoi(line)
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

// AcquireLock takes an exclusive, non-blocking OS file lock on
// <stateDir>/lock-<hash>.lock. It returns *AlreadyRunningError (wrapping
// ErrAlreadyRunning) when another process holds the lock.
func AcquireLock(stateDir, key string) (*Lock, error) {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return nil, err
	}
	path := LockPath(stateDir, key)
	for attempt := 0; attempt < 3; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		if err := tryLockFile(f); err != nil {
			_ = f.Close()
			if errors.Is(err, errLockBusy) {
				return nil, &AlreadyRunningError{Path: path, PID: readLockPID(path)}
			}
			return nil, err
		}
		// Make sure the locked inode is still the file at path (it could have
		// been unlinked/replaced by an uninstall between open and lock).
		fi, ferr := f.Stat()
		pi, perr := os.Stat(path)
		if ferr != nil || perr != nil || !os.SameFile(fi, pi) {
			_ = unlockFile(f)
			_ = f.Close()
			continue
		}
		_ = f.Truncate(0)
		_, _ = f.Seek(0, 0)
		_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
		_ = f.Sync()
		return &Lock{f: f, path: path}, nil
	}
	return nil, fmt.Errorf("selfheal: could not lock %s (lock file keeps changing)", path)
}

// Registry records the managed process (guardian, or a plain agent running
// with -selfheal) so that local uninstall can find and stop it without
// knowing the agent-id.
type Registry struct {
	PID       int       `json:"pid"`
	Name      string    `json:"name"`
	AgentID   string    `json:"agent_id,omitempty"`
	LockPath  string    `json:"lock_path,omitempty"`
	StartedAt time.Time `json:"started_at"`
}

// RegistryPath is the PID registry file for name.
func RegistryPath(stateDir, name string) string {
	return filepath.Join(stateDir, SanitizeName(name)+".pid")
}

// WriteRegistry atomically records r.
func WriteRegistry(stateDir string, r Registry) error {
	r.Name = SanitizeName(r.Name)
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(RegistryPath(stateDir, r.Name), append(data, '\n'), 0o600)
}

// ReadRegistry reads the recorded registry for name.
func ReadRegistry(stateDir, name string) (Registry, error) {
	var r Registry
	data, err := os.ReadFile(RegistryPath(stateDir, name))
	if err != nil {
		return r, err
	}
	if jerr := json.Unmarshal(data, &r); jerr != nil {
		return r, jerr
	}
	return r, nil
}

// RemoveRegistry deletes the registry file only if it still belongs to pid
// (pid == 0 removes unconditionally).
func RemoveRegistry(stateDir, name string, pid int) {
	r, err := ReadRegistry(stateDir, name)
	if err != nil {
		return
	}
	if pid != 0 && r.PID != pid {
		return
	}
	_ = os.Remove(RegistryPath(stateDir, name))
}
