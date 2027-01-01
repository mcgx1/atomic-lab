//go:build !linux

package stealth

// ReexecIfNeeded is Linux-only; other platforms fail closed when -stealth is
// explicitly requested. The default agent path never calls this.
func ReexecIfNeeded(ReexecOptions) error { return ErrUnsupported }

// ApplyRuntime is Linux-only.
func ApplyRuntime(RuntimeOptions) error { return ErrUnsupported }

// SetProcessName is Linux-only.
func SetProcessName(string) error { return ErrUnsupported }

// DisableDumping is Linux-only.
func DisableDumping() error { return ErrUnsupported }

// ScrubArgv is Linux-only.
func ScrubArgv(string) error { return ErrUnsupported }

// RunningFromMemfd is Linux-only.
func RunningFromMemfd() bool { return false }
