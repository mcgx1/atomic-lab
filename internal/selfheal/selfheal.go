// Package selfheal implements local persistence hardening and watchdog
// supervision for the Atomic-Lab agent (disposable lab VMs only).
//
// The guardian is started by the host's boot/service manager (OpenRC
// /etc/local.d, a root crontab entry, or a plain launcher). It keeps exactly
// one agent instance per agent id alive, restarts the child with exponential
// backoff whenever the child exits or is killed, and periodically repairs its
// own startup artifacts when they are deleted or modified:
//
//	<root>/root/<name>-guard.sh                 0700  launcher with the full command line
//	<root>/etc/local.d/<name>.start             0755  OpenRC local.d boot hook
//	<root>/var/spool/cron/crontabs/root               managed block, every-minute relaunch + reboot
//	<root>/root/<name>-guard.log                      guardian/child log (created by the hooks)
//
// <root> is empty on a real host (paths are absolute) and is a temporary
// directory prefix in tests.
//
// There is deliberately no remote (C2) disable path in this package: only the
// local "-uninstall" CLI flag stops a running instance and removes artifacts.
// The agent task handlers refuse persistence removal / destructive cleanup of
// these artifacts while self-heal is active (see internal/agent).
package selfheal

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DefaultName is the default artifact / instance name.
const DefaultName = "atomic-agent"

// Default timings used by the guardian and the healer.
const (
	DefaultHealInterval = 30 * time.Second
	DefaultBackoffMin   = time.Second
	DefaultBackoffMax   = 30 * time.Second
	DefaultStableAfter  = 60 * time.Second
	DefaultStopGrace    = 5 * time.Second
)

// Options describes the set of self-heal artifacts for one instance name.
type Options struct {
	// Name identifies the artifacts (sanitized to [A-Za-z0-9_-]).
	Name string
	// Root is an optional filesystem prefix (tests use a temp dir). Empty
	// means the real host root.
	Root string
	// Binary is the agent executable the installed launcher must run.
	Binary string
	// GuardianArgs are the arguments the installed launcher passes to Binary
	// (they must include -watchdog -selfheal -selfheal-name <name>; use
	// GuardianArgs to build them).
	GuardianArgs []string
}

// Change is one artifact transition reported by Ensure / RemoveArtifacts.
type Change struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"` // created | restored | unchanged | removed | absent | would-restore
	Detail string `json:"detail,omitempty"`
}

// Status describes one managed artifact.
type Status struct {
	Path    string `json:"path"`
	Present bool   `json:"present"`
	Intact  bool   `json:"intact"`
	Detail  string `json:"detail,omitempty"`
}

// SanitizeName maps an arbitrary name to a safe artifact name.
func SanitizeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return DefaultName
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return DefaultName
	}
	return out
}

func (o Options) normalized() (Options, error) {
	o.Name = SanitizeName(o.Name)
	if strings.ContainsAny(o.Binary, "\r\n") {
		return o, errors.New("selfheal: Binary must not contain newlines")
	}
	for _, a := range o.GuardianArgs {
		if strings.ContainsAny(a, "\r\n") {
			return o, errors.New("selfheal: GuardianArgs must not contain newlines")
		}
	}
	return o, nil
}

// hostPath joins an absolute host path under an optional root prefix. On a
// real host (root == "") the result is the absolute POSIX path.
func hostPath(root string, parts ...string) string {
	if root == "" {
		return "/" + strings.Join(parts, "/")
	}
	return filepath.Join(append([]string{root}, parts...)...)
}

// posix returns a slash-separated path suitable for embedding in sh scripts.
func posix(p string) string { return filepath.ToSlash(p) }

// GuardScriptPath is the root-owned launcher holding the full command line.
func (o Options) GuardScriptPath() string {
	return hostPath(o.Root, "root", SanitizeName(o.Name)+"-guard.sh")
}

// LogPath is where the installed hooks append guardian/child output.
func (o Options) LogPath() string {
	return hostPath(o.Root, "root", SanitizeName(o.Name)+"-guard.log")
}

// LocalDPath is the OpenRC local.d boot hook.
func (o Options) LocalDPath() string {
	return hostPath(o.Root, "etc", "local.d", SanitizeName(o.Name)+".start")
}

// CrontabPath is the root crontab spool file read by BusyBox crond (Alpine)
// and Vixie/cronie cron. A managed block in it re-launches the guardian every
// minute; the single-instance lock makes that a no-op while it is alive.
func (o Options) CrontabPath() string {
	return hostPath(o.Root, "var", "spool", "cron", "crontabs", "root")
}

func (o Options) cronMarkers() (begin, end string) {
	return "# atomic-lab-selfheal:" + SanitizeName(o.Name) + " begin",
		"# atomic-lab-selfheal:" + SanitizeName(o.Name) + " end"
}

// ShellQuote quotes s for POSIX shells when necessary.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func joinCommand(binary string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, ShellQuote(binary))
	for _, a := range args {
		parts = append(parts, ShellQuote(a))
	}
	return strings.Join(parts, " ")
}

// GuardScriptContent renders the root-only launcher. It execs the guardian in
// watchdog mode; the guardian then spawns the supervised child.
func (o Options) GuardScriptContent() string {
	var b strings.Builder
	name := SanitizeName(o.Name)
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# Managed by Atomic-Lab self-heal (%s). The guardian restores this file if it is changed or deleted.\n", name)
	fmt.Fprintf(&b, "# Local removal only: %s -uninstall -selfheal-name %s\n", ShellQuote(o.Binary), ShellQuote(name))
	fmt.Fprintf(&b, "exec %s\n", joinCommand(o.Binary, o.GuardianArgs))
	return b.String()
}

// LocalDScriptContent renders the OpenRC local.d hook. It is world-readable
// (0755) on purpose and therefore contains no enrollment material: it only
// points at the 0700 guard script and appends output to the log file.
func (o Options) LocalDScriptContent() string {
	name := SanitizeName(o.Name)
	guard := posix(o.GuardScriptPath())
	logPath := posix(o.LogPath())
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# Managed by Atomic-Lab self-heal (%s): OpenRC local.d boot entry.\n", name)
	fmt.Fprintf(&b, "GUARD=%s\n", ShellQuote(guard))
	fmt.Fprintf(&b, "LOG=%s\n", ShellQuote(logPath))
	b.WriteString("[ -x \"$GUARD\" ] || exit 0\n")
	b.WriteString("if command -v nohup >/dev/null 2>&1; then\n")
	b.WriteString("    nohup \"$GUARD\" >>\"$LOG\" 2>&1 </dev/null &\n")
	b.WriteString("else\n")
	b.WriteString("    \"$GUARD\" >>\"$LOG\" 2>&1 </dev/null &\n")
	b.WriteString("fi\n")
	b.WriteString("exit 0\n")
	return b.String()
}

// CronLine is the root-crontab line that relaunches the guardian every minute.
func (o Options) CronLine() string {
	return fmt.Sprintf("* * * * * %s >>%s 2>&1", ShellQuote(posix(o.GuardScriptPath())), ShellQuote(posix(o.LogPath())))
}

// CronBlock is the managed block installed into the root crontab.
func (o Options) CronBlock() string {
	begin, end := o.cronMarkers()
	return begin + "\n" + o.CronLine() + "\n" + end + "\n"
}

// stripManaged removes every begin..end managed region from data. An
// unterminated begin marker removes through EOF so a truncated/tampered block
// is repaired instead of duplicated.
func stripManaged(data, begin, end string) string {
	data = strings.ReplaceAll(data, "\r\n", "\n")
	lines := strings.Split(data, "\n")
	out := make([]string, 0, len(lines))
	skipping := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if skipping {
			if t == end {
				skipping = false
			}
			continue
		}
		if t == begin {
			skipping = true
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// CrontabWithBlock returns existing with exactly one managed block appended.
func (o Options) CrontabWithBlock(existing string) string {
	begin, end := o.cronMarkers()
	cleaned := stripManaged(existing, begin, end)
	if strings.TrimSpace(cleaned) == "" {
		return o.CronBlock()
	}
	return strings.TrimRight(cleaned, "\n") + "\n" + o.CronBlock()
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureFile(path, content string, mode os.FileMode) (Change, error) {
	ch := Change{Path: path}
	info, err := os.Stat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			ch.Kind = "error"
			ch.Detail = err.Error()
			return ch, err
		}
		if werr := writeFileAtomic(path, []byte(content), mode); werr != nil {
			ch.Kind = "error"
			ch.Detail = werr.Error()
			return ch, werr
		}
		ch.Kind = "created"
		return ch, nil
	}
	existing, rerr := os.ReadFile(path)
	if rerr != nil {
		ch.Kind = "error"
		ch.Detail = rerr.Error()
		return ch, rerr
	}
	if string(existing) != content {
		if werr := writeFileAtomic(path, []byte(content), mode); werr != nil {
			ch.Kind = "error"
			ch.Detail = werr.Error()
			return ch, werr
		}
		ch.Kind = "restored"
		ch.Detail = "content repaired"
		return ch, nil
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != mode {
		if cerr := os.Chmod(path, mode); cerr != nil {
			ch.Kind = "error"
			ch.Detail = cerr.Error()
			return ch, cerr
		}
		ch.Kind = "restored"
		ch.Detail = fmt.Sprintf("mode repaired to %04o", mode)
		return ch, nil
	}
	ch.Kind = "unchanged"
	return ch, nil
}

func (o Options) ensureCrontab() (Change, error) {
	path := o.CrontabPath()
	ch := Change{Path: path}
	existing, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		ch.Kind = "error"
		ch.Detail = err.Error()
		return ch, err
	}
	existed := err == nil
	want := o.CrontabWithBlock(string(existing))
	if existed && want == string(existing) {
		ch.Kind = "unchanged"
		return ch, nil
	}
	if werr := writeFileAtomic(path, []byte(want), 0o600); werr != nil {
		ch.Kind = "error"
		ch.Detail = werr.Error()
		return ch, werr
	}
	if existed {
		ch.Kind = "restored"
		ch.Detail = "managed block repaired"
	} else {
		ch.Kind = "created"
	}
	return ch, nil
}

// Ensure (re)installs every artifact that is missing or modified and reports
// what changed. It is idempotent and is both the initial installer and the
// periodic self-heal action.
func (o Options) Ensure() ([]Change, error) {
	norm, err := o.normalized()
	if err != nil {
		return nil, err
	}
	o = norm
	if strings.TrimSpace(o.Binary) == "" {
		return nil, errors.New("selfheal: Binary required")
	}
	var changes []Change
	var errs []error
	c1, e1 := ensureFile(o.GuardScriptPath(), o.GuardScriptContent(), 0o700)
	changes = append(changes, c1)
	if e1 != nil {
		errs = append(errs, fmt.Errorf("guard script: %w", e1))
	}
	c2, e2 := ensureFile(o.LocalDPath(), o.LocalDScriptContent(), 0o755)
	changes = append(changes, c2)
	if e2 != nil {
		errs = append(errs, fmt.Errorf("local.d hook: %w", e2))
	}
	c3, e3 := o.ensureCrontab()
	changes = append(changes, c3)
	if e3 != nil {
		errs = append(errs, fmt.Errorf("crontab block: %w", e3))
	}
	return changes, errors.Join(errs...)
}

// Status inspects the managed artifacts without modifying anything.
func (o Options) Status() []Status {
	name := SanitizeName(o.Name)
	o.Name = name
	out := make([]Status, 0, 3)
	check := func(path, want string) {
		st := Status{Path: path}
		data, err := os.ReadFile(path)
		if err != nil {
			st.Detail = "missing"
			out = append(out, st)
			return
		}
		st.Present = true
		st.Intact = string(data) == want
		if !st.Intact {
			st.Detail = "content differs"
		}
		out = append(out, st)
	}
	check(o.GuardScriptPath(), o.GuardScriptContent())
	check(o.LocalDPath(), o.LocalDScriptContent())
	cronPath := o.CrontabPath()
	data, err := os.ReadFile(cronPath)
	st := Status{Path: cronPath}
	if err == nil {
		st.Present = true
		st.Intact = o.CrontabWithBlock(string(data)) == string(data)
		if !st.Intact {
			st.Detail = "managed block missing or modified"
		}
	} else {
		st.Detail = "missing"
	}
	out = append(out, st)
	return out
}

// RemoveArtifacts deletes the guard script, local.d hook, managed crontab
// block and log file. It does not stop a running process; use UninstallLocal
// for the full local removal. Only local CLI code should call this.
func (o Options) RemoveArtifacts() ([]Change, error) {
	norm, err := o.normalized()
	if err != nil {
		return nil, err
	}
	o = norm
	var changes []Change
	var errs []error
	removeFile := func(path string) {
		ch := Change{Path: path}
		if err := os.Remove(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				ch.Kind = "absent"
			} else {
				ch.Kind = "error"
				ch.Detail = err.Error()
				errs = append(errs, err)
			}
		} else {
			ch.Kind = "removed"
		}
		changes = append(changes, ch)
	}
	removeFile(o.GuardScriptPath())
	removeFile(o.LocalDPath())
	removeFile(o.LogPath())

	path := o.CrontabPath()
	ch := Change{Path: path}
	data, rerr := os.ReadFile(path)
	switch {
	case errors.Is(rerr, os.ErrNotExist):
		ch.Kind = "absent"
	case rerr != nil:
		ch.Kind = "error"
		ch.Detail = rerr.Error()
		errs = append(errs, rerr)
	default:
		begin, end := o.cronMarkers()
		normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
		if !strings.Contains(normalized, begin) {
			ch.Kind = "absent"
			ch.Detail = "no managed block"
			break
		}
		cleaned := stripManaged(normalized, begin, end)
		if strings.TrimSpace(cleaned) == "" {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				ch.Kind = "error"
				ch.Detail = err.Error()
				errs = append(errs, err)
			} else {
				ch.Kind = "removed"
			}
		} else {
			if !strings.HasSuffix(cleaned, "\n") {
				cleaned += "\n"
			}
			if err := writeFileAtomic(path, []byte(cleaned), 0o600); err != nil {
				ch.Kind = "error"
				ch.Detail = err.Error()
				errs = append(errs, err)
			} else {
				ch.Kind = "restored"
				ch.Detail = "managed block removed; other entries kept"
			}
		}
	}
	changes = append(changes, ch)
	return changes, errors.Join(errs...)
}

// ProtectedPaths lists artifacts that remote cleanup must never touch.
func ProtectedPaths(name, root string) []string {
	o := Options{Name: SanitizeName(name), Root: root}
	return []string{o.GuardScriptPath(), o.LocalDPath(), o.CrontabPath()}
}

// canonicalPath returns the absolute, symlink-resolved form of p when it (or
// its parent directory) exists, falling back to the cleaned absolute path.
func canonicalPath(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	dir, base := filepath.Split(abs)
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Clean(dir)); err == nil {
		return filepath.Join(resolvedDir, base)
	}
	return abs
}

func isAncestor(dir, child string) bool {
	rel, err := filepath.Rel(dir, child)
	if err != nil || rel == "." || rel == "" || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// IsProtectedOrAncestor reports whether candidate is one of the self-heal
// artifacts or a directory containing one. It is used to refuse remote
// cleanup tasks that would delete persistence state.
func IsProtectedOrAncestor(name, root, candidate string) bool {
	cand := canonicalPath(candidate)
	if cand == "" {
		return false
	}
	for _, p := range ProtectedPaths(name, root) {
		cp := canonicalPath(p)
		if cand == cp || isAncestor(cand, cp) {
			return true
		}
	}
	return false
}
