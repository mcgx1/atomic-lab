// Package persist installs, inspects and removes host persistence for the
// Atomic-Lab agent. It targets disposable lab VMs only.
//
// File-based methods (cron, systemd, rc.local, XDG autostart, SSH authorized
// keys) work on every platform against a configurable Root prefix so they can
// be unit tested without touching the real host. Windows registry Run keys and
// scheduled tasks are implemented in persist_windows.go.
package persist

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Options describes one persistence installation.
type Options struct {
	// Root is an optional filesystem prefix (tests use a temp dir). Empty means
	// the real host root.
	Root string
	// Name identifies the persisted entry (file name, unit name, task name).
	Name string
	// Binary is the executable to launch. Defaults to the current executable.
	Binary string
	Args   []string
	// Method is one of Methods(); empty means all applicable methods.
	Method string
	// CronSpec is the cron schedule; empty means every 5 minutes.
	CronSpec string
	// User is the account used in cron.d / systemd context.
	User string
	// HomeDir overrides the user's home directory (for xdg / sshkey).
	HomeDir string
	// PublicKey is an OpenSSH public key line for the "sshkey" method.
	PublicKey string
	// Env holds extra environment variables embedded in the unit/desktop file.
	Env map[string]string
}

// Result is the outcome of one method operation.
type Result struct {
	Method string `json:"method"`
	Path   string `json:"path,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

var (
	// ErrUnsupported is returned when a method is not implemented on this OS.
	ErrUnsupported = errors.New("persist: method not supported on this platform")
	// ErrUnknownMethod is returned for an unknown method name.
	ErrUnknownMethod = errors.New("persist: unknown persistence method")
	// ErrUnterminatedBlock is returned when a begin marker exists without a
	// matching end marker; the input file must be left unchanged.
	ErrUnterminatedBlock = errors.New("persist: begin marker without matching end marker")
)

// systemctlExec runs systemctl with args. It is a variable so tests can
// substitute a fake. A missing systemctl is reported as
// errSystemctlUnavailable so callers can skip best-effort activation on
// systems without systemd.
var systemctlExec = func(args ...string) error {
	path, err := exec.LookPath("systemctl")
	if err != nil {
		return errSystemctlUnavailable
	}
	out, err := exec.Command(path, args...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

var errSystemctlUnavailable = errors.New("systemctl not available")

// systemdShouldCall reports whether systemd unit operations should invoke
// systemctl. Tests override it to exercise the systemctl path against a temp
// Root without touching the real host.
var systemdShouldCall = func(o Options) bool {
	return o.Root == "" && runtime.GOOS == "linux"
}

type systemctlReport struct {
	notes []string
	errs  []error
}

// run invokes one systemctl action and records its outcome. A missing
// systemctl is recorded as a note, not an error (best-effort semantics).
func (r *systemctlReport) run(user bool, args ...string) {
	full := append([]string(nil), args...)
	if user {
		full = append([]string{"--user"}, full...)
	}
	err := systemctlExec(full...)
	if errors.Is(err, errSystemctlUnavailable) {
		r.notes = append(r.notes, "systemctl not available; skipped")
		return
	}
	if err != nil {
		r.notes = append(r.notes, "systemctl "+strings.Join(full, " ")+" failed")
		r.errs = append(r.errs, fmt.Errorf("systemctl %s: %w", strings.Join(full, " "), err))
		return
	}
	r.notes = append(r.notes, "systemctl "+strings.Join(full, " "))
}

func (r *systemctlReport) detail() string { return strings.Join(r.notes, "; ") }
func (r *systemctlReport) err() error     { return errors.Join(r.errs...) }

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// Methods lists the persistence methods available on the current platform.
func Methods() []string {
	if runtime.GOOS == "windows" {
		return []string{"runkey", "schtask", "startup", "xdg", "sshkey"}
	}
	return []string{"cron", "systemd", "rclocal", "profile", "userunit", "xdg", "sshkey", "usercron"}
}

// AllMethods lists every method name accepted by Install/Uninstall/Status.
func AllMethods() []string {
	return []string{"cron", "systemd", "rclocal", "profile", "userunit", "usercron", "xdg", "sshkey", "runkey", "schtask", "startup"}
}

func validMethod(m string) bool {
	for _, x := range AllMethods() {
		if x == m {
			return true
		}
	}
	return false
}

func sanitizeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "atomic-agent"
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
		return "atomic-agent"
	}
	return out
}

func (o *Options) normalize() error {
	if o.Name == "" {
		o.Name = "atomic-agent"
	}
	o.Name = sanitizeName(o.Name)
	if o.Binary == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("persist: cannot determine executable: %w", err)
		}
		o.Binary = exe
	}
	if o.CronSpec == "" {
		o.CronSpec = "*/5 * * * *"
	}
	if strings.ContainsAny(o.CronSpec, "\r\n") {
		return errors.New("persist: CronSpec must be a single line")
	}
	if o.User == "" {
		o.User = "root"
	}
	return nil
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

// CommandLine returns the POSIX command line used by cron/systemd/rc.local.
func (o Options) CommandLine() string {
	parts := []string{ShellQuote(o.Binary)}
	for _, a := range o.Args {
		parts = append(parts, ShellQuote(a))
	}
	return strings.Join(parts, " ")
}

func windowsQuote(s string) string {
	// Always quote: unquoted paths with spaces break the command line, and
	// Run keys / .cmd launchers tolerate quoting of bare tokens fine.
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// CommandLineWindows returns the quoted command line stored in Run keys/tasks.
func (o Options) CommandLineWindows() string {
	parts := []string{windowsQuote(o.Binary)}
	for _, a := range o.Args {
		parts = append(parts, windowsQuote(a))
	}
	return strings.Join(parts, " ")
}

func (o Options) homeDir() string {
	if o.HomeDir != "" {
		return o.HomeDir
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return ""
}

func envLines(env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := strings.ReplaceAll(env[k], "\n", " ")
		fmt.Fprintf(&b, "Environment=%s=%s\n", k, v)
	}
	return b.String()
}

func (o Options) ensureNoNewlines() error {
	if strings.ContainsAny(o.Name, "\r\n") || strings.ContainsAny(o.User, "\r\n") {
		return errors.New("persist: name/user must not contain newlines")
	}
	for _, a := range o.Args {
		if strings.ContainsAny(a, "\r\n") {
			return errors.New("persist: arguments must not contain newlines")
		}
	}
	for k, v := range o.Env {
		if strings.ContainsAny(k, "=\r\n") || strings.ContainsAny(v, "\r\n") {
			return errors.New("persist: invalid environment entry")
		}
	}
	return nil
}

// defaultMethods selects the methods used when Options.Method is empty.
func defaultMethods(o Options) []string {
	if runtime.GOOS == "windows" {
		m := []string{"runkey", "schtask"}
		if o.HomeDir != "" {
			m = append(m, "xdg")
		}
		if o.PublicKey != "" {
			m = append(m, "sshkey")
		}
		return m
	}
	m := []string{"cron", "systemd", "rclocal"}
	if o.homeDir() != "" {
		m = append(m, "profile", "userunit", "xdg")
	}
	if o.PublicKey != "" {
		m = append(m, "sshkey")
	}
	return m
}

// Install installs one or all applicable persistence methods.
func Install(opts Options) ([]Result, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	if err := opts.ensureNoNewlines(); err != nil {
		return nil, err
	}
	methods := defaultMethods(opts)
	if opts.Method != "" {
		if !validMethod(opts.Method) {
			return nil, fmt.Errorf("%w: %s", ErrUnknownMethod, opts.Method)
		}
		methods = []string{opts.Method}
	}
	var results []Result
	var errs []error
	for _, m := range methods {
		res, err := installOne(opts, m)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m, err))
			results = append(results, Result{Method: m, Status: "error", Detail: err.Error()})
			continue
		}
		results = append(results, res)
	}
	return results, errors.Join(errs...)
}

// Uninstall removes one or all applicable persistence methods.
func Uninstall(opts Options) ([]Result, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	methods := defaultMethods(opts)
	if opts.Method != "" {
		if !validMethod(opts.Method) {
			return nil, fmt.Errorf("%w: %s", ErrUnknownMethod, opts.Method)
		}
		methods = []string{opts.Method}
	}
	var results []Result
	var errs []error
	for _, m := range methods {
		res, err := uninstallOne(opts, m)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m, err))
			results = append(results, Result{Method: m, Status: "error", Detail: err.Error()})
			continue
		}
		results = append(results, res)
	}
	return results, errors.Join(errs...)
}

// Status reports the presence of one or all applicable methods.
func Status(opts Options) ([]Result, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	methods := Methods()
	if opts.Method != "" {
		if !validMethod(opts.Method) {
			return nil, fmt.Errorf("%w: %s", ErrUnknownMethod, opts.Method)
		}
		methods = []string{opts.Method}
	}
	results := make([]Result, 0, len(methods))
	for _, m := range methods {
		res, err := statusOne(opts, m)
		if err != nil {
			res = Result{Method: m, Status: "error", Detail: err.Error()}
		}
		results = append(results, res)
	}
	return results, nil
}

func installOne(o Options, method string) (Result, error) {
	switch method {
	case "cron":
		return installCron(o)
	case "systemd":
		return installSystemd(o)
	case "rclocal":
		return installRcLocal(o)
	case "profile":
		return installProfile(o)
	case "userunit":
		return installUserUnit(o)
	case "usercron":
		return installUserCron(o)
	case "xdg":
		return installXDG(o)
	case "sshkey":
		return installSSHKey(o)
	case "runkey":
		return installRunKey(o)
	case "schtask":
		return installSchtask(o)
	case "startup":
		return installStartup(o)
	default:
		return Result{}, fmt.Errorf("%w: %s", ErrUnknownMethod, method)
	}
}

func uninstallOne(o Options, method string) (Result, error) {
	switch method {
	case "cron":
		return removeFileResult(o, method, cronPath(o))
	case "systemd":
		return uninstallSystemd(o)
	case "rclocal":
		return uninstallRcLocal(o)
	case "profile":
		return uninstallProfile(o)
	case "userunit":
		return uninstallUserUnit(o)
	case "usercron":
		return uninstallUserCron(o)
	case "xdg":
		return removeFileResult(o, method, xdgPath(o))
	case "sshkey":
		return uninstallSSHKey(o)
	case "runkey":
		return uninstallRunKey(o)
	case "schtask":
		return uninstallSchtask(o)
	case "startup":
		return uninstallStartup(o)
	default:
		return Result{}, fmt.Errorf("%w: %s", ErrUnknownMethod, method)
	}
}

func statusOne(o Options, method string) (Result, error) {
	switch method {
	case "cron":
		return fileStatus(method, cronPath(o))
	case "systemd":
		return systemdStatus(o)
	case "rclocal":
		return rcLocalStatus(o)
	case "profile":
		return profileStatus(o)
	case "userunit":
		return userUnitStatus(o)
	case "usercron":
		return userCronStatus(o)
	case "xdg":
		return fileStatus(method, xdgPath(o))
	case "sshkey":
		return sshKeyStatus(o)
	case "runkey":
		return runKeyStatus(o)
	case "schtask":
		return schtaskStatus(o)
	case "startup":
		return startupStatus(o)
	default:
		return Result{}, fmt.Errorf("%w: %s", ErrUnknownMethod, method)
	}
}

func fileStatus(method, path string) (Result, error) {
	if _, err := os.Stat(path); err == nil {
		return Result{Method: method, Path: path, Status: "present"}, nil
	} else if errors.Is(err, os.ErrNotExist) {
		return Result{Method: method, Path: path, Status: "absent"}, nil
	} else {
		return Result{Method: method, Path: path, Status: "error", Detail: err.Error()}, nil
	}
}

func removeFileResult(o Options, method, path string) (Result, error) {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{Method: method, Path: path, Status: "absent", Detail: "nothing to remove"}, nil
		}
		return Result{Method: method, Path: path, Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: method, Path: path, Status: "removed"}, nil
}

// ---- cron ----

func cronPath(o Options) string {
	return filepath.Join(o.Root, "/etc/cron.d", o.Name)
}

func cronContent(o Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by Atomic-Lab (lab-only persistence: %s)\n", o.Name)
	b.WriteString("SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n")
	cmd := o.CommandLine()
	fmt.Fprintf(&b, "@reboot %s %s\n", o.User, cmd)
	fmt.Fprintf(&b, "%s %s %s\n", o.CronSpec, o.User, cmd)
	return b.String()
}

func installCron(o Options) (Result, error) {
	path := cronPath(o)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.WriteFile(path, []byte(cronContent(o)), 0o644); err != nil {
		return Result{Method: "cron", Path: path, Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "cron", Path: path, Status: "installed", Detail: "@reboot and " + o.CronSpec + " schedule"}, nil
}

// ---- systemd ----

func systemdUnitPath(o Options) string {
	return filepath.Join(o.Root, "/etc/systemd/system", o.Name+".service")
}
func systemdWantPath(o Options) string {
	return filepath.Join(o.Root, "/etc/systemd/system/multi-user.target.wants", o.Name+".service")
}

func systemdContent(o Options) string {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n", o.Name)
	b.WriteString("After=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", o.CommandLine())
	b.WriteString("Restart=always\nRestartSec=10\n")
	b.WriteString(envLines(o.Env))
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

func installSystemd(o Options) (Result, error) {
	unit := systemdUnitPath(o)
	want := systemdWantPath(o)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.MkdirAll(filepath.Dir(want), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.WriteFile(unit, []byte(systemdContent(o)), 0o644); err != nil {
		return Result{Method: "systemd", Path: unit, Status: "error", Detail: err.Error()}, err
	}
	_ = os.Remove(want)
	linkErr := os.Symlink("../"+o.Name+".service", want)
	detail := "unit written and enabled via multi-user.target.wants"
	if linkErr != nil {
		// Windows without symlink privilege: keep a plain marker file so the
		// enablement is still recorded; real Linux uses the symlink.
		_ = os.WriteFile(want, []byte("../"+o.Name+".service\n"), 0o644)
		detail = "unit written; wants link fallback: " + linkErr.Error()
	}
	if systemdShouldCall(o) {
		var rep systemctlReport
		rep.run(false, "daemon-reload")
		rep.run(false, "enable", o.Name+".service")
		if d := rep.detail(); d != "" {
			detail += "; " + d
		}
		if err := rep.err(); err != nil {
			detail += "; unit written but activation failed: " + err.Error()
			return Result{Method: "systemd", Path: unit, Status: "error", Detail: detail}, err
		}
	}
	return Result{Method: "systemd", Path: unit, Status: "installed", Detail: detail}, nil
}

func uninstallSystemd(o Options) (Result, error) {
	unit, want := systemdUnitPath(o), systemdWantPath(o)
	existed := pathExists(unit) || pathExists(want)
	var rep systemctlReport
	if existed && systemdShouldCall(o) {
		// Disable before unlinking the unit so systemd can find it.
		rep.run(false, "disable", o.Name+".service")
	}
	var errs []error
	removed := false
	for _, p := range []string{want, unit} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		} else if err == nil {
			removed = true
		}
	}
	if len(errs) > 0 {
		return Result{Method: "systemd", Path: unit, Status: "error", Detail: errors.Join(errs...).Error()}, errors.Join(errs...)
	}
	if removed && systemdShouldCall(o) {
		rep.run(false, "daemon-reload")
		rep.run(false, "reset-failed", o.Name+".service")
	}
	if sysErr := rep.err(); sysErr != nil {
		base := "removed"
		if !removed {
			base = "absent"
		}
		return Result{Method: "systemd", Path: unit, Status: "error", Detail: base + "; " + rep.detail() + "; " + sysErr.Error()}, sysErr
	}
	if !removed {
		return Result{Method: "systemd", Path: unit, Status: "absent", Detail: joinedDetail("nothing to remove", rep.detail())}, nil
	}
	return Result{Method: "systemd", Path: unit, Status: "removed", Detail: rep.detail()}, nil
}

func joinedDetail(a, b string) string {
	if b == "" {
		return a
	}
	return a + "; " + b
}

func systemdStatus(o Options) (Result, error) {
	unit := systemdUnitPath(o)
	res, err := fileStatus("systemd", unit)
	if err != nil || res.Status != "present" {
		return res, err
	}
	if _, err := os.Lstat(systemdWantPath(o)); err == nil {
		res.Detail = "enabled in multi-user.target.wants"
	} else {
		res.Detail = "unit present but not enabled"
	}
	return res, nil
}

// ---- rc.local ----

func rcLocalPath(o Options) string { return filepath.Join(o.Root, "/etc/rc.local") }

func rcMarker(o Options) (string, string) {
	return "# atomic-lab:" + o.Name + " begin", "# atomic-lab:" + o.Name + " end"
}

// stripBlock removes complete begin..end marker blocks. If a begin marker has
// no matching end marker it returns the original data unchanged together with
// ErrUnterminatedBlock, so a truncated or hand-edited file is never cut to EOF.
func stripBlock(data string, begin, end string) (string, error) {
	lines := strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	skipping := false
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if skipping {
			if trimmed == end {
				skipping = false
			}
			continue
		}
		if trimmed == begin {
			skipping = true
			continue
		}
		out = append(out, ln)
	}
	if skipping {
		return data, ErrUnterminatedBlock
	}
	return strings.Join(out, "\n"), nil
}

func installRcLocal(o Options) (Result, error) {
	path := rcLocalPath(o)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Result{}, err
	}
	begin, end := rcMarker(o)
	existing, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Result{}, err
	}
	base, err := stripBlock(string(existing), begin, end)
	if err != nil {
		return Result{Method: "rclocal", Path: path, Status: "error", Detail: err.Error()}, err
	}
	base = strings.TrimSpace(base)
	if base == "" {
		base = "#!/bin/sh -e"
	}
	block := begin + "\n" + o.CommandLine() + " >/dev/null 2>&1 &\n" + end
	// Insert before a trailing "exit 0" when present so the payload still runs.
	lines := strings.Split(base, "\n")
	insertAt := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) == "exit 0" {
			insertAt = i
			break
		}
	}
	newLines := make([]string, 0, len(lines)+4)
	newLines = append(newLines, lines[:insertAt]...)
	newLines = append(newLines, block)
	newLines = append(newLines, lines[insertAt:]...)
	content := strings.Join(newLines, "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		return Result{Method: "rclocal", Path: path, Status: "error", Detail: err.Error()}, err
	}
	_ = os.Chmod(path, 0o755)
	return Result{Method: "rclocal", Path: path, Status: "installed", Detail: "hook inserted before exit 0"}, nil
}

func uninstallRcLocal(o Options) (Result, error) {
	path := rcLocalPath(o)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{Method: "rclocal", Path: path, Status: "absent", Detail: "nothing to remove"}, nil
		}
		return Result{}, err
	}
	begin, end := rcMarker(o)
	if !strings.Contains(string(data), begin) {
		return Result{Method: "rclocal", Path: path, Status: "absent", Detail: "marker not present"}, nil
	}
	cleaned, err := stripBlock(string(data), begin, end)
	if err != nil {
		return Result{Method: "rclocal", Path: path, Status: "error", Detail: err.Error()}, err
	}
	if err := os.WriteFile(path, []byte(cleaned), 0o755); err != nil {
		return Result{}, err
	}
	return Result{Method: "rclocal", Path: path, Status: "removed"}, nil
}

func rcLocalStatus(o Options) (Result, error) {
	path := rcLocalPath(o)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{Method: "rclocal", Path: path, Status: "absent"}, nil
		}
		return Result{Method: "rclocal", Path: path, Status: "error", Detail: err.Error()}, nil
	}
	begin, _ := rcMarker(o)
	if strings.Contains(string(data), begin) {
		return Result{Method: "rclocal", Path: path, Status: "present"}, nil
	}
	return Result{Method: "rclocal", Path: path, Status: "absent"}, nil
}

// ---- XDG autostart ----

func xdgPath(o Options) string {
	return filepath.Join(o.homeDir(), ".config", "autostart", o.Name+".desktop")
}

func xdgContent(o Options) string {
	var b strings.Builder
	b.WriteString("[Desktop Entry]\nType=Application\n")
	fmt.Fprintf(&b, "Name=%s\n", o.Name)
	fmt.Fprintf(&b, "Exec=%s\n", o.CommandLine())
	b.WriteString("X-GNOME-Autostart-enabled=true\nTerminal=false\n")
	return b.String()
}

func installXDG(o Options) (Result, error) {
	home := o.homeDir()
	if home == "" {
		return Result{Method: "xdg", Status: "error", Detail: "home directory unknown"}, errors.New("persist: home directory unknown")
	}
	path := xdgPath(o)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.WriteFile(path, []byte(xdgContent(o)), 0o644); err != nil {
		return Result{Method: "xdg", Path: path, Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "xdg", Path: path, Status: "installed"}, nil
}

// ---- SSH authorized_keys ----

func sshKeyMarkers(o Options) (string, string) {
	return "# atomic-lab:" + o.Name + " begin", "# atomic-lab:" + o.Name + " end"
}

func sshKeyTargets(o Options) []string {
	var targets []string
	if o.Root != "" {
		targets = append(targets, filepath.Join(o.Root, "/root/.ssh/authorized_keys"))
		if h := o.HomeDir; h != "" {
			targets = append(targets, filepath.Join(h, ".ssh", "authorized_keys"))
		}
	} else {
		targets = append(targets, filepath.Join("/root/.ssh/authorized_keys"))
		if h := o.homeDir(); h != "" && h != "/root" {
			targets = append(targets, filepath.Join(h, ".ssh", "authorized_keys"))
		}
	}
	seen := map[string]bool{}
	out := targets[:0]
	for _, t := range targets {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func installSSHKey(o Options) (Result, error) {
	key := strings.TrimSpace(o.PublicKey)
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return Result{Method: "sshkey", Status: "error", Detail: "valid single-line PublicKey required"}, errors.New("persist: PublicKey required for sshkey method")
	}
	begin, end := sshKeyMarkers(o)
	block := begin + "\n" + key + "\n" + end + "\n"
	var targets []string
	var errs []error
	for _, path := range sshKeyTargets(o) {
		// On the real host only root may write /root; skip silently if it fails.
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		existing, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		cleaned, err := stripBlock(string(existing), begin, end)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		if cleaned != "" && !strings.HasSuffix(cleaned, "\n") {
			cleaned += "\n"
		}
		if err := os.WriteFile(path, []byte(cleaned+block), 0o600); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		_ = os.Chmod(path, 0o600)
		targets = append(targets, path)
	}
	if len(targets) == 0 {
		return Result{Method: "sshkey", Status: "error", Detail: errors.Join(errs...).Error()}, errors.Join(errs...)
	}
	return Result{Method: "sshkey", Path: strings.Join(targets, ","), Status: "installed", Detail: fmt.Sprintf("%d authorized_keys file(s) updated", len(targets))}, errors.Join(errs...)
}

func uninstallSSHKey(o Options) (Result, error) {
	begin, end := sshKeyMarkers(o)
	var removed []string
	var errs []error
	for _, path := range sshKeyTargets(o) {
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		if !strings.Contains(string(data), begin) {
			continue
		}
		cleaned, err := stripBlock(string(data), begin, end)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		if err := os.WriteFile(path, []byte(cleaned), 0o600); err != nil {
			errs = append(errs, err)
			continue
		}
		removed = append(removed, path)
	}
	if len(removed) == 0 {
		return Result{Method: "sshkey", Status: "absent", Detail: errors.Join(errs...).Error()}, errors.Join(errs...)
	}
	return Result{Method: "sshkey", Path: strings.Join(removed, ","), Status: "removed"}, errors.Join(errs...)
}

func sshKeyStatus(o Options) (Result, error) {
	begin, _ := sshKeyMarkers(o)
	var present []string
	for _, path := range sshKeyTargets(o) {
		if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), begin) {
			present = append(present, path)
		}
	}
	if len(present) > 0 {
		return Result{Method: "sshkey", Path: strings.Join(present, ","), Status: "present"}, nil
	}
	return Result{Method: "sshkey", Status: "absent"}, nil
}
