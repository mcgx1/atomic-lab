package persist

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ---- shell profile persistence (non-root friendly) ----

func profileMarkers(o Options) (string, string) {
	return "# atomic-lab:" + o.Name + " profile begin", "# atomic-lab:" + o.Name + " profile end"
}

// profileTargets edits existing ~/.bashrc, ~/.profile and ~/.zshrc, or creates
// ~/.profile when none of them exist.
func profileTargets(o Options) []string {
	home := o.homeDir()
	if home == "" {
		return nil
	}
	var targets []string
	for _, name := range []string{".bashrc", ".profile", ".zshrc"} {
		p := filepath.Join(home, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			targets = append(targets, p)
		}
	}
	if len(targets) == 0 {
		targets = []string{filepath.Join(home, ".profile")}
	}
	return targets
}

func profileBlock(o Options) string {
	begin, end := profileMarkers(o)
	cmd := o.CommandLine()
	return begin + "\n(command -v " + ShellQuote(o.Binary) + " >/dev/null 2>&1 && nohup " + cmd + " >/dev/null 2>&1 &)\n" + end + "\n"
}

func installProfile(o Options) (Result, error) {
	targets := profileTargets(o)
	if len(targets) == 0 {
		return Result{Method: "profile", Status: "error", Detail: "home directory unknown"}, errors.New("persist: home directory unknown")
	}
	begin, end := profileMarkers(o)
	block := profileBlock(o)
	var written []string
	var errs []error
	for _, p := range targets {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			errs = append(errs, err)
			continue
		}
		mode := os.FileMode(0o644)
		existing, err := os.ReadFile(p)
		if err == nil {
			if fi, serr := os.Stat(p); serr == nil {
				mode = fi.Mode().Perm()
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		cleaned, err := stripBlock(string(existing), begin, end)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		cleaned = strings.TrimRight(cleaned, "\n")
		if cleaned != "" {
			cleaned += "\n"
		}
		if err := os.WriteFile(p, []byte(cleaned+block), mode); err != nil {
			errs = append(errs, err)
			continue
		}
		written = append(written, p)
	}
	joined := errors.Join(errs...)
	if len(written) == 0 {
		return Result{Method: "profile", Status: "error", Detail: joined.Error()}, joined
	}
	return Result{Method: "profile", Path: strings.Join(written, ","), Status: "installed", Detail: fmt.Sprintf("%d shell startup file(s) updated", len(written))}, joined
}

func uninstallProfile(o Options) (Result, error) {
	begin, end := profileMarkers(o)
	var removed []string
	var errs []error
	for _, p := range profileTargets(o) {
		data, err := os.ReadFile(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if !strings.Contains(string(data), begin) {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		mode := fi.Mode().Perm()
		cleaned, err := stripBlock(string(data), begin, end)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		if err := os.WriteFile(p, []byte(cleaned), mode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Chmod(p, mode); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		removed = append(removed, p)
	}
	joined := errors.Join(errs...)
	if len(removed) == 0 {
		return Result{Method: "profile", Status: "absent", Detail: joined.Error()}, joined
	}
	return Result{Method: "profile", Path: strings.Join(removed, ","), Status: "removed"}, joined
}

func profileStatus(o Options) (Result, error) {
	begin, _ := profileMarkers(o)
	var present []string
	for _, p := range profileTargets(o) {
		if data, err := os.ReadFile(p); err == nil && strings.Contains(string(data), begin) {
			present = append(present, p)
		}
	}
	if len(present) > 0 {
		return Result{Method: "profile", Path: strings.Join(present, ","), Status: "present"}, nil
	}
	return Result{Method: "profile", Status: "absent"}, nil
}

// ---- per-user crontab persistence (works without root) ----

// crontabList/crontabInstall are variables so unit tests can substitute an
// in-memory crontab without touching the host's real crontab.
var (
	crontabList = func() (string, error) {
		out, err := exec.Command("crontab", "-l").CombinedOutput()
		if err != nil {
			if strings.Contains(strings.ToLower(string(out)), "no crontab") {
				return "", nil
			}
			return "", fmt.Errorf("crontab -l: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	crontabInstall = func(content string) error {
		cmd := exec.Command("crontab", "-")
		cmd.Stdin = strings.NewReader(content)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("crontab -: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
)

func userCronMarkers(o Options) (string, string) {
	return "# atomic-lab:" + o.Name + " usercron begin", "# atomic-lab:" + o.Name + " usercron end"
}

func userCronBlock(o Options) string {
	begin, end := userCronMarkers(o)
	cmd := o.CommandLine()
	return begin + "\n@reboot " + cmd + "\n" + o.CronSpec + " " + cmd + "\n" + end + "\n"
}

func installUserCron(o Options) (Result, error) {
	existing, err := crontabList()
	if err != nil {
		return Result{Method: "usercron", Status: "error", Detail: err.Error()}, err
	}
	begin, end := userCronMarkers(o)
	cleaned, err := stripBlock(existing, begin, end)
	if err != nil {
		return Result{Method: "usercron", Status: "error", Detail: err.Error()}, err
	}
	cleaned = strings.TrimRight(cleaned, "\n")
	if cleaned != "" {
		cleaned += "\n"
	}
	if err := crontabInstall(cleaned + userCronBlock(o)); err != nil {
		return Result{Method: "usercron", Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "usercron", Path: "crontab:" + o.User, Status: "installed", Detail: "@reboot and " + o.CronSpec + " schedule in user crontab"}, nil
}

func uninstallUserCron(o Options) (Result, error) {
	existing, err := crontabList()
	if err != nil {
		return Result{Method: "usercron", Status: "error", Detail: err.Error()}, err
	}
	begin, end := userCronMarkers(o)
	if !strings.Contains(existing, begin) {
		return Result{Method: "usercron", Status: "absent", Detail: "marker not present"}, nil
	}
	cleaned, err := stripBlock(existing, begin, end)
	if err != nil {
		return Result{Method: "usercron", Status: "error", Detail: err.Error()}, err
	}
	cleaned = strings.TrimRight(cleaned, "\n")
	if cleaned != "" {
		cleaned += "\n"
	}
	if err := crontabInstall(cleaned); err != nil {
		return Result{Method: "usercron", Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "usercron", Path: "crontab:" + o.User, Status: "removed"}, nil
}

func userCronStatus(o Options) (Result, error) {
	existing, err := crontabList()
	if err != nil {
		return Result{Method: "usercron", Status: "error", Detail: err.Error()}, err
	}
	begin, _ := userCronMarkers(o)
	if strings.Contains(existing, begin) {
		return Result{Method: "usercron", Path: "crontab:" + o.User, Status: "present"}, nil
	}
	return Result{Method: "usercron", Status: "absent"}, nil
}
