package selfheal

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testOptions(root string) Options {
	return Options{
		Name:         "atomic-agent",
		Root:         root,
		Binary:       "/root/agent",
		GuardianArgs: []string{"-c2", "10.0.2.2:1995", "-enroll-token", "s e'cr et", "-watchdog", "-selfheal", "-selfheal-name", "atomic-agent"},
	}
}

func TestScriptGeneration(t *testing.T) {
	o := testOptions("")
	guard := o.GuardScriptContent()
	if !strings.HasPrefix(guard, "#!/bin/sh\n") {
		t.Fatalf("guard script missing shebang: %q", guard)
	}
	wantExec := "exec /root/agent -c2 10.0.2.2:1995 -enroll-token 's e'\\''cr et' -watchdog -selfheal -selfheal-name atomic-agent\n"
	if !strings.Contains(guard, wantExec) {
		t.Fatalf("guard script exec line mismatch.\nwant substring: %s\ngot:\n%s", wantExec, guard)
	}
	if !strings.Contains(guard, "-uninstall -selfheal-name atomic-agent") {
		t.Fatalf("guard script should document local-only uninstall: %s", guard)
	}

	locald := o.LocalDScriptContent()
	for _, want := range []string{
		"#!/bin/sh\n",
		"GUARD=/root/atomic-agent-guard.sh\n",
		"LOG=/root/atomic-agent-guard.log\n",
		"[ -x \"$GUARD\" ] || exit 0\n",
		"nohup \"$GUARD\" >>\"$LOG\" 2>&1 </dev/null &\n",
		"exit 0\n",
	} {
		if !strings.Contains(locald, want) {
			t.Fatalf("local.d script missing %q:\n%s", want, locald)
		}
	}
	if strings.Contains(locald, "s e") || strings.Contains(locald, "enroll-token") {
		t.Fatalf("world-readable local.d hook must not contain enrollment material:\n%s", locald)
	}

	if got, want := o.CronLine(), "* * * * * /root/atomic-agent-guard.sh >>/root/atomic-agent-guard.log 2>&1"; got != want {
		t.Fatalf("cron line = %q, want %q", got, want)
	}
	block := o.CronBlock()
	if !strings.HasPrefix(block, "# atomic-lab-selfheal:atomic-agent begin\n"+o.CronLine()+"\n# atomic-lab-selfheal:atomic-agent end\n") {
		t.Fatalf("unexpected cron block:\n%s", block)
	}
	if got, want := o.GuardScriptPath(), "/root/atomic-agent-guard.sh"; got != want {
		t.Fatalf("guard path = %q, want %q", got, want)
	}
	if got, want := o.LocalDPath(), "/etc/local.d/atomic-agent.start"; got != want {
		t.Fatalf("local.d path = %q, want %q", got, want)
	}
	if got, want := o.CrontabPath(), "/var/spool/cron/crontabs/root"; got != want {
		t.Fatalf("crontab path = %q, want %q", got, want)
	}
}

func TestScriptGenerationQuoting(t *testing.T) {
	o := Options{Name: "weird name/../x", Root: "/tmp/root with space", Binary: "/opt/agent bin/agent", GuardianArgs: []string{"-agent-id", "a'b"}}
	o.Name = SanitizeName(o.Name)
	guard := o.GuardScriptContent()
	if !strings.Contains(guard, "exec '/opt/agent bin/agent' -agent-id 'a'\\''b'\n") {
		t.Fatalf("binary / args not shell-quoted correctly:\n%s", guard)
	}
	locald := o.LocalDScriptContent()
	wantGuard := "GUARD='/tmp/root with space/root/" + SanitizeName("weird name/../x") + "-guard.sh'\n"
	if !strings.Contains(locald, wantGuard) {
		t.Fatalf("guard path not quoted in local.d script:\n%s", locald)
	}
}

func TestCrontabWithBlockIdempotentAndRepairsTampering(t *testing.T) {
	o := testOptions("")
	existing := "*/15 * * * * run-parts /etc/periodic/15min\nMAILTO=\"\"\n"
	once := o.CrontabWithBlock(existing)
	if !strings.HasPrefix(once, existing) {
		t.Fatalf("existing crontab entries not preserved:\n%s", once)
	}
	if strings.Count(once, "atomic-lab-selfheal:atomic-agent begin") != 1 || strings.Count(once, "atomic-lab-selfheal:atomic-agent end") != 1 {
		t.Fatalf("expected exactly one managed block:\n%s", once)
	}
	if twice := o.CrontabWithBlock(once); twice != once {
		t.Fatalf("CrontabWithBlock is not idempotent:\nfirst:\n%s\nsecond:\n%s", once, twice)
	}
	// Simulate an operator deleting the cron line, duplicating the block, and
	// editing inside a managed block.
	tamperedBlock := strings.Replace(o.CronBlock(), o.CronLine(), "# junk inside managed area\n0 0 * * * /tmp/evil", 1)
	tampered := existing + o.CronBlock() + tamperedBlock + o.CronBlock() + "keep-me\n"
	repaired := o.CrontabWithBlock(tampered)
	if strings.Count(repaired, "atomic-lab-selfheal:atomic-agent begin") != 1 {
		t.Fatalf("duplicate managed blocks not collapsed:\n%s", repaired)
	}
	if strings.Contains(repaired, "junk inside managed area") || strings.Contains(repaired, "0 0 * * *") {
		t.Fatalf("tampered managed content survived repair:\n%s", repaired)
	}
	if !strings.Contains(repaired, existing) {
		t.Fatalf("unrelated existing entries lost:\n%s", repaired)
	}
	if !strings.Contains(repaired, "keep-me\n") {
		t.Fatalf("unrelated trailing entry lost:\n%s", repaired)
	}
	if strings.Count(repaired, o.CronLine()) != 1 {
		t.Fatalf("expected exactly one canonical cron line:\n%s", repaired)
	}
	// Empty crontab -> block only.
	if got := o.CrontabWithBlock(""); got != o.CronBlock() {
		t.Fatalf("empty crontab: got %q want %q", got, o.CronBlock())
	}
}

func TestEnsureCreatesAndHeals(t *testing.T) {
	root := t.TempDir()
	o := testOptions(root)
	// Pre-existing unrelated root crontab entry that must survive every heal.
	if err := os.MkdirAll(filepath.Dir(o.CrontabPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	unrelated := "*/15 * * * * run-parts /etc/periodic/15min\n"
	if err := os.WriteFile(o.CrontabPath(), []byte(unrelated), 0o600); err != nil {
		t.Fatal(err)
	}

	changes, err := o.Ensure()
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if len(changes) != 3 {
		t.Fatalf("expected 3 changes, got %d: %+v", len(changes), changes)
	}
	for _, c := range changes {
		if c.Kind != "created" && c.Kind != "restored" {
			t.Fatalf("first Ensure: unexpected change %+v", c)
		}
	}
	for _, p := range []string{o.GuardScriptPath(), o.LocalDPath(), o.CrontabPath()} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("artifact %s missing after Ensure: %v", p, err)
		}
	}
	if runtime.GOOS != "windows" {
		for p, mode := range map[string]os.FileMode{o.GuardScriptPath(): 0o700, o.LocalDPath(): 0o755, o.CrontabPath(): 0o600} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != mode {
				t.Fatalf("%s mode = %04o, want %04o", p, fi.Mode().Perm(), mode)
			}
		}
	}
	if data, _ := os.ReadFile(o.CrontabPath()); !strings.Contains(string(data), unrelated) {
		t.Fatalf("unrelated crontab entry was lost: %s", data)
	}

	// Second Ensure is a no-op.
	changes, err = o.Ensure()
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	for _, c := range changes {
		if c.Kind != "unchanged" {
			t.Fatalf("second Ensure should be unchanged: %+v", c)
		}
	}

	// 1) Guard script deleted -> restored.
	if err := os.Remove(o.GuardScriptPath()); err != nil {
		t.Fatal(err)
	}
	changes, err = o.Ensure()
	if err != nil {
		t.Fatalf("Ensure after guard delete: %v", err)
	}
	if (changes[0].Kind != "created" && changes[0].Kind != "restored") || changes[1].Kind != "unchanged" || changes[2].Kind != "unchanged" {
		t.Fatalf("guard delete heal: %+v", changes)
	}
	if _, err := os.Stat(o.GuardScriptPath()); err != nil {
		t.Fatalf("guard script not restored: %v", err)
	}

	// 2) local.d hook modified -> restored with exact content.
	if err := os.WriteFile(o.LocalDPath(), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	changes, err = o.Ensure()
	if err != nil || changes[1].Kind != "restored" {
		t.Fatalf("local.d modify heal: %+v err=%v", changes, err)
	}
	if data, _ := os.ReadFile(o.LocalDPath()); string(data) != o.LocalDScriptContent() {
		t.Fatalf("local.d content not restored:\n%s", data)
	}

	// 3) Guard script modified -> restored.
	if err := os.WriteFile(o.GuardScriptPath(), []byte("#!/bin/sh\necho pwned\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	changes, err = o.Ensure()
	if err != nil || changes[0].Kind != "restored" {
		t.Fatalf("guard modify heal: %+v err=%v", changes, err)
	}
	if data, _ := os.ReadFile(o.GuardScriptPath()); string(data) != o.GuardScriptContent() {
		t.Fatalf("guard script content not restored:\n%s", data)
	}

	// 4) Crontab managed block removed -> restored, unrelated entries kept.
	if err := os.WriteFile(o.CrontabPath(), []byte(unrelated), 0o600); err != nil {
		t.Fatal(err)
	}
	changes, err = o.Ensure()
	if err != nil || changes[2].Kind != "restored" {
		t.Fatalf("crontab delete heal: %+v err=%v", changes, err)
	}
	data, _ := os.ReadFile(o.CrontabPath())
	if !strings.Contains(string(data), unrelated) || strings.Count(string(data), o.CronLine()) != 1 {
		t.Fatalf("crontab not healed correctly:\n%s", data)
	}

	// 5) Mode tampering on non-Windows -> repaired.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(o.LocalDPath(), 0o644); err != nil {
			t.Fatal(err)
		}
		changes, err = o.Ensure()
		if err != nil || changes[1].Kind != "restored" || !strings.Contains(changes[1].Detail, "mode") {
			t.Fatalf("local.d chmod heal: %+v err=%v", changes, err)
		}
		fi, _ := os.Stat(o.LocalDPath())
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("local.d mode not repaired: %04o", fi.Mode().Perm())
		}
	}

	// Status reflects intact artifacts.
	for _, st := range o.Status() {
		if !st.Present || !st.Intact {
			t.Fatalf("expected intact status, got %+v", st)
		}
	}
}

func TestRemoveArtifactsKeepsUnrelatedCrontabEntries(t *testing.T) {
	root := t.TempDir()
	o := testOptions(root)
	if err := os.MkdirAll(filepath.Dir(o.CrontabPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	unrelated := "*/15 * * * * run-parts /etc/periodic/15min\n"
	if err := os.WriteFile(o.CrontabPath(), []byte(unrelated), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Ensure(); err != nil {
		t.Fatal(err)
	}
	// Log file is produced by the hooks at runtime.
	if err := os.WriteFile(o.LogPath(), []byte("log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changes, err := o.RemoveArtifacts()
	if err != nil {
		t.Fatalf("RemoveArtifacts: %v", err)
	}
	if len(changes) != 4 {
		t.Fatalf("expected 4 changes, got %+v", changes)
	}
	for _, p := range []string{o.GuardScriptPath(), o.LocalDPath(), o.LogPath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s should be removed, stat err=%v", p, err)
		}
	}
	data, err := os.ReadFile(o.CrontabPath())
	if err != nil {
		t.Fatalf("crontab with unrelated entries should remain: %v", err)
	}
	if string(data) != unrelated {
		t.Fatalf("crontab after removal = %q, want %q", data, unrelated)
	}
	if strings.Contains(string(data), "atomic-lab-selfheal") {
		t.Fatalf("managed markers left behind: %s", data)
	}
	// Removing again reports absent for the files and absent block.
	changes, err = o.RemoveArtifacts()
	if err != nil {
		t.Fatalf("second RemoveArtifacts: %v", err)
	}
	for _, c := range changes {
		if c.Kind != "absent" {
			t.Fatalf("second RemoveArtifacts: unexpected change %+v", c)
		}
	}
}

func TestRemoveArtifactsDeletesCrontabWhenOnlyOurs(t *testing.T) {
	root := t.TempDir()
	o := testOptions(root)
	if _, err := o.Ensure(); err != nil {
		t.Fatal(err)
	}
	if _, err := o.RemoveArtifacts(); err != nil {
		t.Fatalf("RemoveArtifacts: %v", err)
	}
	if _, err := os.Stat(o.CrontabPath()); !os.IsNotExist(err) {
		t.Fatalf("crontab containing only our block should be removed, stat err=%v", err)
	}
}

func TestIsProtectedOrAncestor(t *testing.T) {
	root := t.TempDir()
	o := testOptions(root)
	if _, err := o.Ensure(); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(root, "tmp", "victim.log")
	if err := os.MkdirAll(filepath.Dir(unrelated), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelated, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(root, "root", "other.sh")
	if err := os.WriteFile(sibling, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path string
		want bool
	}{
		{o.GuardScriptPath(), true},
		{o.LocalDPath(), true},
		{o.CrontabPath(), true},
		{filepath.Dir(o.GuardScriptPath()), true}, // /root (or <root>/root) contains guard script
		{root, true},                              // temp root contains all artifacts
		{unrelated, false},
		{sibling, false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsProtectedOrAncestor("atomic-agent", root, tc.path); got != tc.want {
			t.Fatalf("IsProtectedOrAncestor(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
	// A different instance name does not protect our artifacts.
	if IsProtectedOrAncestor("other-name", root, o.GuardScriptPath()) {
		t.Fatalf("other instance name should not match")
	}
}

func TestFilterChildAndGuardianArgs(t *testing.T) {
	args := []string{
		"-c2", "10.0.2.2:1995", "-watchdog", "-selfheal", "-selfheal-name", "x",
		"-selfheal-root=/tmp/r", "-lock-dir", "/tmp/l", "-agent-id=vm-1",
		"-enroll-token", "secret", "-child", "-uninstall", "-heartbeat", "10s", "-watchdog=false",
	}
	child := ChildArgs(args)
	wantChild := []string{"-c2", "10.0.2.2:1995", "-agent-id=vm-1", "-enroll-token", "secret", "-heartbeat", "10s", "-child"}
	if strings.Join(child, "\x00") != strings.Join(wantChild, "\x00") {
		t.Fatalf("ChildArgs = %q, want %q", child, wantChild)
	}
	g := GuardianArgs(args, "atomic-agent", "/tmp/r", "/tmp/l")
	wantG := []string{"-c2", "10.0.2.2:1995", "-agent-id=vm-1", "-enroll-token", "secret", "-heartbeat", "10s",
		"-watchdog", "-selfheal", "-selfheal-name", "atomic-agent", "-selfheal-root", "/tmp/r", "-lock-dir", "/tmp/l"}
	if strings.Join(g, "\x00") != strings.Join(wantG, "\x00") {
		t.Fatalf("GuardianArgs = %q, want %q", g, wantG)
	}
	// Canonicalizing an already canonical list is stable (launcher content
	// installed by the guardian equals launcher content installed in plain
	// -selfheal mode, and every reboot rewrites identical bytes).
	g2 := GuardianArgs(g, "atomic-agent", "/tmp/r", "/tmp/l")
	if strings.Join(g2, "\x00") != strings.Join(g, "\x00") {
		t.Fatalf("GuardianArgs not stable: %q then %q", g, g2)
	}
	if !HasArgFlag(args, "watchdog") {
		t.Fatalf("raw args should contain -watchdog")
	}
	if HasArgFlag([]string{"-c2", "x", "--", "-agent-id"}, "agent-id") {
		t.Fatalf("flags after -- must not be treated as flags")
	}
}
