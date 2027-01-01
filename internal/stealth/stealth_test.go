package stealth

import (
	"strings"
	"testing"
)

func TestSanitizeProcessName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"systemd-network", "systemd-network"},
		{"systemd-networkd", "systemd-network"},
		{"/usr/bin/agent", "agent"},
		{"  ", DefaultProcessName},
		{"bad name!", "bad_name!"},
		{strings.Repeat("a", 30), strings.Repeat("a", 15)},
		{"a\x00b", "a_b"},
	}
	for _, tc := range cases {
		if got := SanitizeProcessName(tc.in); got != tc.want {
			t.Errorf("SanitizeProcessName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSanitizeMemfdName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/usr/bin/agent", "agent"},
		{"bad name!", "bad_name"},
		{"..", "agent"},
		{"", "agent"},
	}
	for _, tc := range cases {
		if got := SanitizeMemfdName(tc.in); got != tc.want {
			t.Errorf("SanitizeMemfdName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := SanitizeMemfdName(strings.Repeat("b", 100)); len(got) > 64 {
		t.Fatalf("memfd name too long: %d", len(got))
	}
}

func TestBuildReexecEnv(t *testing.T) {
	base := []string{
		"ATOMIC_C2=10.0.2.2:1995",
		StageEnv + "=0",
		"ATOMIC_ENROLL_TOKEN=not-a-real-token",
		StageEnv + "=duplicate",
		OriginalEnv + "=/old/path",
		"PATH=/usr/bin",
	}
	original := append([]string(nil), base...)
	got := BuildReexecEnv(base, "/opt/lab/agent")

	if len(base) != len(original) {
		t.Fatal("BuildReexecEnv mutated its input slice")
	}
	for i := range base {
		if base[i] != original[i] {
			t.Fatalf("BuildReexecEnv mutated base[%d]", i)
		}
	}
	stage, originalPath, token, c2 := 0, 0, 0, 0
	for _, kv := range got {
		switch kv {
		case StageEnv + "=" + StageValue:
			stage++
		case OriginalEnv + "=/opt/lab/agent":
			originalPath++
		case "ATOMIC_ENROLL_TOKEN=not-a-real-token":
			token++
		case "ATOMIC_C2=10.0.2.2:1995":
			c2++
		}
		if strings.HasPrefix(kv, OriginalEnv+"=/old") || strings.HasPrefix(kv, StageEnv+"=0") || strings.HasPrefix(kv, StageEnv+"=duplicate") {
			t.Fatalf("stale stealth env survived: %q", kv)
		}
	}
	if stage != 1 || originalPath != 1 || token != 1 || c2 != 1 {
		t.Fatalf("unexpected env counts stage=%d original=%d token=%d c2=%d: %v", stage, originalPath, token, c2, got)
	}
}

func TestActiveFollowsStageEnv(t *testing.T) {
	t.Setenv(StageEnv, StageValue)
	if !Active() {
		t.Fatal("Active() = false with stage env set")
	}
	t.Setenv(StageEnv, "")
	if Active() {
		t.Fatal("Active() = true without stage env")
	}
}
