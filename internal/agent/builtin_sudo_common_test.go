package agent

import (
	"strings"
	"testing"
)

func TestSudoUidMinusOneArgsAndParser(t *testing.T) {
	args := sudoUidMinusOneArgs()
	want := []string{"-n", "-u#-1", "/bin/sh", "-c", "id -u; id"}
	if len(args) != len(want) {
		t.Fatalf("args=%v want %v", args, want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("args[%d]=%q want %q", i, args[i], want[i])
		}
	}
	positive := []string{
		"0\nuid=0(root) gid=0(root) groups=0(root)",
		"uid=0(root) gid=0(root) groups=0(root)\r\n",
		"0\r\n",
	}
	for _, out := range positive {
		if !parseSudoUidMinusOneOutput(out) {
			t.Errorf("expected root proof for output %q", out)
		}
	}
	negative := []string{
		"uid=1000(lab) gid=1000(lab) groups=1000(lab)",
		"sudo: a password is required",
		"Sorry, user lab is not allowed to execute '/bin/sh' as uid -1",
		"",
		"10",
	}
	for _, out := range negative {
		if parseSudoUidMinusOneOutput(out) {
			t.Errorf("false positive root proof for output %q", out)
		}
	}
	if !strings.Contains(strings.Join(args, " "), "-u#-1") {
		t.Fatal("argument vector must contain -u#-1")
	}
}
