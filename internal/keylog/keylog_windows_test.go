//go:build windows

package keylog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlainASCII(t *testing.T) {
	cases := []struct {
		vk          int
		shift, caps bool
		want        string
	}{
		{'A', false, false, "a"},
		{'A', true, false, "A"},
		{'A', false, true, "A"},
		{'A', true, true, "a"},
		{'Z', false, false, "z"},
		{'0', false, false, "0"},
		{'1', true, false, "!"},
		{'9', true, false, "("},
		{0xBA, false, false, ";1"[0:1]},
		{0xBA, true, false, ":"},
		{0xBF, true, false, "?"},
		{0xDE, false, false, "'"},
		{0xDE, true, false, "\""},
		{0x20, false, false, ""},
	}
	for _, c := range cases {
		if got := plainASCII(c.vk, c.shift, c.caps); got != c.want {
			t.Errorf("plainASCII(%#x, shift=%v, caps=%v) = %q, want %q", c.vk, c.shift, c.caps, got, c.want)
		}
	}
}

func TestScanKeysEdgeDetectionAndModifiers(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "scan.log")
	k, err := New(Config{LogPath: logPath, BufferBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	prev := [256]bool{}
	held := map[int]bool{}
	down := func(vk int) bool { return held[vk] }
	layout := layoutForWindow(0)

	// Press H then I.
	held['H'] = true
	scanKeys(k, &prev, down, layout)
	held['I'] = true
	scanKeys(k, &prev, down, layout)
	// Holding H must not produce repeats.
	scanKeys(k, &prev, down, layout)
	// Release everything.
	held = map[int]bool{}
	scanKeys(k, &prev, down, layout)
	// Press H and Enter together.
	held = map[int]bool{'H': true, vkReturn: true}
	scanKeys(k, &prev, down, layout)
	// Release, then Shift+A must produce an uppercase letter (or lowercase
	// when Caps Lock is on, since Shift cancels Caps).
	held = map[int]bool{}
	scanKeys(k, &prev, down, layout)
	held = map[int]bool{vkLShift: true, 'A': true}
	scanKeys(k, &prev, down, layout)

	if err := k.Flush(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	// scanKeys walks virtual keys in ascending order, so Enter (0x0D) is
	// emitted before H (0x48) when both transition in the same pass.
	got := strings.ToLower(string(data))
	if got != "hi\nha" {
		t.Fatalf("scanKeys output = %q, want case-folded %q", data, "hi\nha")
	}
	if st := k.Stats(); st.Keystrokes != 5 {
		t.Fatalf("keystrokes = %d, want 5 (stats=%+v)", st.Keystrokes, st)
	}
}

func TestClipboardSnapshotSetAndRestore(t *testing.T) {
	orig, ok := clipboardSnapshot()
	if !ok {
		orig = ""
	}
	// Restore the original clipboard text (or clear it) whatever happens.
	t.Cleanup(func() {
		if orig == "" {
			if r, _, _ := procOpenClipboard.Call(0); r != 0 {
				procEmptyClipboard.Call()
				procCloseClipboard.Call()
			}
			return
		}
		for i := 0; i < 20 && !setClipboardText(orig); i++ {
			time.Sleep(20 * time.Millisecond)
		}
	})
	if !setClipboardText("atomic-lab clipboard probe 2026") {
		t.Skip("clipboard held by another process; skipping")
	}
	var got string
	var gotOK bool
	for i := 0; i < 20; i++ {
		got, gotOK = clipboardSnapshot()
		if gotOK && strings.Contains(got, "atomic-lab clipboard probe") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotOK || !strings.Contains(got, "atomic-lab clipboard probe 2026") {
		t.Fatalf("clipboard snapshot = %q ok=%v, want probe text", got, gotOK)
	}
	// Sequence must change on every new write.
	seq1, _, _ := procGetClipboardSequenceNumber.Call()
	for i := 0; i < 20 && !setClipboardText("second probe"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	seq2, _, _ := procGetClipboardSequenceNumber.Call()
	if seq2 <= seq1 {
		t.Fatalf("clipboard sequence did not advance: %d -> %d", seq1, seq2)
	}
}

func TestClipboardMonitorLogsSnapshot(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "clip.log")
	k, err := New(Config{LogPath: logPath, BufferBytes: 4096, MaxClipboardBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if !setClipboardText(strings.Repeat("CLIPDATA-", 20)) {
		t.Skip("clipboard held by another process; skipping")
	}
	var seqBase uintptr
	clipboardMonitor(k, &seqBase) // baseline read
	if !setClipboardText("atomic-lab-second-clip") {
		t.Skip("clipboard held by another process; skipping")
	}
	clipboardMonitor(k, &seqBase) // change -> logs snapshot
	if err := k.Flush(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	// Baseline logs the pre-existing content once; the change logs a second
	// snapshot with the new text.
	if !strings.Contains(string(data), "clipboard (initial)") ||
		!strings.Contains(string(data), "CLIPDATA-") ||
		!strings.Contains(string(data), "atomic-lab-second-clip") {
		t.Fatalf("clipboard snapshots not logged as expected:\n%q", data)
	}
	if st := k.Stats(); st.ClipboardEvents != 2 {
		t.Fatalf("clipboard events = %d, want 2", st.ClipboardEvents)
	}
	// No change -> no additional snapshot.
	clipboardMonitor(k, &seqBase)
	if st := k.Stats(); st.ClipboardEvents != 2 {
		t.Fatalf("unchanged clipboard produced extra event: %d", st.ClipboardEvents)
	}
}

func TestSpecialKeys(t *testing.T) {
	cases := map[int]string{
		vkReturn: "\n", vkBack: "[BS]", vkTab: "[TAB]", vkEscape: "[ESC]", vkSpace: " ",
		vkLeft: "[LEFT]", vkUp: "[UP]", vkRight: "[RIGHT]", vkDown: "[DOWN]", vkDelete: "[DEL]",
		vkF1: "[F1]", vkF1 + 11: "[F12]", vkNumPad0 + 5: "5",
	}
	for vk, want := range cases {
		got, ok := specialKey(vk)
		if !ok || got != want {
			t.Errorf("specialKey(%#x) = %q,%v want %q", vk, got, ok, want)
		}
	}
	for _, vk := range []int{vkShift, vkControl, vkMenu, vkLShift, vkRShift, vkCapital, vkLWin, vkApps} {
		if !isModifierKey(vk) {
			t.Errorf("vk %#x should be treated as modifier", vk)
		}
	}
	if _, ok := specialKey('A'); ok {
		t.Error("letter A must not be a special key")
	}
}
