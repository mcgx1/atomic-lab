//go:build linux

package keylog

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxKeyTextUSLayout(t *testing.T) {
	cases := []struct {
		code        uint16
		shift, caps bool
		want        string
		ok          bool
	}{
		{16, false, false, "q", true},    // KEY_Q
		{16, true, false, "Q", true},     // Shift+Q
		{16, false, true, "Q", true},     // Caps Lock
		{16, true, true, "q", true},      // Shift cancels Caps
		{30, false, false, "a", true},    // KEY_A
		{2, false, false, "1", true},     // KEY_1
		{2, true, false, "!", true},      // Shift+1
		{28, false, false, "\n", true},   // KEY_ENTER
		{14, false, false, "[BS]", true}, // KEY_BACKSPACE
		{57, false, false, " ", true},    // KEY_SPACE
		{999, false, false, "", false},
	}
	for _, c := range cases {
		got, ok := linuxKeyText(c.code, c.shift, c.caps)
		if ok != c.ok || got != c.want {
			t.Errorf("linuxKeyText(%d, shift=%v, caps=%v) = %q,%v want %q,%v", c.code, c.shift, c.caps, got, ok, c.want, c.ok)
		}
	}
}

func TestLinuxKeyStateEvents(t *testing.T) {
	k, err := New(Config{LogPath: filepath.Join(t.TempDir(), "evdev.log"), BufferBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	st := &linuxKeyState{}
	st.handle(k, keyLShift, 1)
	st.handle(k, 30, 1) // Shift+a -> A
	st.handle(k, keyLShift, 0)
	st.handle(k, 30, 1) // a
	st.handle(k, 30, 0)
	st.handle(k, keyCaps, 1) // Caps on
	st.handle(k, 30, 1)      // A
	st.handle(k, keyEnter, 1)
	_ = k.Flush()
	data, err := os.ReadFile(k.Stats().LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "AaA\n" {
		t.Fatalf("evdev text = %q, want %q", data, "AaA\n")
	}
	if k.Stats().Keystrokes != 4 {
		t.Fatalf("keystrokes = %d", k.Stats().Keystrokes)
	}
}
