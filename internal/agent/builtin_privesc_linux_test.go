//go:build linux && amd64

package agent

import (
	"strings"
	"testing"
)

func TestDirtyPipeOverwriteRejectsInvalidOffsets(t *testing.T) {
	path := "/etc/hosts"
	cases := []struct {
		name   string
		offset int64
		data   []byte
		want   string
	}{
		{"zero offset", 0, []byte("x"), "offset and data required"},
		{"page boundary", 4096, []byte("x"), "page boundary"},
		{"cross page", 4095, []byte("ab"), "cross page boundary"},
	}
	for _, tc := range cases {
		err := dirtyPipeOverwrite(path, tc.offset, tc.data)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err=%v, want substring %q", tc.name, err, tc.want)
		}
	}
	if err := dirtyPipeOverwrite(path, 1, nil); err == nil || !strings.Contains(err.Error(), "offset and data required") {
		t.Fatalf("empty data: err=%v", err)
	}
}
