package toxnet

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFitReply(t *testing.T) {
	plain := strings.Repeat("a", 100)
	got := FitReply(plain, 50)
	if len(got) > 50 {
		t.Fatalf("FitReply len=%d > 50", len(got))
	}
	if !strings.HasSuffix(got, truncationMarker) {
		t.Fatalf("truncated reply lacks marker: %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncated reply is not valid UTF-8")
	}

	if got := FitReply("small", 50); got != "small" {
		t.Fatalf("short reply changed: %q", got)
	}
	if got := FitReply("exact", len("exact")); got != "exact" {
		t.Fatalf("reply at exact limit changed: %q", got)
	}

	cjk := strings.Repeat("中", 20) // 60 bytes
	for _, max := range []int{1, 2, 3, 5, 10, 15, 30, 59} {
		got := FitReply(cjk, max)
		if len(got) > max {
			t.Errorf("FitReply(cjk, %d) len=%d exceeds budget", max, len(got))
		}
		if !utf8.ValidString(got) {
			t.Errorf("FitReply(cjk, %d) is not valid UTF-8: %q", max, got)
		}
	}
	got = FitReply(cjk, 30)
	if !strings.HasSuffix(got, truncationMarker) {
		t.Errorf("FitReply(cjk, 30) lacks marker: %q", got)
	}

	invalid := string([]byte{0xff, 'a', 'b'})
	if got := FitReply(invalid, 100); !utf8.ValidString(got) {
		t.Errorf("FitReply did not repair invalid UTF-8: %q", got)
	}
}

func TestChunkTextASCII(t *testing.T) {
	s := strings.Repeat("a", 2500)
	chunks := ChunkText(s, 1200)
	if len(chunks) != 3 {
		t.Fatalf("chunks=%d, want 3", len(chunks))
	}
	wantLens := []int{1200, 1200, 100}
	for i, c := range chunks {
		if len(c) != wantLens[i] {
			t.Errorf("chunk %d len=%d, want %d", i, len(c), wantLens[i])
		}
	}
	if strings.Join(chunks, "") != s {
		t.Fatal("ASCII chunks do not reconstruct the reply")
	}
}

func TestChunkTextUTF8Boundaries(t *testing.T) {
	cjk := strings.Repeat("中", 1000) // 3000 bytes, 3 bytes each
	chunks := ChunkText(cjk, 1200)
	if len(chunks) != 3 {
		t.Fatalf("CJK chunks=%d, want 3", len(chunks))
	}
	for i, c := range chunks {
		if len(c) > 1200 {
			t.Errorf("CJK chunk %d len=%d > 1200", i, len(c))
		}
		if !utf8.ValidString(c) {
			t.Errorf("CJK chunk %d is not valid UTF-8", i)
		}
	}
	if strings.Join(chunks, "") != cjk {
		t.Fatal("CJK chunks do not reconstruct the reply")
	}

	mixed := "a中🙂b中中🙂c"
	for _, limit := range []int{4, 5, 6, 7, 8, 11} {
		chunks := ChunkText(mixed, limit)
		for i, c := range chunks {
			if len(c) > limit {
				t.Errorf("mixed limit=%d chunk %d len=%d exceeds limit", limit, i, len(c))
			}
			if !utf8.ValidString(c) {
				t.Errorf("mixed limit=%d chunk %d invalid UTF-8", limit, i)
			}
		}
		if strings.Join(chunks, "") != mixed {
			t.Errorf("mixed limit=%d chunks=%q do not reconstruct %q", limit, chunks, mixed)
		}
	}
}

func TestChunkTextTinyLimits(t *testing.T) {
	if chunks := ChunkText("abc", 1); strings.Join(chunks, "") != "abc" || len(chunks) != 3 {
		t.Fatalf("limit 1 ASCII chunks=%q", chunks)
	}
	for _, limit := range []int{1, 2} {
		chunks := ChunkText("中中", limit)
		for i, c := range chunks {
			if len(c) > limit {
				t.Errorf("limit=%d chunk %d len=%d exceeds limit", limit, i, len(c))
			}
			if !utf8.ValidString(c) {
				t.Errorf("limit=%d chunk %d invalid UTF-8", limit, i)
			}
		}
		if len(chunks) == 0 {
			t.Errorf("limit=%d produced no chunks", limit)
		}
	}
}

func TestChunkTextDefaultAndInvalid(t *testing.T) {
	if chunks := ChunkText("", 1200); chunks != nil {
		t.Fatalf("empty input chunks=%v, want nil", chunks)
	}
	s := strings.Repeat("z", 1300)
	chunks := ChunkText(s, 0)
	if len(chunks) != 2 || len(chunks[0]) != 1200 || len(chunks[1]) != 100 {
		t.Fatalf("default limit chunks lens=%d,%d", len(chunks[0]), len(chunks[len(chunks)-1]))
	}

	invalid := string([]byte{0xff, 'a', 0xfe, 'b'})
	chunks = ChunkText(invalid, 4)
	if len(chunks) == 0 {
		t.Fatal("invalid UTF-8 produced no chunks")
	}
	for i, c := range chunks {
		if len(c) > 4 || !utf8.ValidString(c) {
			t.Errorf("invalid-input chunk %d invalid or too long: %q", i, c)
		}
	}
}
