package toxnet

import (
	"strings"
	"unicode/utf8"
)

const truncationMarker = "\n...[truncated]"

// FitReply bounds a reply to maxBytes without splitting a UTF-8 rune. If the
// text is truncated and there is room, a short marker is included inside the
// budget.
func FitReply(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReplyBytes
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncationMarker) {
		return cutUTF8(s, maxBytes)
	}
	return cutUTF8(s, maxBytes-len(truncationMarker)) + truncationMarker
}

// cutUTF8 returns the longest prefix of valid UTF-8 s whose byte length is at
// most maxBytes. If even the first rune does not fit, it returns "".
func cutUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for end < len(s) {
		_, size := utf8.DecodeRuneInString(s[end:])
		if size <= 0 || end+size > maxBytes {
			break
		}
		end += size
	}
	return s[:end]
}

// ChunkText splits a reply into chunks of at most limit bytes, never splitting
// a UTF-8 rune. The concatenation equals the valid-UTF-8 input whenever limit
// is at least the largest rune (4 bytes). For tiny limits below a rune's size,
// that rune is replaced with "?" so the byte bound still holds.
func ChunkText(s string, limit int) []string {
	if s == "" {
		return nil
	}
	if limit <= 0 {
		limit = MaxChunkBytes
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	var chunks []string
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			chunks = append(chunks, b.String())
			b.Reset()
		}
	}
	for _, r := range s {
		size := utf8.RuneLen(r)
		if size < 0 {
			size = utf8.RuneLen(utf8.RuneError)
		}
		if b.Len() > 0 && b.Len()+size > limit {
			flush()
		}
		if size > limit {
			// A single rune cannot fit in this chunk budget. Emit a one-byte
			// replacement (if any budget remains) instead of exceeding limit.
			if limit >= 1 {
				chunks = append(chunks, "?")
			}
			continue
		}
		b.WriteRune(r)
	}
	flush()
	return chunks
}
