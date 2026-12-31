package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadBotHelloParsesRegistrationFrame(t *testing.T) {
	frame := []byte{0x00, 0x00, 0x00, 0x02, 0x06, 'x', '8', '6', '_', '6', '4'}
	for name, reader := range map[string]io.Reader{
		"one byte at a time": iotest.OneByteReader(bytes.NewReader(frame)),
		"full buffer":        bytes.NewReader(frame),
	} {
		h, err := readBotHello(reader)
		if err != nil {
			t.Fatalf("%s: readBotHello: %v", name, err)
		}
		if !h.IsBot || h.Version != 2 || h.Source != "x86_64" || h.Raw != [4]byte{0, 0, 0, 2} {
			t.Fatalf("%s: unexpected hello: %+v", name, h)
		}
	}
}

func TestReadBotHelloEmptySourceAndMaxSource(t *testing.T) {
	h, err := readBotHello(bytes.NewReader([]byte{0, 0, 0, 3, 0}))
	if err != nil || !h.IsBot || h.Version != 3 || h.Source != "" {
		t.Fatalf("empty source hello = %+v, err=%v", h, err)
	}

	src := strings.Repeat("s", 255)
	frame := append([]byte{0, 0, 0, 1, 255}, []byte(src)...)
	h, err = readBotHello(bytes.NewReader(frame))
	if err != nil || !h.IsBot || h.Source != src {
		t.Fatalf("max source hello failed: err=%v len=%d", err, len(h.Source))
	}

	truncated := append([]byte{0, 0, 0, 1, 10}, []byte("short")...)
	if _, err := readBotHello(bytes.NewReader(truncated)); err == nil {
		t.Fatal("truncated source accepted")
	}

	control := []byte{0, 0, 0, 1, 3, 'a', 0x1b, 'b'}
	if _, err := readBotHello(bytes.NewReader(control)); err == nil {
		t.Fatal("bot source with control characters accepted")
	}
}

func TestReadBotHelloClassifiesNonBotsAndPreservesPrefix(t *testing.T) {
	for _, prefix := range [][]byte{
		[]byte("admi"),
		[]byte("GET "),
		{0, 0, 0, 0}, // zero version is not a bot
		{0x01, 0, 0, 1},
	} {
		r := bufio.NewReader(bytes.NewReader(append(append([]byte{}, prefix...), []byte("nrest\r\n")...)))
		h, err := readBotHello(r)
		if err != nil {
			t.Fatalf("readBotHello(%q): %v", prefix, err)
		}
		if h.IsBot {
			t.Fatalf("prefix %x classified as bot", prefix)
		}
		if !bytes.Equal(h.Raw[:], prefix) {
			t.Fatalf("Raw = %x, want %x", h.Raw, prefix)
		}
		replay := bufio.NewReader(io.MultiReader(bytes.NewReader(h.Raw[:]), r))
		got, err := io.ReadAll(replay)
		if err != nil {
			t.Fatalf("replay read: %v", err)
		}
		want := append(append([]byte{}, prefix...), []byte("nrest\r\n")...)
		if !bytes.Equal(got, want) {
			t.Fatalf("replayed bytes = %q, want %q", got, want)
		}
	}
}

func TestReadBotHelloShortPrefixFails(t *testing.T) {
	for _, frame := range [][]byte{{}, {0}, {0, 0, 0}, {0, 0, 0, 2}} {
		if _, err := readBotHello(bytes.NewReader(frame)); err == nil {
			t.Errorf("frame %x accepted, want error", frame)
		}
	}
}

func TestReadProtocolLine(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("key-1|udp 127.0.0.1 5\tlen=64\r\n"))
	line, err := readProtocolLine(r, maxLineLen)
	if err != nil {
		t.Fatalf("readProtocolLine: %v", err)
	}
	if line != "key-1|udp 127.0.0.1 5len=64" {
		t.Errorf("line = %q", line)
	}

	r = bufio.NewReader(strings.NewReader("abc\x00ignored"))
	line, err = readProtocolLine(r, maxLineLen)
	if err != nil || line != "abc" {
		t.Errorf("NUL terminated line = %q, err=%v", line, err)
	}

	r = bufio.NewReader(strings.NewReader(strings.Repeat("a", maxLineLen+1) + "\n"))
	if _, err := readProtocolLine(r, maxLineLen); !errors.Is(err, errLineTooLong) {
		t.Errorf("oversized line error = %v, want errLineTooLong", err)
	}

	r = bufio.NewReader(strings.NewReader("abc"))
	if _, err := readProtocolLine(r, maxLineLen); err == nil {
		t.Error("unterminated line returned no error")
	}
}

type shortWriter struct {
	buf bytes.Buffer
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return w.buf.Write(p[:1])
}

func TestWriteFullHandlesShortWrites(t *testing.T) {
	w := &shortWriter{}
	payload := []byte("0123456789abcdef")
	if err := writeFull(w, payload); err != nil {
		t.Fatalf("writeFull: %v", err)
	}
	if !bytes.Equal(w.buf.Bytes(), payload) {
		t.Errorf("written = %q, want %q", w.buf.Bytes(), payload)
	}
}

func TestNetshiftEdgeCases(t *testing.T) {
	const addr = uint32(0xC0A80105) // 192.168.1.5
	if got := netshift(addr, 0); got != 0 {
		t.Errorf("netshift /0 = %d, want 0", got)
	}
	if got := netshift(addr, 32); got != addr {
		t.Errorf("netshift /32 = %x, want %x", got, addr)
	}
	if got := netshift(addr, 24); got != 0xC0A801 {
		t.Errorf("netshift /24 = %x, want c0a801", got)
	}
}
