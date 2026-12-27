package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	f := NewFrame(TypeHello, 42, FlagRequestACK, []byte(`{"ok":true}`))
	raw, err := f.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(raw) != HeaderSize+len(f.Payload) {
		t.Fatalf("unexpected raw length %d", len(raw))
	}
	got, err := ReadFrame(bytes.NewReader(raw), 0)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.Version != Version || got.Type != TypeHello || got.Seq != 42 || got.Flags != FlagRequestACK {
		t.Fatalf("header mismatch: %+v", got)
	}
	if !bytes.Equal(got.Payload, f.Payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestFrameEmptyPayload(t *testing.T) {
	f := NewFrame(TypeHeartbeat, 1, 0, nil)
	raw, _ := f.MarshalBinary()
	got, err := ReadFrame(bytes.NewReader(raw), 1024)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got.Payload) != 0 {
		t.Fatalf("expected empty payload, got %q", got.Payload)
	}
}

func TestFrameRejectsBadMagic(t *testing.T) {
	raw, _ := NewFrame(TypeHello, 1, 0, nil).MarshalBinary()
	copy(raw[0:4], "XXXX")
	_, err := ReadFrame(bytes.NewReader(raw), 0)
	if !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}
}

func TestFrameRejectsUnsupportedVersion(t *testing.T) {
	raw, _ := NewFrame(TypeHello, 1, 0, nil).MarshalBinary()
	raw[4] = 99
	_, err := ReadFrame(bytes.NewReader(raw), 0)
	if !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
	}
}

func TestFrameRejectsOversizedPayload(t *testing.T) {
	hdr := make([]byte, HeaderSize)
	copy(hdr[0:4], Magic)
	hdr[4] = Version
	binary.BigEndian.PutUint16(hdr[5:7], uint16(TypeHello))
	binary.BigEndian.PutUint32(hdr[17:21], 4096)
	_, err := ReadFrame(bytes.NewReader(hdr), 1024)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestFrameRejectsTruncated(t *testing.T) {
	raw, _ := NewFrame(TypeHello, 1, 0, []byte("hello")).MarshalBinary()
	cases := [][]byte{nil, raw[:5], raw[:HeaderSize], raw[:len(raw)-1]}
	for i, c := range cases {
		_, err := ReadFrame(bytes.NewReader(c), 0)
		if !errors.Is(err, ErrShortFrame) {
			t.Fatalf("case %d: expected ErrShortFrame, got %v", i, err)
		}
	}
}

func TestFrameRejectsNilAndTooBig(t *testing.T) {
	var f *Frame
	if _, err := f.MarshalBinary(); !errors.Is(err, ErrNilFrame) {
		t.Fatalf("nil frame: %v", err)
	}
	f = &Frame{Payload: make([]byte, HardMaxPayload+1)}
	if _, err := f.MarshalBinary(); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("too big: %v", err)
	}
}

func TestConsecutiveFrames(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, NewFrame(TypeHello, 1, 0, []byte("one"))); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&buf, NewFrame(TypeTaskAssign, 2, 0, []byte("two"))); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"one", "two"} {
		f, err := ReadFrame(&buf, 0)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if string(f.Payload) != want {
			t.Fatalf("frame %d payload=%q", i, f.Payload)
		}
	}
	if _, err := ReadFrame(&buf, 0); !errors.Is(err, ErrShortFrame) {
		t.Fatalf("expected EOF short frame, got %v", err)
	}
}

func TestJSONMessagesStrict(t *testing.T) {
	h := Hello{Versions: []uint8{2}, AgentID: "agent-1", Arch: "amd64", AgentVersion: "0.1.0", NonceA: "abcd"}
	b, err := MarshalPayload(h)
	if err != nil {
		t.Fatal(err)
	}
	var got Hello
	if err := UnmarshalPayload(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.AgentID != "agent-1" || len(got.Versions) != 1 {
		t.Fatalf("unexpected hello: %+v", got)
	}
	var unknown Hello
	if err := UnmarshalPayload([]byte(`{"agent_id":"x","surprise":1}`), &unknown); err == nil {
		t.Fatal("expected unknown field to be rejected")
	}
	if err := UnmarshalPayload(append(b, []byte(`{"x":1}`)...), &got); err == nil {
		t.Fatal("expected trailing JSON to be rejected")
	}
	if _, err := NewJSONFrame(TypeHeartbeat, 1, 0, Heartbeat{SeqHB: 7, TS: 123}); err != nil {
		t.Fatal(err)
	}
}

func TestMessageTypeString(t *testing.T) {
	if TypeHello.String() != "HELLO" || TypeError.String() != "ERROR" {
		t.Fatalf("unexpected strings: %s %s", TypeHello, TypeError)
	}
	if got := MessageType(0x1234).String(); got != "TYPE(0x1234)" {
		t.Fatalf("unexpected fallback: %s", got)
	}
}

func readAllThenEOF(r io.Reader) {
	_, _ = io.Copy(io.Discard, r)
}
