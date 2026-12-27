// Package protocol implements the ATM2 framed protocol used between
// Atomic-Lab components (C2, agents and propagator workers).
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Magic identifies an ATM2 frame.
	Magic = "ATM2"
	// Version is the current protocol version.
	Version uint8 = 2
	// HeaderSize is Magic(4)+Version(1)+Type(2)+Flags(2)+Seq(8)+PayloadLen(4).
	HeaderSize = 21
	// DefaultMaxPayload bounds a single frame when no explicit limit is set.
	DefaultMaxPayload = 1 << 20
	// HardMaxPayload is an absolute upper bound to protect allocations.
	HardMaxPayload = 16 << 20
)

// Flag bits carried in the frame header.
const (
	FlagRequestACK uint16 = 1 << 0
	FlagResponse   uint16 = 1 << 1
)

// MessageType is the 16-bit ATM2 message type.
type MessageType uint16

const (
	TypeHello             MessageType = 0x0001
	TypeChallenge         MessageType = 0x0002
	TypeAuth              MessageType = 0x0003
	TypeAuthOK            MessageType = 0x0004
	TypeAuthErr           MessageType = 0x0005
	TypeHeartbeat         MessageType = 0x0010
	TypeHeartbeatAck      MessageType = 0x0011
	TypeTaskAssign        MessageType = 0x0020
	TypeTaskAccept        MessageType = 0x0021
	TypeTaskResult        MessageType = 0x0022
	TypeTaskCancel        MessageType = 0x0023
	TypeTaskPoll          MessageType = 0x0024
	TypeTelemetry         MessageType = 0x0030
	TypeConfigUpdate      MessageType = 0x0031
	TypeUpdateBegin       MessageType = 0x0040
	TypeUpdateResult      MessageType = 0x0041
	TypeLegacyAttack      MessageType = 0x0100
	TypePropagationJob    MessageType = 0x0200
	TypePropagationResult MessageType = 0x0201
	TypeVulnJob           MessageType = 0x0210
	TypeVulnResult        MessageType = 0x0211
	TypeError             MessageType = 0x7F00
)

// String returns a human-readable message type name.
func (t MessageType) String() string {
	switch t {
	case TypeHello:
		return "HELLO"
	case TypeChallenge:
		return "CHALLENGE"
	case TypeAuth:
		return "AUTH"
	case TypeAuthOK:
		return "AUTH_OK"
	case TypeAuthErr:
		return "AUTH_ERR"
	case TypeHeartbeat:
		return "HEARTBEAT"
	case TypeHeartbeatAck:
		return "HEARTBEAT_ACK"
	case TypeTaskAssign:
		return "TASK_ASSIGN"
	case TypeTaskAccept:
		return "TASK_ACCEPT"
	case TypeTaskResult:
		return "TASK_RESULT"
	case TypeTaskCancel:
		return "TASK_CANCEL"
	case TypeTelemetry:
		return "TELEMETRY"
	case TypeConfigUpdate:
		return "CONFIG_UPDATE"
	case TypeUpdateBegin:
		return "UPDATE_BEGIN"
	case TypeUpdateResult:
		return "UPDATE_RESULT"
	case TypeLegacyAttack:
		return "LEGACY_ATTACK_PAYLOAD"
	case TypePropagationJob:
		return "PROPAGATION_JOB"
	case TypePropagationResult:
		return "PROPAGATION_RESULT"
	case TypeVulnJob:
		return "VULN_JOB"
	case TypeVulnResult:
		return "VULN_RESULT"
	case TypeError:
		return "ERROR"
	default:
		return fmt.Sprintf("TYPE(0x%04x)", uint16(t))
	}
}

// Sentinel errors returned by frame coding/decoding.
var (
	ErrBadMagic           = errors.New("protocol: bad magic")
	ErrUnsupportedVersion = errors.New("protocol: unsupported version")
	ErrFrameTooLarge      = errors.New("protocol: frame payload too large")
	ErrShortFrame         = errors.New("protocol: short frame")
	ErrNilFrame           = errors.New("protocol: nil frame")
)

// Frame is a decoded ATM2 frame.
type Frame struct {
	Version uint8
	Type    MessageType
	Flags   uint16
	Seq     uint64
	Payload []byte
}

// NewFrame builds a frame with the current protocol version.
func NewFrame(t MessageType, seq uint64, flags uint16, payload []byte) *Frame {
	return &Frame{Version: Version, Type: t, Flags: flags, Seq: seq, Payload: payload}
}

// MarshalBinary encodes the frame. Payload must not exceed 16 MiB.
func (f *Frame) MarshalBinary() ([]byte, error) {
	if f == nil {
		return nil, ErrNilFrame
	}
	if len(f.Payload) > HardMaxPayload {
		return nil, ErrFrameTooLarge
	}
	ver := f.Version
	if ver == 0 {
		ver = Version
	}
	buf := make([]byte, HeaderSize+len(f.Payload))
	copy(buf[0:4], Magic)
	buf[4] = ver
	binary.BigEndian.PutUint16(buf[5:7], uint16(f.Type))
	binary.BigEndian.PutUint16(buf[7:9], f.Flags)
	binary.BigEndian.PutUint64(buf[9:17], f.Seq)
	binary.BigEndian.PutUint32(buf[17:21], uint32(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)
	return buf, nil
}

// WriteFrame writes one complete frame to w.
func WriteFrame(w io.Writer, f *Frame) error {
	b, err := f.MarshalBinary()
	if err != nil {
		return err
	}
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// ReadFrame reads one frame from r. maxPayload <= 0 selects DefaultMaxPayload;
// values above HardMaxPayload are clamped to HardMaxPayload.
func ReadFrame(r io.Reader, maxPayload int) (*Frame, error) {
	if maxPayload <= 0 {
		maxPayload = DefaultMaxPayload
	}
	if maxPayload > HardMaxPayload {
		maxPayload = HardMaxPayload
	}
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: %v", ErrShortFrame, err)
		}
		return nil, err
	}
	if string(hdr[0:4]) != Magic {
		return nil, ErrBadMagic
	}
	ver := hdr[4]
	if ver != Version {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVersion, ver)
	}
	typ := MessageType(binary.BigEndian.Uint16(hdr[5:7]))
	flags := binary.BigEndian.Uint16(hdr[7:9])
	seq := binary.BigEndian.Uint64(hdr[9:17])
	plen := binary.BigEndian.Uint32(hdr[17:21])
	if int(plen) > maxPayload {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, plen, maxPayload)
	}
	var payload []byte
	if plen > 0 {
		payload = make([]byte, int(plen))
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("%w: payload: %v", ErrShortFrame, err)
		}
	}
	return &Frame{Version: ver, Type: typ, Flags: flags, Seq: seq, Payload: payload}, nil
}
