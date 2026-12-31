// Package pack implements an encrypted payload container ("crypter/packer")
// for lab binaries. A small clear-text loader stub is concatenated with an
// AES-256-GCM encrypted payload and an index trailer; at runtime the loader
// decrypts the payload in memory and executes it (memfd on Linux).
//
// # File format
//
// A bundle is:
//
//	stub || padding[0..1MiB] || container || trailer || tail-noise[0..4KiB]
//
// Two container versions exist:
//
//	v1: "ALPK1" || salt[16] || nonce[12] || AES-256-GCM ciphertext+tag
//	    AAD = "ALPK1"                         (legacy, read-only)
//	v2: "ALPK2" || salt[16] || nonce[12] || stubHash[32] || ciphertext+tag
//	    AAD = the whole 65-byte v2 header (magic, salt, nonce, stubHash)
//
// The v2 header authenticates the protocol version, the key-derivation salt,
// the nonce and an optional SHA-256 of the loader stub. Use EncryptForStub to
// bind a container to its stub; DecryptForStub verifies that binding. Encrypt
// produces an unbound v2 container (all-zero stubHash) for callers that have
// no stub yet (e.g. the legacy packer call order).
//
// The v2 trailer encodes container length, stub length and a version marker
// with a per-bundle random mask, followed by random tail noise of a random
// length. It is located by scanning the final TrailerV2Size+MaxTail bytes for
// a valid checksum, so the tail of the file does not expose a plaintext magic
// or directly yield the container offset.
package pack

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/scrypt"
)

const (
	// ContainerMagic identifies a legacy (v1) encrypted payload blob.
	ContainerMagic = "ALPK1"
	// ContainerMagicV2 identifies a v2 encrypted payload blob.
	ContainerMagicV2 = "ALPK2"
	// TrailerMagic identifies a legacy appended bundle index.
	TrailerMagic = "ALPKEND1"
	// TrailerSize is the legacy trailer size: 8-byte little-endian container
	// length + 8-byte magic.
	TrailerSize = 16
	// TrailerV2Size is the v2 trailer size: 8-byte nonce, masked container
	// length, masked stub length, masked version marker and 8-byte checksum.
	TrailerV2Size = 40
	// MaxTail is the maximum random tail noise appended after a v2 trailer.
	MaxTail     = 4096
	saltSize    = 16
	nonceSize   = 12
	bindingSize = 32

	trailerMagicV2 = "ALPKEND2"

	trailerMaskDomain     = "atomic-lab/alpk/trailer/v2/mask"
	trailerMagicDomain    = "atomic-lab/alpk/trailer/v2/magic"
	trailerChecksumDomain = "atomic-lab/alpk/trailer/v2/check"

	// scrypt parameters (16 MiB, ~50 ms on a typical CPU).
	scryptN = 1 << 14
	scryptR = 8
	scryptP = 1
)

// v2 header offsets.
const (
	v2MagicEnd   = len(ContainerMagicV2)
	v2SaltStart  = v2MagicEnd
	v2NonceStart = v2SaltStart + saltSize
	v2BindStart  = v2NonceStart + nonceSize
	v2BindEnd    = v2BindStart + bindingSize
	headerSizeV2 = v2BindEnd
)

var (
	// ErrBadMagic is returned for malformed containers.
	ErrBadMagic = errors.New("pack: bad container magic")
	// ErrTruncated is returned for short inputs.
	ErrTruncated = errors.New("pack: truncated container")
	// ErrDecrypt is returned when authentication fails (wrong key or tamper).
	ErrDecrypt = errors.New("pack: decryption failed (wrong key or modified payload)")
	// ErrNoBundle is returned when the executable has no appended payload.
	ErrNoBundle = errors.New("pack: no appended payload bundle found")
	// ErrBinding is returned when a container is bound to a different stub.
	ErrBinding = errors.New("pack: container is not bound to this loader stub")
	// ErrUnbound is returned by DecryptForStub for an unbound container.
	ErrUnbound = errors.New("pack: container is not stub-bound")
)

func deriveKey(passphrase string, salt []byte) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("pack: empty passphrase")
	}
	return scrypt.Key([]byte(passphrase), salt, scryptN, scryptR, scryptP, 32)
}

func newCipher(passphrase string, salt []byte) (cipher.AEAD, error) {
	key, err := deriveKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt encrypts payload under passphrase and returns a v2 container that is
// not bound to a stub: "ALPK2" || salt[16] || nonce[12] || zeros[32] || ciphertext+tag.
// Use EncryptForStub when the loader stub is known so the AAD binds it.
func Encrypt(passphrase string, payload []byte) ([]byte, error) {
	return sealV2(passphrase, payload, nil)
}

// EncryptForStub encrypts payload and binds the container to stub: the GCM AAD
// covers the v2 header including SHA-256(stub). A different stub is rejected by
// DecryptForStub.
func EncryptForStub(passphrase string, payload, stub []byte) ([]byte, error) {
	if len(stub) == 0 {
		return nil, errors.New("pack: stub required for a bound container")
	}
	return sealV2(passphrase, payload, stub)
}

func sealV2(passphrase string, payload, stub []byte) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("pack: passphrase required")
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	gcm, err := newCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, headerSizeV2+len(payload)+gcm.Overhead())
	out = append(out, ContainerMagicV2...)
	out = append(out, salt...)
	out = append(out, nonce...)
	if stub != nil {
		sum := sha256.Sum256(stub)
		out = append(out, sum[:]...)
	} else {
		out = append(out, make([]byte, bindingSize)...)
	}
	// The AAD is the full v2 header: version magic, salt, nonce and stub hash.
	aad := append([]byte(nil), out[:headerSizeV2]...)
	out = gcm.Seal(out, nonce, payload, aad)
	return out, nil
}

// Decrypt authenticates and decrypts a v1 or v2 container produced by Encrypt
// or EncryptForStub. For a stub-bound v2 container it verifies the AAD (header
// and binding hash) but cannot compare the binding against a live stub; use
// DecryptForStub for that.
func Decrypt(passphrase string, blob []byte) ([]byte, error) {
	if bytes.HasPrefix(blob, []byte(ContainerMagicV2)) {
		return decryptV2(passphrase, blob, nil)
	}
	return decryptV1(passphrase, blob)
}

// DecryptForStub is like Decrypt but additionally requires a v2 container whose
// embedded stub hash matches SHA-256(stub). A container bound to another stub,
// or an unbound container, returns an error wrapping ErrDecrypt.
func DecryptForStub(passphrase string, blob, stub []byte) ([]byte, error) {
	if !bytes.HasPrefix(blob, []byte(ContainerMagicV2)) || len(stub) == 0 {
		return nil, fmt.Errorf("%w: %w", ErrDecrypt, ErrBinding)
	}
	return decryptV2(passphrase, blob, stub)
}

func decryptV2(passphrase string, blob, stub []byte) ([]byte, error) {
	if len(blob) < headerSizeV2+16 {
		return nil, ErrTruncated
	}
	if !bytes.HasPrefix(blob, []byte(ContainerMagicV2)) {
		return nil, ErrBadMagic
	}
	salt := blob[v2SaltStart:v2NonceStart]
	nonce := blob[v2NonceStart:v2BindStart]
	binding := blob[v2BindStart:v2BindEnd]
	if stub != nil {
		if isZero(binding) {
			return nil, fmt.Errorf("%w: %w", ErrDecrypt, ErrUnbound)
		}
		sum := sha256.Sum256(stub)
		if subtle.ConstantTimeCompare(binding, sum[:]) != 1 {
			return nil, fmt.Errorf("%w: %w", ErrDecrypt, ErrBinding)
		}
	}
	gcm, err := newCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	aad := append([]byte(nil), blob[:headerSizeV2]...)
	plain, err := gcm.Open(nil, nonce, blob[headerSizeV2:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

func decryptV1(passphrase string, blob []byte) ([]byte, error) {
	header := len(ContainerMagic) + saltSize + nonceSize
	if len(blob) < header+16 {
		return nil, ErrTruncated
	}
	if string(blob[:len(ContainerMagic)]) != ContainerMagic {
		return nil, ErrBadMagic
	}
	salt := blob[len(ContainerMagic) : len(ContainerMagic)+saltSize]
	nonce := blob[len(ContainerMagic)+saltSize : header]
	ct := blob[header:]
	gcm, err := newCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(ContainerMagic))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// IsBound reports whether blob is a v2 container carrying a non-zero stub hash.
func IsBound(blob []byte) bool {
	if len(blob) < headerSizeV2 || !bytes.HasPrefix(blob, []byte(ContainerMagicV2)) {
		return false
	}
	return !isZero(blob[v2BindStart:v2BindEnd])
}

func isZero(b []byte) bool {
	var v byte
	for _, x := range b {
		v |= x
	}
	return v == 0
}

func hasContainerMagic(blob []byte) bool {
	return bytes.HasPrefix(blob, []byte(ContainerMagic)) || bytes.HasPrefix(blob, []byte(ContainerMagicV2))
}

// Bundle concatenates stub and container with the v2 trailer and random tail
// noise. It returns nil if the inputs are invalid (for example a stub-bound
// container paired with a different stub); use BundlePadded for an error.
func Bundle(stub, container []byte) []byte {
	out, err := BundlePadded(stub, container, 0)
	if err != nil {
		return nil
	}
	return out
}

// BundlePadded inserts pad random bytes between the stub and the encrypted
// container and appends a v2 trailer plus random tail noise. The trailer's
// position within the final MaxTail+TrailerV2Size bytes is randomized, so
// padding and tail noise hide the container boundary from tail-only carving.
// pad must be within 0..1 MiB. If container is stub-bound, stub must match.
func BundlePadded(stub, container []byte, pad int) ([]byte, error) {
	if pad < 0 || pad > 1<<20 {
		return nil, errors.New("pack: padding outside 0..1048576")
	}
	if len(stub) == 0 {
		return nil, errors.New("pack: empty stub")
	}
	if len(container) == 0 {
		return nil, errors.New("pack: empty container")
	}
	if IsBound(container) {
		sum := sha256.Sum256(stub)
		binding := container[v2BindStart:v2BindEnd]
		if subtle.ConstantTimeCompare(binding, sum[:]) != 1 {
			return nil, fmt.Errorf("%w: container bound to a different stub", ErrBinding)
		}
	}
	tailLen, err := randomTailLen()
	if err != nil {
		return nil, err
	}
	trailer, err := encodeTrailerV2(len(container), len(stub))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(stub)+pad+len(container)+TrailerV2Size+tailLen)
	out = append(out, stub...)
	if pad > 0 {
		noise := make([]byte, pad)
		if _, err := io.ReadFull(rand.Reader, noise); err != nil {
			return nil, err
		}
		out = append(out, noise...)
	}
	out = append(out, container...)
	out = append(out, trailer...)
	if tailLen > 0 {
		tail := make([]byte, tailLen)
		if _, err := io.ReadFull(rand.Reader, tail); err != nil {
			return nil, err
		}
		out = append(out, tail...)
	}
	return out, nil
}

func randomTailLen() (int, error) {
	var b [2]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return 0, err
	}
	n := int(binary.LittleEndian.Uint16(b[:])) % (MaxTail + 1)
	return n, nil
}

func trailerKeystream(nonce []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(trailerMaskDomain))
	h.Write(nonce)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func trailerMagicMask(nonce []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(trailerMagicDomain))
	h.Write(nonce)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func trailerChecksum(t []byte) [8]byte {
	h := sha256.New()
	h.Write([]byte(trailerChecksumDomain))
	h.Write(t[:32])
	var out [8]byte
	copy(out[:], h.Sum(nil))
	return out
}

// encodeTrailerV2 lays out:
//
//	[0:8]   random nonce
//	[8:16]  containerLen XOR keystream[0:8]
//	[16:24] stubLen XOR keystream[8:16]
//	[24:32] "ALPKEND2" XOR magicStream[0:8]
//	[32:40] SHA-256(domain || trailer[0:32])[:8]
//
// Nothing in the trailer is a plaintext marker.
func encodeTrailerV2(containerLen, stubLen int) ([]byte, error) {
	t := make([]byte, TrailerV2Size)
	if _, err := io.ReadFull(rand.Reader, t[:8]); err != nil {
		return nil, err
	}
	ks := trailerKeystream(t[:8])
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[0:8], uint64(containerLen))
	binary.LittleEndian.PutUint64(lengths[8:16], uint64(stubLen))
	for i := 0; i < 16; i++ {
		t[8+i] = lengths[i] ^ ks[i]
	}
	mm := trailerMagicMask(t[:8])
	for i := 0; i < len(trailerMagicV2); i++ {
		t[24+i] = trailerMagicV2[i] ^ mm[i]
	}
	sum := trailerChecksum(t)
	copy(t[32:], sum[:])
	return t, nil
}

func decodeTrailerV2At(bundle []byte, pos int) (containerLen, stubLen int, ok bool) {
	if pos < 0 || pos+TrailerV2Size > len(bundle) {
		return 0, 0, false
	}
	t := bundle[pos : pos+TrailerV2Size]
	want := trailerChecksum(t)
	if subtle.ConstantTimeCompare(want[:], t[32:40]) != 1 {
		return 0, 0, false
	}
	mm := trailerMagicMask(t[:8])
	for i := 0; i < len(trailerMagicV2); i++ {
		if t[24+i]^mm[i] != trailerMagicV2[i] {
			return 0, 0, false
		}
	}
	ks := trailerKeystream(t[:8])
	var raw [16]byte
	for i := range raw {
		raw[i] = t[8+i] ^ ks[i]
	}
	c := binary.LittleEndian.Uint64(raw[0:8])
	s := binary.LittleEndian.Uint64(raw[8:16])
	if c == 0 || c > uint64(pos) {
		return 0, 0, false
	}
	if s == 0 || s > uint64(pos)-c {
		return 0, 0, false
	}
	return int(c), int(s), true
}

func extractV1(bundle []byte) ([]byte, bool) {
	if len(bundle) < TrailerSize {
		return nil, false
	}
	trailer := bundle[len(bundle)-TrailerSize:]
	if string(trailer[8:]) != TrailerMagic {
		return nil, false
	}
	n := binary.LittleEndian.Uint64(trailer[:8])
	if n == 0 || n > uint64(len(bundle)-TrailerSize) {
		return nil, false
	}
	start := len(bundle) - TrailerSize - int(n)
	container := bundle[start : len(bundle)-TrailerSize]
	if !bytes.HasPrefix(container, []byte(ContainerMagic)) {
		return nil, false
	}
	out := make([]byte, len(container))
	copy(out, container)
	return out, true
}

// Extract returns the encrypted container appended to an executable image.
// Legacy v1 bundles are supported; v2 bundles are located by scanning the
// randomized trailer window at the end of the image.
func Extract(bundle []byte) ([]byte, error) {
	container, _, err := ExtractWithStub(bundle)
	return container, err
}

// ExtractWithStub returns the encrypted container and, for v2 bundles, the
// loader stub bytes recorded in the trailer (bundle[:stubLen]). For legacy v1
// bundles the stub is unknown and returned as nil.
func ExtractWithStub(bundle []byte) (container, stub []byte, err error) {
	if c, ok := extractV1(bundle); ok {
		return c, nil, nil
	}
	if len(bundle) < TrailerV2Size {
		return nil, nil, ErrNoBundle
	}
	maxPos := len(bundle) - TrailerV2Size
	minPos := maxPos - MaxTail
	if minPos < 0 {
		minPos = 0
	}
	for pos := maxPos; pos >= minPos; pos-- {
		cLen, sLen, ok := decodeTrailerV2At(bundle, pos)
		if !ok {
			continue
		}
		start := pos - cLen
		if start < 0 || sLen > start {
			continue
		}
		c := bundle[start:pos]
		if !hasContainerMagic(c) {
			continue
		}
		outC := make([]byte, len(c))
		copy(outC, c)
		outS := make([]byte, sLen)
		copy(outS, bundle[:sLen])
		return outC, outS, nil
	}
	return nil, nil, ErrNoBundle
}

// ExtractSelf reads the running executable and extracts its appended bundle.
func ExtractSelf() ([]byte, error) {
	container, _, err := ExtractSelfWithStub()
	return container, err
}

// ExtractSelfWithStub is like ExtractSelf but also returns the loader stub
// bytes so the caller can verify a stub-bound container via DecryptForStub.
func ExtractSelfWithStub() (container, stub []byte, err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return nil, nil, err
	}
	return ExtractWithStub(data)
}

// Packed reports whether the given executable image carries an appended bundle.
func Packed(bundle []byte) bool {
	_, err := Extract(bundle)
	return err == nil
}
