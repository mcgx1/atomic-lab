// Package pack implements an encrypted payload container ("crypter/packer")
// for lab binaries. A small clear-text loader stub is concatenated with an
// AES-256-GCM encrypted payload and an index trailer; at runtime the loader
// decrypts the payload in memory and executes it (memfd on Linux).
package pack

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/scrypt"
)

const (
	// ContainerMagic identifies an encrypted payload blob.
	ContainerMagic = "ALPK1"
	// TrailerMagic identifies the appended bundle index.
	TrailerMagic = "ALPKEND1"
	// TrailerSize is 8-byte little-endian container length + 8-byte magic.
	TrailerSize = 16
	saltSize    = 16
	nonceSize   = 12
	// scrypt parameters (16 MiB, ~50 ms on a typical CPU).
	scryptN = 1 << 14
	scryptR = 8
	scryptP = 1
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
)

func deriveKey(passphrase string, salt []byte) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("pack: empty passphrase")
	}
	return scrypt.Key([]byte(passphrase), salt, scryptN, scryptR, scryptP, 32)
}

// Encrypt encrypts payload under passphrase and returns a self-describing
// container: "ALPK1" || salt[16] || nonce[12] || AES-256-GCM ciphertext+tag.
func Encrypt(passphrase string, payload []byte) ([]byte, error) {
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
	key, err := deriveKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(ContainerMagic)+saltSize+nonceSize+len(payload)+gcm.Overhead())
	out = append(out, ContainerMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, payload, []byte(ContainerMagic))
	return out, nil
}

// Decrypt authenticates and decrypts a container produced by Encrypt.
func Decrypt(passphrase string, blob []byte) ([]byte, error) {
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
	key, err := deriveKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(ContainerMagic))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// Bundle concatenates stub || container || uint64le(len(container)) || trailerMagic.
func Bundle(stub, container []byte) []byte {
	out := make([]byte, 0, len(stub)+len(container)+TrailerSize)
	out = append(out, stub...)
	out = append(out, container...)
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(container)))
	out = append(out, n[:]...)
	out = append(out, TrailerMagic...)
	return out
}

// BundlePadded is like Bundle but inserts pad random bytes between the stub
// and the encrypted container. The trailer indexes the container from the end
// of the file, so padding defeats fixed-offset carving without affecting the
// loader. pad must be within 0..1 MiB.
func BundlePadded(stub, container []byte, pad int) ([]byte, error) {
	if pad < 0 || pad > 1<<20 {
		return nil, errors.New("pack: padding outside 0..1048576")
	}
	out := make([]byte, 0, len(stub)+pad+len(container)+TrailerSize)
	out = append(out, stub...)
	if pad > 0 {
		noise := make([]byte, pad)
		if _, err := io.ReadFull(rand.Reader, noise); err != nil {
			return nil, err
		}
		out = append(out, noise...)
	}
	out = append(out, container...)
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(container)))
	out = append(out, n[:]...)
	out = append(out, TrailerMagic...)
	return out, nil
}

// Extract returns the encrypted container appended to an executable image.
func Extract(bundle []byte) ([]byte, error) {
	if len(bundle) < TrailerSize {
		return nil, ErrNoBundle
	}
	trailer := bundle[len(bundle)-TrailerSize:]
	if string(trailer[8:]) != TrailerMagic {
		return nil, ErrNoBundle
	}
	n := binary.LittleEndian.Uint64(trailer[:8])
	if n == 0 || n > uint64(len(bundle)-TrailerSize) {
		return nil, fmt.Errorf("%w: bad container length %d", ErrTruncated, n)
	}
	start := len(bundle) - TrailerSize - int(n)
	container := bundle[start : len(bundle)-TrailerSize]
	if len(container) < len(ContainerMagic) || string(container[:len(ContainerMagic)]) != ContainerMagic {
		return nil, ErrBadMagic
	}
	out := make([]byte, len(container))
	copy(out, container)
	return out, nil
}

// ExtractSelf reads the running executable and extracts its appended bundle.
func ExtractSelf() ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return nil, err
	}
	return Extract(data)
}

// Packed reports whether the given executable image carries an appended bundle.
func Packed(bundle []byte) bool {
	_, err := Extract(bundle)
	return err == nil
}
