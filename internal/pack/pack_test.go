package pack

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte("Atomic-Lab payload bytes \x00\xff"), 4096)
	blob, err := Encrypt("lab-passphrase", payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte(ContainerMagic)) {
		t.Fatalf("container missing magic")
	}
	if bytes.Contains(blob, []byte("Atomic-Lab payload")) {
		t.Fatalf("plaintext visible in container")
	}
	got, err := Decrypt("lab-passphrase", blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch")
	}
}

func TestDecryptWrongKeyAndTamper(t *testing.T) {
	blob, err := Encrypt("right-key", []byte("secret payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt("wrong-key", blob); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key should fail auth: %v", err)
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := Decrypt("right-key", tampered); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered ciphertext should fail auth: %v", err)
	}
	if _, err := Decrypt("right-key", blob[:10]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("truncated container: %v", err)
	}
}

func TestBundlePaddedStillExtracts(t *testing.T) {
	stub := []byte("STUB-STUB-STUB-STUB")
	payload := []byte("padded bundle payload")
	container, err := Encrypt("pad-key", payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, pad := range []int{0, 1, 37, 4096, 65536} {
		bundle, err := BundlePadded(stub, container, pad)
		if err != nil {
			t.Fatalf("pad=%d: %v", pad, err)
		}
		if len(bundle) != len(stub)+pad+len(container)+TrailerSize {
			t.Fatalf("pad=%d: unexpected length %d", pad, len(bundle))
		}
		if !bytes.HasPrefix(bundle, stub) {
			t.Fatalf("pad=%d: stub prefix lost", pad)
		}
		gotContainer, err := Extract(bundle)
		if err != nil {
			t.Fatalf("pad=%d: extract: %v", pad, err)
		}
		got, err := Decrypt("pad-key", gotContainer)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("pad=%d: decrypt mismatch: %v", pad, err)
		}
		if pad > 0 {
			// Container must not start right after the stub anymore.
			off := len(stub)
			if bytes.HasPrefix(bundle[off:], []byte(ContainerMagic)) {
				t.Fatalf("pad=%d: container still at fixed offset", pad)
			}
		}
	}
	if _, err := BundlePadded(stub, container, -1); err == nil {
		t.Fatal("negative padding should be rejected")
	}
	if _, err := BundlePadded(stub, container, 2<<20); err == nil {
		t.Fatal("oversized padding should be rejected")
	}
}

func TestBundleExtract(t *testing.T) {
	stub := []byte("\x7fELF fake loader stub bytes")
	payload := []byte("this is the original agent binary")
	container, err := Encrypt("bundle-key", payload)
	if err != nil {
		t.Fatal(err)
	}
	bundle := Bundle(stub, container)
	if !Packed(bundle) {
		t.Fatal("bundle should be detected as packed")
	}
	if bytes.Contains(bundle, payload) {
		t.Fatal("payload plaintext present inside bundle")
	}
	gotContainer, err := Extract(bundle)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt("bundle-key", gotContainer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("extracted payload mismatch")
	}
	// A plain binary without trailer must not be treated as packed.
	if _, err := Extract(stub); !errors.Is(err, ErrNoBundle) {
		t.Fatalf("plain stub should have no bundle: %v", err)
	}
	// Corrupted length must be rejected.
	bad := append([]byte(nil), bundle...)
	bad[len(bad)-16] = 0xff
	bad[len(bad)-15] = 0xff
	if _, err := Extract(bad); err == nil {
		t.Fatal("oversized container length should fail")
	}
}
