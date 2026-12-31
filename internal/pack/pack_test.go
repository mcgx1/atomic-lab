package pack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte("Atomic-Lab payload bytes \x00\xff"), 4096)
	blob, err := Encrypt("lab-passphrase", payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte(ContainerMagicV2)) {
		t.Fatalf("container missing v2 magic")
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
	// The v2 header (salt, nonce, binding) is part of the AAD: flipping any
	// header byte must fail authentication.
	for _, off := range []int{v2SaltStart, v2NonceStart, v2BindStart, v2BindEnd - 1} {
		hdr := append([]byte(nil), blob...)
		hdr[off] ^= 0x80
		if _, err := Decrypt("right-key", hdr); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("tampered header byte %d should fail auth: %v", off, err)
		}
	}
	if _, err := Decrypt("right-key", blob[:10]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("truncated container: %v", err)
	}
	if _, err := Decrypt("right-key", blob[:headerSizeV2+15]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("truncated tag: %v", err)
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
		minLen := len(stub) + pad + len(container) + TrailerV2Size
		if len(bundle) < minLen || len(bundle) > minLen+MaxTail {
			t.Fatalf("pad=%d: unexpected length %d (want %d..%d)", pad, len(bundle), minLen, minLen+MaxTail)
		}
		if !bytes.HasPrefix(bundle, stub) {
			t.Fatalf("pad=%d: stub prefix lost", pad)
		}
		gotContainer, gotStub, err := ExtractWithStub(bundle)
		if err != nil {
			t.Fatalf("pad=%d: extract: %v", pad, err)
		}
		if !bytes.Equal(gotStub, stub) {
			t.Fatalf("pad=%d: extracted stub mismatch", pad)
		}
		got, err := Decrypt("pad-key", gotContainer)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("pad=%d: decrypt mismatch: %v", pad, err)
		}
		if pad > 0 {
			// Container must not start right after the stub anymore.
			off := len(stub)
			if bytes.HasPrefix(bundle[off:], []byte(ContainerMagicV2)) {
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
	if bundle == nil {
		t.Fatal("Bundle returned nil for valid inputs")
	}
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
	// A trailer claiming a container length that runs past the start of the
	// image must be rejected.
	badTrailer, err := encodeTrailerV2(1<<20, len(stub))
	if err != nil {
		t.Fatal(err)
	}
	bad := append(append([]byte(nil), stub...), container...)
	bad = append(bad, badTrailer...)
	if _, err := Extract(bad); err == nil {
		t.Fatal("oversized container length should fail")
	}
}

func TestV2TrailerHidesBoundary(t *testing.T) {
	stub := []byte("\x7fELF trailer-leak stub bytes")
	payload := []byte("boundary leak payload")
	container, err := Encrypt("leak-key", payload)
	if err != nil {
		t.Fatal(err)
	}
	tailSeen := map[string]bool{}
	for i := 0; i < 12; i++ {
		pad := []int{0, 0, 1, 37, 512, 4096, 32768}[i%7]
		bundle, err := BundlePadded(stub, container, pad)
		if err != nil {
			t.Fatal(err)
		}
		actualStart := len(stub) + pad
		tail16 := bundle[len(bundle)-16:]
		if bytes.Contains(tail16, []byte("ALPKEND")) || bytes.Contains(tail16, []byte(ContainerMagic)) {
			t.Fatalf("iteration %d: plaintext magic leaked in last 16 bytes: %x", i, tail16)
		}
		if bytes.Contains(bundle, []byte(TrailerMagic)) {
			t.Fatalf("iteration %d: legacy trailer magic present in v2 bundle", i)
		}
		// "Only read the last 16 bytes" must not yield the container start.
		n := binary.LittleEndian.Uint64(tail16[:8])
		if n <= uint64(len(bundle)) {
			naiveStart := len(bundle) - 16 - int(n)
			if naiveStart == actualStart {
				t.Fatalf("iteration %d: last 16 bytes revealed container start %d", i, actualStart)
			}
		}
		tailSeen[string(tail16)] = true
	}
	if len(tailSeen) < 2 {
		t.Fatal("tail bytes should be randomized between bundles")
	}
}

func makeLegacyContainer(t *testing.T, passphrase string, payload []byte) []byte {
	t.Helper()
	salt := bytes.Repeat([]byte{0x11}, saltSize)
	nonce := bytes.Repeat([]byte{0x22}, nonceSize)
	gcm, err := newCipher(passphrase, salt)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 0, len(ContainerMagic)+saltSize+nonceSize+len(payload)+gcm.Overhead())
	out = append(out, ContainerMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, payload, []byte(ContainerMagic))
	return out
}

func TestV1BackwardCompatibleRead(t *testing.T) {
	payload := []byte("legacy v1 payload")
	container := makeLegacyContainer(t, "v1-key", payload)
	got, err := Decrypt("v1-key", container)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("v1 decrypt: %v", err)
	}
	stub := []byte("legacy-stub")
	legacy := append(append([]byte(nil), stub...), container...)
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(container)))
	legacy = append(legacy, n[:]...)
	legacy = append(legacy, TrailerMagic...)
	extracted, extractedStub, err := ExtractWithStub(legacy)
	if err != nil {
		t.Fatalf("v1 extract: %v", err)
	}
	if extractedStub != nil {
		t.Fatalf("v1 bundle cannot know its stub, got %q", extractedStub)
	}
	if !bytes.Equal(extracted, container) {
		t.Fatal("v1 extracted container mismatch")
	}
	if !Packed(legacy) {
		t.Fatal("v1 bundle should be reported as packed")
	}
}

func TestStubBindingAAD(t *testing.T) {
	stubA := []byte("\x7fELF loader stub A -- 0123456789")
	stubB := []byte("\x7fELF loader stub B -- 9876543210")
	payload := []byte("stub-bound payload")
	container, err := EncryptForStub("bind-key", payload, stubA)
	if err != nil {
		t.Fatal(err)
	}
	if !IsBound(container) {
		t.Fatal("container should be stub-bound")
	}
	got, err := DecryptForStub("bind-key", container, stubA)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("decrypt with original stub: %v", err)
	}
	if _, err := DecryptForStub("bind-key", container, stubB); !errors.Is(err, ErrDecrypt) || !errors.Is(err, ErrBinding) {
		t.Fatalf("swapped stub must be rejected: %v", err)
	}
	if _, err := DecryptForStub("bind-key", container, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("missing stub must be rejected: %v", err)
	}
	// Decrypt() verifies the header AAD but cannot compare the live stub.
	if _, err := Decrypt("bind-key", container); err != nil {
		t.Fatalf("plain Decrypt should still authenticate the header: %v", err)
	}
	// Bundle with the wrong stub must be refused.
	if _, err := BundlePadded(stubB, container, 0); !errors.Is(err, ErrBinding) {
		t.Fatalf("bundling bound container with another stub must fail: %v", err)
	}
	// Correct bundle extracts both container and stub.
	bundle, err := BundlePadded(stubA, container, 17)
	if err != nil {
		t.Fatal(err)
	}
	gotC, gotS, err := ExtractWithStub(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotS, stubA) {
		t.Fatal("extracted stub mismatch")
	}
	if _, err := DecryptForStub("bind-key", gotC, gotS); err != nil {
		t.Fatalf("extracted bundle failed stub binding: %v", err)
	}
	// Simulate a stub swap: same-length replacement keeps the layout valid but
	// must be rejected by the binding check.
	stubB2 := append([]byte(nil), stubA...)
	copy(stubB2, stubB)
	swapped := append([]byte(nil), bundle...)
	copy(swapped, stubB2)
	gotC, gotS, err = ExtractWithStub(swapped)
	if err != nil {
		t.Fatalf("extract after stub swap: %v", err)
	}
	if _, err := DecryptForStub("bind-key", gotC, gotS); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("stub swap must fail decryption: %v", err)
	}
	// Tampering the binding field (authenticated by AAD) must fail.
	tampered := append([]byte(nil), container...)
	tampered[v2BindStart] ^= 0x01
	if _, err := Decrypt("bind-key", tampered); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered binding should fail auth: %v", err)
	}
	// Version confusion: relabel v2 as v1.
	relabeled := append([]byte(nil), container...)
	copy(relabeled, ContainerMagic)
	if _, err := Decrypt("bind-key", relabeled); err == nil {
		t.Fatal("relabeled version should not decrypt")
	}
}

func TestUnboundContainerRejectedByStubDecrypt(t *testing.T) {
	container, err := Encrypt("unbound-key", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if IsBound(container) {
		t.Fatal("Encrypt must produce an unbound container")
	}
	if _, err := DecryptForStub("unbound-key", container, []byte("stub")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("unbound container must be rejected by DecryptForStub: %v", err)
	}
	if got, err := Decrypt("unbound-key", container); err != nil || string(got) != "payload" {
		t.Fatalf("unbound decrypt: %v", err)
	}
}
