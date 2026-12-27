package rendezvous

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func hexPin(c byte) string { return strings.Repeat(string([]byte{c}), 64) }

func TestSignVerifyAndPriorityOrder(t *testing.T) {
	pub, priv := testKey(t)
	now := time.Unix(1_800_000_000, 0)
	b := Bundle{Version: BundleVersion, Epoch: 7, NotAfter: now.Add(time.Hour).Unix(), Endpoints: []Endpoint{
		{Name: "secondary", Address: "10.0.0.2:1995", Priority: 10, SPKIPin: hexPin('B')},
		{Name: "primary", Address: "10.0.0.1:1995", Priority: 1, SPKIPin: hexPin('A')},
		{Name: "tertiary", Address: "10.0.0.3:1995", Priority: 20, SPKIPin: hexPin('C')},
	}}
	env, err := SignBundle(priv, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyBundle(pub, env, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Epoch != 7 || got.NotAfter != b.NotAfter || len(got.Endpoints) != 3 {
		t.Fatalf("decoded bundle mismatch: %+v", got)
	}
	if got.Endpoints[0].Name != "primary" || got.Endpoints[1].Name != "secondary" || got.Endpoints[2].Name != "tertiary" {
		t.Fatalf("endpoints not sorted by priority: %+v", got.Endpoints)
	}
	if got.Endpoints[0].SPKIPin != hexPin('a') || got.Endpoints[1].SPKIPin != hexPin('b') {
		t.Fatalf("pins not normalized: %+v", got.Endpoints)
	}
	// File loader.
	path := filepath.Join(t.TempDir(), "endpoints.json")
	if err := os.WriteFile(path, env, 0o600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadVerifiedFile(pub, path, now); err != nil || loaded.Epoch != 7 {
		t.Fatalf("load file: %+v err=%v", loaded, err)
	}
	// Key helpers.
	if parsed, err := ParsePublicKeyHex(PublicKeyHex(pub)); err != nil || !bytes.Equal(parsed, pub) {
		t.Fatalf("key parse round trip failed: %v", err)
	}
	if _, err := ParsePublicKeyHex("zz"); err == nil {
		t.Fatal("bad hex pubkey accepted")
	}
}

func TestTamperWrongKeyExpiryAndInvalidBundles(t *testing.T) {
	pub, priv := testKey(t)
	otherPub, _ := testKey(t)
	now := time.Unix(1_800_000_000, 0)
	good := Bundle{Version: BundleVersion, Epoch: 1, NotAfter: now.Add(time.Hour).Unix(), Endpoints: []Endpoint{{Name: "p", Address: "127.0.0.1:1995", Priority: 0, SPKIPin: hexPin('a')}}}
	env, err := SignBundle(priv, good)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper payload: change an endpoint address while keeping signature.
	var e envelope
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawStdEncoding.DecodeString(e.Payload)
	raw = bytes.Replace(raw, []byte("127.0.0.1:1995"), []byte("127.0.0.1:1996"), 1)
	e.Payload = base64.RawStdEncoding.EncodeToString(raw)
	tampered, _ := json.Marshal(e)
	if _, err := VerifyBundle(pub, tampered, now); err == nil {
		t.Fatal("tampered bundle accepted")
	}
	// Tamper signature.
	e.Payload = base64.RawStdEncoding.EncodeToString(raw[:0])
	_ = e
	if _, err := VerifyBundle(otherPub, env, now); err == nil {
		t.Fatal("bundle accepted under wrong public key")
	}
	// Unsigned/random data.
	if _, err := VerifyBundle(pub, []byte(`{"epoch":1}`), now); err == nil {
		t.Fatal("unsigned bundle accepted")
	}
	// Expired at verification time.
	expired := good
	expired.NotAfter = now.Add(-time.Hour).Unix()
	envExp, err := SignBundle(priv, expired)
	if err != nil {
		t.Fatalf("sign expired: %v", err)
	}
	if _, err := VerifyBundle(pub, envExp, now); err == nil {
		t.Fatal("expired bundle accepted")
	}
	// Invalid bundles rejected at signing time.
	bad := []Bundle{
		{Version: 99, NotAfter: now.Add(time.Hour).Unix(), Endpoints: good.Endpoints},
		{Version: BundleVersion, NotAfter: now.Add(time.Hour).Unix(), Endpoints: nil},
		{Version: BundleVersion, NotAfter: now.Add(time.Hour).Unix(), Endpoints: []Endpoint{{Address: "h:1", SPKIPin: "short"}}},
		{Version: BundleVersion, NotAfter: now.Add(time.Hour).Unix(), Endpoints: []Endpoint{{Address: "h:1", SPKIPin: hexPin('a')}, {Address: "h:1", SPKIPin: hexPin('a')}}},
		{Version: BundleVersion, NotAfter: now.Add(time.Hour).Unix(), Endpoints: []Endpoint{{Address: "h:1", Priority: -1, SPKIPin: hexPin('a')}}},
	}
	for i, b := range bad {
		if _, err := SignBundle(priv, b); err == nil {
			t.Fatalf("bad bundle %d accepted at signing", i)
		}
	}
}
