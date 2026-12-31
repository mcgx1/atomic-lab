// Command loader is the clear-text stub used by the Atomic-Lab packer.
//
// Build the stub, let `packer` append an AES-256-GCM encrypted payload, and
// run the result: the stub locates the appended container, derives the key
// from ALPK_KEY / --alpk-key / the ldflags-injected defaultKey, decrypts the
// payload in memory and transfers control to it. Lab VMs only.
package main

import (
	"fmt"
	"os"

	"atomic-lab/internal/pack"
)

// defaultKey can be injected at build time:
//
//	go build -ldflags "-X main.defaultKey=<passphrase>" -o bin/loader ./cmd/loader
var defaultKey string

func main() {
	args := os.Args[1:]
	key := os.Getenv("ALPK_KEY")
	if key == "" {
		key = defaultKey
	}
	name := os.Getenv("ALPK_NAME")
	if name == "" {
		name = defaultName
	}
	var err error
	key, name, args, err = parseLoaderArgs(args, key, name)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if name == "" {
		name = os.Args[0]
	}
	payloadName = name
	os.Args = buildPayloadArgv(name, args)
	container, stub, err := pack.ExtractSelfWithStub()
	if err != nil {
		fmt.Fprintln(os.Stderr, "loader:", err)
		os.Exit(2)
	}
	if key == "" {
		fmt.Fprintln(os.Stderr, "loader: no key (set ALPK_KEY, pass --alpk-key <key>, or build with -X main.defaultKey=...)")
		os.Exit(2)
	}
	var payload []byte
	if pack.IsBound(container) {
		// The v2 container authenticates its stub hash; refuse a container
		// that was bound to a different loader stub.
		payload, err = pack.DecryptForStub(key, container, stub)
	} else {
		payload, err = pack.Decrypt(key, container)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "loader:", err)
		os.Exit(3)
	}
	if err := runPayload(payload); err != nil {
		fmt.Fprintln(os.Stderr, "loader: payload execution failed:", err)
		os.Exit(1)
	}
}
