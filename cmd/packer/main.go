// Command packer wraps an executable payload into an encrypted container and
// appends it to a loader stub built from cmd/loader.
//
//	packer -stub bin/loader-linux-amd64 -in bin/agent-linux-amd64 -out bin/agent.packed -key <passphrase>
//
// Run the packed file with ALPK_KEY=<passphrase> in its environment. Lab VMs only.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"atomic-lab/internal/pack"
)

func main() {
	stubPath := flag.String("stub", "", "path to loader stub binary (cmd/loader built for the target OS/arch)")
	inPath := flag.String("in", "", "path to the payload executable to encrypt")
	outPath := flag.String("out", "", "output packed binary path")
	key := flag.String("key", os.Getenv("ALPK_KEY"), "encryption passphrase (default env ALPK_KEY)")
	pad := flag.Int("pad", 0, "insert this many random bytes between stub and container (0..1048576) to defeat fixed-offset carving")
	flag.Parse()
	if *stubPath == "" || *inPath == "" || *outPath == "" || *key == "" {
		flag.Usage()
		os.Exit(2)
	}
	stub, err := os.ReadFile(*stubPath)
	if err != nil {
		log.Fatalf("read stub: %v", err)
	}
	payload, err := os.ReadFile(*inPath)
	if err != nil {
		log.Fatalf("read payload: %v", err)
	}
	container, err := pack.EncryptForStub(*key, payload, stub)
	if err != nil {
		log.Fatalf("encrypt: %v", err)
	}
	bundle, err := pack.BundlePadded(stub, container, *pad)
	if err != nil {
		log.Fatalf("bundle: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		log.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(*outPath, bundle, 0o755); err != nil {
		log.Fatalf("write output: %v", err)
	}
	fmt.Printf("packed: stub=%s (%d bytes) payload=%s (%d bytes) container=%d bytes pad=%d output=%s (%d bytes)\n",
		*stubPath, len(stub), *inPath, len(payload), len(container), *pad, *outPath, len(bundle))
}
