//go:build !windows && !linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func runPayload(payload []byte) error {
	name := fmt.Sprintf(".alpk-%d-%d", os.Getpid(), time.Now().UnixNano())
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
