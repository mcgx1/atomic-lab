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
	cmd := exec.Command(path, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
