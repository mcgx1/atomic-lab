//go:build !linux

package evasion

import "os"

// masqueradePlatform rewrites os.Args on non-Linux systems. Windows process
// names cannot be changed without reading the PEB directly, so only argv is
// touched here.
func masqueradePlatform(name string) error {
	for i := range os.Args {
		os.Args[i] = name
	}
	return nil
}
