//go:build !windows

package evasion

import "time"

// timestompPlatform is a no-op on non-Windows; os.Chtimes handles atime/mtime.
func timestompPlatform(path string, t time.Time) error { return nil }
