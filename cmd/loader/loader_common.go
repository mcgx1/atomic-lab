package main

import (
	"errors"
	"strings"
)

// defaultName can be injected at build time:
//
//	go build -ldflags "-X main.defaultName=<name>" -o bin/loader ./cmd/loader
var defaultName string

// payloadName is the requested argv[0] / memfd name for the decrypted payload.
var payloadName string

// parseLoaderArgs consumes loader-only options that may appear before the
// payload arguments:
//
//	--alpk-key <passphrase>
//	--alpk-name <process name>
//
// Everything after the first non-loader argument is passed to the payload.
func parseLoaderArgs(args []string, key, name string) (nextKey, nextName string, rest []string, err error) {
	for len(args) > 0 {
		switch args[0] {
		case "--alpk-key":
			if len(args) < 2 {
				return "", "", nil, errors.New("loader: --alpk-key requires a value")
			}
			key = args[1]
			args = args[2:]
		case "--alpk-name":
			if len(args) < 2 {
				return "", "", nil, errors.New("loader: --alpk-name requires a value")
			}
			name = args[1]
			args = args[2:]
		default:
			return key, name, args, nil
		}
	}
	return key, name, args, nil
}

// filterPackEnv returns env without ALPK_* variables so pack secrets (the
// passphrase, requested name, exec-mode switches) are not inherited by the
// payload and exposed through /proc/<pid>/environ.
func filterPackEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "ALPK_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// buildPayloadArgv returns the argv passed to exec: argv[0] is the requested
// name and the remaining entries are the payload arguments.
func buildPayloadArgv(name string, args []string) []string {
	argv := make([]string, 0, len(args)+1)
	argv = append(argv, name)
	argv = append(argv, args...)
	return argv
}

// processName turns a requested payload name into a safe basename suitable for
// a memfd name or temp-file prefix. It strips directory components, replaces
// anything outside [A-Za-z0-9._-] with '_', and caps the length.
func processName(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".-_")
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}
