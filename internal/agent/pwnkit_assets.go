package agent

import _ "embed"

// Embedded gconv module ELF shared objects built from
// assets/pwnkit_gconv.c (see scripts/build-pwnkit-assets.ps1).
//
//go:embed assets/pwnkit_amd64.so
var pwnkitSOAmd64 []byte

//go:embed assets/pwnkit_arm64.so
var pwnkitSOArm64 []byte
