package agent

import (
	"bytes"
	"debug/elf"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPwnkitEnvOrderAndGconvTree(t *testing.T) {
	env := pwnkitEnvOrdered("id; echo hi")
	if len(env) == 0 || env[0] != "pwnkit" {
		t.Fatalf("env[0] must be the bare pwnkit token (argc==0 trigger): %v", env)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"PATH=GCONV_PATH=.", "CHARSET=PWNKIT", "SHELL=pwnkit", "ATOMIC_PWNKIT_CMD=id; echo hi"} {
		if !strings.Contains(joined, want) {
			t.Errorf("env missing %q: %v", want, env)
		}
	}
	base := t.TempDir()
	so := []byte("FAKE-SHARED-OBJECT")
	dir, err := preparePwnKitTree(base, so)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(dir) != "GCONV_PATH=." {
		t.Fatalf("work dir = %q, want GCONV_PATH=. child", dir)
	}
	mod, err := os.ReadFile(filepath.Join(dir, "gconv-modules"))
	if err != nil || string(mod) != pwnkitGconvModules {
		t.Fatalf("gconv-modules = %q err=%v", mod, err)
	}
	if !strings.Contains(string(mod), "module UTF-8// PWNKIT// pwnkit 2") {
		t.Fatalf("gconv-modules mapping wrong: %q", mod)
	}
	gotSO, err := os.ReadFile(filepath.Join(dir, "pwnkit.so"))
	if err != nil || !bytes.Equal(gotSO, so) {
		t.Fatalf("pwnkit.so not written correctly: err=%v", err)
	}
	if _, err := preparePwnKitTree(base, nil); err == nil {
		t.Fatal("empty gconv module must be rejected")
	}
}

func TestEmbeddedPwnkitAssetsAreELFSemantics(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		machine elf.Machine
	}{
		{"amd64", pwnkitSOAmd64, elf.EM_X86_64},
		{"arm64", pwnkitSOArm64, elf.EM_AARCH64},
	}
	for _, c := range cases {
		if len(c.data) < 1024 {
			t.Fatalf("%s: embedded gconv module too small (%d bytes)", c.name, len(c.data))
		}
		f, err := elf.NewFile(bytes.NewReader(c.data))
		if err != nil {
			t.Fatalf("%s: embedded asset is not an ELF file: %v", c.name, err)
		}
		if f.Type != elf.ET_DYN {
			t.Errorf("%s: ELF type = %v, want ET_DYN shared object", c.name, f.Type)
		}
		if f.Machine != c.machine {
			t.Errorf("%s: ELF machine = %v, want %v", c.name, f.Machine, c.machine)
		}
		foundInit := false
		for _, sec := range f.Sections {
			if sec.Name == ".init_array" || sec.Name == ".init" {
				foundInit = true
			}
		}
		if !foundInit {
			t.Errorf("%s: no .init/.init_array constructor section found", c.name)
		}
		_ = f.Close()
	}
}
