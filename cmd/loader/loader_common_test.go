package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseLoaderArgs(t *testing.T) {
	key, name, rest, err := parseLoaderArgs([]string{"--alpk-key", "k1", "--alpk-name", "systemd-networkd", "--payload", "x"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if key != "k1" || name != "systemd-networkd" {
		t.Fatalf("unexpected key/name: %q %q", key, name)
	}
	if !reflect.DeepEqual(rest, []string{"--payload", "x"}) {
		t.Fatalf("unexpected rest: %q", rest)
	}
	// Options after a payload argument are not consumed by the loader.
	key, name, rest, err = parseLoaderArgs([]string{"--payload", "--alpk-key", "k2"}, "env-key", "env-name")
	if err != nil {
		t.Fatal(err)
	}
	if key != "env-key" || name != "env-name" || !reflect.DeepEqual(rest, []string{"--payload", "--alpk-key", "k2"}) {
		t.Fatalf("payload args were consumed: key=%q name=%q rest=%q", key, name, rest)
	}
	if _, _, _, err := parseLoaderArgs([]string{"--alpk-key"}, "", ""); err == nil {
		t.Fatal("missing --alpk-key value should error")
	}
	if _, _, _, err := parseLoaderArgs([]string{"--alpk-name"}, "", ""); err == nil {
		t.Fatal("missing --alpk-name value should error")
	}
}

func TestFilterPackEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"ALPK_KEY=super-secret",
		"ALPK_NAME=systemd-networkd",
		"ALPK_EXEC_MODE=memfd",
		"ALPK_OTHER=1",
		"HOME=/home/lab",
		"EMPTY=",
		"MALFORMED",
	}
	got := filterPackEnv(in)
	want := []string{"PATH=/usr/bin", "HOME=/home/lab", "EMPTY=", "MALFORMED"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filterPackEnv = %q, want %q", got, want)
	}
	// A key whose value contains '=' must still be filtered as a whole entry.
	if got := filterPackEnv([]string{"ALPK_KEY=a=b=c", "X=1"}); !reflect.DeepEqual(got, []string{"X=1"}) {
		t.Fatalf("unexpected filter result: %q", got)
	}
}

func TestBuildPayloadArgv(t *testing.T) {
	got := buildPayloadArgv("kworker/u8:2", []string{"--payload-flag", "v"})
	want := []string{"kworker/u8:2", "--payload-flag", "v"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("buildPayloadArgv = %q, want %q", got, want)
	}
	if got := buildPayloadArgv("name", nil); !reflect.DeepEqual(got, []string{"name"}) {
		t.Fatalf("expected single-element argv, got %q", got)
	}
	// Building argv must not append to the caller's backing array.
	args := make([]string, 1, 4)
	args[0] = "a"
	_ = buildPayloadArgv("name", args)
	if args[:cap(args)][0] != "a" {
		t.Fatal("buildPayloadArgv aliased the caller's slice")
	}
}

func TestProcessName(t *testing.T) {
	cases := map[string]string{
		"/usr/local/bin/systemd-networkd": "systemd-networkd",
		`C:\Windows\System32\svchost.exe`: "svchost.exe",
		"kworker/u8:2":                    "u8_2",
		"":                                "",
		"../../etc/passwd":                "passwd",
		"bad name*":                       "bad_name",
		".":                               "",
	}
	for in, want := range cases {
		if got := processName(in); got != want {
			t.Errorf("processName(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("a", 300)
	if got := processName(long); len(got) != 200 {
		t.Fatalf("long name not capped: %d", len(got))
	}
}
