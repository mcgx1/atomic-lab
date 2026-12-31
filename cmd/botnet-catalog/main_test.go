package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"atomic-lab/internal/botnet"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func decodeJSON[T any](t *testing.T, raw string) T {
	t.Helper()
	var value T
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, raw)
	}
	return value
}

func TestStatsCommand(t *testing.T) {
	code, stdout, stderr := runCLI(t, "stats")
	if code != 0 || stderr != "" {
		t.Fatalf("stats exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"122 entries", "downloaded:       120", "too_large: 1, not_found: 1",
		"1,466,970,524", "2,464,810,003", "89,561", "iot-botnets", "c2-frameworks",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stats text missing %q:\n%s", want, stdout)
		}
	}

	for _, args := range [][]string{{"stats", "-json"}, {"-json", "stats"}, {"--json", "stats"}} {
		code, stdout, stderr := runCLI(t, args...)
		if code != 0 || stderr != "" {
			t.Fatalf("stats %v exit=%d stderr=%q", args, code, stderr)
		}
		stats := decodeJSON[botnet.CatalogStats](t, stdout)
		if stats.Total != 122 || stats.Downloaded != 120 || stats.TooLarge != 1 || stats.NotFound != 1 || stats.Failed != 2 {
			t.Errorf("stats %v JSON counts = %+v", args, stats)
		}
		if stats.ArchiveBytes != 1466970524 || stats.ExtractedBytes != 2464810003 || stats.Files != 89561 {
			t.Errorf("stats %v JSON sizes = %+v", args, stats)
		}
		if stats.ByCategory["iot-botnets"].Total != 21 || stats.ByCategory["c2-frameworks"].Downloaded != 27 {
			t.Errorf("stats %v JSON categories = %+v", args, stats.ByCategory)
		}
	}

	if code, stdout, stderr := runCLI(t, "stats", "extra"); code != 2 || stdout != "" || stderr == "" {
		t.Errorf("stats extra args: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestListCommand(t *testing.T) {
	code, stdout, stderr := runCLI(t, "list", "--category", "ddos-tools", "-json")
	if code != 0 || stderr != "" {
		t.Fatalf("list ddos exit=%d stderr=%q", code, stderr)
	}
	ddos := decodeJSON[[]botnet.Entry](t, stdout)
	if len(ddos) != 24 {
		t.Fatalf("list ddos len=%d, want 24", len(ddos))
	}
	for _, entry := range ddos {
		if entry.Category != "ddos-tools" {
			t.Errorf("list ddos returned %s from %s", entry.Repo, entry.Category)
		}
	}

	code, stdout, _ = runCLI(t, "-json", "list", "--status", "too_large")
	if code != 0 {
		t.Fatalf("list too_large exit=%d", code)
	}
	tooLarge := decodeJSON[[]botnet.Entry](t, stdout)
	if len(tooLarge) != 1 || tooLarge[0].Repo != "illusionsec/DDOS-archive" || tooLarge[0].Status != botnet.StatusTooLarge {
		t.Errorf("list too_large = %+v", tooLarge)
	}

	code, stdout, _ = runCLI(t, "list", "--search", "slowloris", "-json")
	if code != 0 {
		t.Fatalf("list slowloris exit=%d", code)
	}
	slow := decodeJSON[[]botnet.Entry](t, stdout)
	if len(slow) != 2 || slow[0].Repo != "gkbrk/slowloris" || slow[1].Repo != "itsankoff/slowloris" {
		t.Errorf("list slowloris = %+v", slow)
	}

	code, stdout, _ = runCLI(t, "list", "--category", "c2-frameworks", "--status", "not_found", "--search", "toxnet", "-json")
	if code != 0 {
		t.Fatalf("list combined exit=%d", code)
	}
	combined := decodeJSON[[]botnet.Entry](t, stdout)
	if len(combined) != 1 || combined[0].Repo != "0x4meliorate/toxnet" {
		t.Errorf("list combined = %+v", combined)
	}

	code, stdout, _ = runCLI(t, "list", "--status", "downloaded_existing", "-json")
	if code != 0 {
		t.Fatalf("list downloaded_existing exit=%d", code)
	}
	if got := decodeJSON[[]botnet.Entry](t, stdout); len(got) != 120 {
		t.Errorf("list downloaded_existing len=%d, want 120", len(got))
	}

	code, stdout, _ = runCLI(t, "list", "--search", "zzzz-no-such-term", "-json")
	if code != 0 || strings.TrimSpace(stdout) != "[]" {
		t.Errorf("empty list: exit=%d stdout=%q, want 0 and []", code, stdout)
	}
	code, stdout, stderr = runCLI(t, "list", "--status", "mystery", "-json")
	if code != 0 || stderr != "" || strings.TrimSpace(stdout) != "[]" {
		t.Errorf("unknown status filter: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI(t, "list", "--search", "slowloris")
	if code != 0 || stderr != "" {
		t.Fatalf("list text exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"REPO", "gkbrk/slowloris", "itsankoff/slowloris", "2 entries", "downloaded 2"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list text missing %q:\n%s", want, stdout)
		}
	}

	if code, stdout, stderr := runCLI(t, "list", "extra"); code != 2 || stdout != "" || stderr == "" {
		t.Errorf("list positional arg: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, stdout, _ := runCLI(t, "list", "--does-not-exist"); code != 2 || stdout != "" {
		t.Errorf("list unknown flag: exit=%d stdout=%q", code, stdout)
	}
}

func TestShowCommand(t *testing.T) {
	code, stdout, stderr := runCLI(t, "show", "jgamblin/Mirai-Source-Code")
	if code != 0 || stderr != "" {
		t.Fatalf("show exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"jgamblin/Mirai-Source-Code", "iot-botnets", "downloaded", "true", "master",
		"180,703", "botnet-sources/iot-botnets/jgamblin__Mirai-Source-Code",
		"mirai (family)", "iot-botnets (category)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("show text missing %q:\n%s", want, stdout)
		}
	}

	code, stdout, stderr = runCLI(t, "show", "-json", "malwaredllc/byob")
	if code != 0 || stderr != "" {
		t.Fatalf("show -json exit=%d stderr=%q", code, stderr)
	}
	shown := decodeJSON[showOutput](t, stdout)
	if shown.Entry.Repo != "malwaredllc/byob" || !shown.Entry.Success {
		t.Errorf("show JSON entry mismatch: %+v", shown.Entry)
	}
	if len(shown.Families) < 2 || shown.Families[0].ID != "byob" {
		t.Errorf("show JSON families = %+v", shown.Families)
	}
	hasC2Category := false
	for _, ref := range shown.Families {
		if ref.ID == "c2-frameworks" && ref.Kind == botnet.KindCategory {
			hasC2Category = true
		}
	}
	if !hasC2Category {
		t.Errorf("show JSON families missing c2-frameworks category: %+v", shown.Families)
	}

	// -json after the positional repo and case-insensitive repo lookup both work.
	code, stdout, stderr = runCLI(t, "show", "MALWAREDLLC/BYOB", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("show trailing -json exit=%d stderr=%q", code, stderr)
	}
	if shownAgain := decodeJSON[showOutput](t, stdout); shownAgain.Entry.Repo != "malwaredllc/byob" {
		t.Errorf("show trailing -json repo = %q", shownAgain.Entry.Repo)
	}

	code, stdout, stderr = runCLI(t, "show", "does/not-exist")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "unknown repo") {
		t.Errorf("show unknown: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, stdout, _ := runCLI(t, "show"); code != 2 || stdout != "" {
		t.Errorf("show missing arg: exit=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCLI(t, "show", "a/b", "c/d"); code != 2 || stdout != "" {
		t.Errorf("show extra arg: exit=%d stdout=%q", code, stdout)
	}
}

func TestFamiliesCommand(t *testing.T) {
	code, stdout, stderr := runCLI(t, "families", "-json")
	if code != 0 || stderr != "" {
		t.Fatalf("families -json exit=%d stderr=%q", code, stderr)
	}
	profiles := decodeJSON[[]botnet.FamilyProfile](t, stdout)
	if len(profiles) != 27 {
		t.Fatalf("families JSON len=%d, want 27", len(profiles))
	}
	seen := map[string]bool{}
	for _, profile := range profiles {
		seen[profile.ID] = true
		if profile.Classification != botnet.ClassificationStatic || profile.RuntimeVerified {
			t.Errorf("profile %s must be static and not runtime verified: %+v", profile.ID, profile)
		}
	}
	for _, required := range []string{
		"mirai", "gafgyt-bashlite", "qbot", "mozi", "hajime", "atomic-mirai", "toxnet",
		"byob", "arachnec2", "hydra", "axis-c2", "visionc2", "panix", "harmless", "rpack",
		"memfd-elf-loaders", "mhddos", "ufonet", "goldeneye", "slowloris",
		"c2-frameworks", "loaders-evasion", "ddos-tools", "vuln-pocs",
	} {
		if !seen[required] {
			t.Errorf("families JSON missing required profile %q", required)
		}
	}

	code, stdout, stderr = runCLI(t, "families")
	if code != 0 || stderr != "" {
		t.Fatalf("families text exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"mirai — Mirai", "gafgyt-bashlite — Gafgyt / Bashlite", "classification: static-research-classification",
		"runtime_verified: false", "capabilities:", "coverage:",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("families text missing %q:\n%s", want, stdout)
		}
	}
	if code, stdout, _ := runCLI(t, "families", "extra"); code != 2 || stdout != "" {
		t.Errorf("families extra: exit=%d stdout=%q", code, stdout)
	}
}

func TestVerifyCommand(t *testing.T) {
	collection := filepath.Join("..", "..", "botnet-sources")
	haveCollection := false
	if _, err := os.Stat(filepath.Join(collection, "_manifests", "catalog.csv")); err == nil {
		haveCollection = true
	}

	if haveCollection {
		t.Run("real collection by -root", func(t *testing.T) {
			code, stdout, stderr := runCLI(t, "verify", "-root", collection, "-json")
			if code != 0 || stderr != "" {
				t.Fatalf("verify exit=%d stderr=%q\n%s", code, stderr, stdout)
			}
			report := decodeJSON[botnet.VerifyReport](t, stdout)
			if report.Total != 122 || report.Checked != 120 || report.OK != 120 || report.Failed != 0 || report.Skipped != 2 {
				t.Errorf("unexpected verify report: %+v", report)
			}
			if !report.Passed() {
				t.Error("report should pass")
			}
		})

		t.Run("repo root is accepted", func(t *testing.T) {
			code, stdout, stderr := runCLI(t, "verify", "-root", filepath.Join("..", ".."), "-json")
			if code != 0 || stderr != "" {
				t.Fatalf("verify repo root exit=%d stderr=%q", code, stderr)
			}
			report := decodeJSON[botnet.VerifyReport](t, stdout)
			if report.Checked != 120 || report.Failed != 0 || report.Skipped != 2 {
				t.Errorf("unexpected verify report via repo root: %+v", report)
			}
			if filepath.Base(report.Root) != "botnet-sources" {
				t.Errorf("report root = %q, want it to resolve to botnet-sources", report.Root)
			}
		})

		t.Run("default discovery walks up from cwd", func(t *testing.T) {
			t.Chdir(filepath.Join("..", ".."))
			code, stdout, stderr := runCLI(t, "verify", "-json")
			if code != 0 || stderr != "" {
				t.Fatalf("verify default exit=%d stderr=%q", code, stderr)
			}
			report := decodeJSON[botnet.VerifyReport](t, stdout)
			if report.Checked != 120 || report.OK != 120 || report.Failed != 0 || report.Skipped != 2 {
				t.Errorf("unexpected default verify report: %+v", report)
			}
			if !strings.HasSuffix(filepath.ToSlash(report.Root), "atomic-lab-main/botnet-sources") {
				t.Errorf("default root = %q, want .../atomic-lab-main/botnet-sources", report.Root)
			}

			// Text mode on the real collection, and discovery from inside the collection.
			t.Chdir(filepath.Join(report.Root, "iot-botnets"))
			code, stdout, stderr = runCLI(t, "verify")
			if code != 0 || stderr != "" {
				t.Fatalf("verify text exit=%d stderr=%q", code, stderr)
			}
			for _, want := range []string{"verdict:  PASS", "entries:  122 (checked 120, ok 120, failed 0, skipped 2)", "skipped:  0x4meliorate/toxnet (not_found)"} {
				if !strings.Contains(stdout, want) {
					t.Errorf("verify text missing %q:\n%s", want, stdout)
				}
			}
		})
	} else {
		t.Log("botnet-sources collection not present; skipping real-collection verify subtests")
	}

	t.Run("empty root fails verification with JSON report and exit 1", func(t *testing.T) {
		empty := t.TempDir()
		code, stdout, stderr := runCLI(t, "verify", "-root", empty, "-json")
		if code != 1 {
			t.Fatalf("verify empty root exit=%d, want 1; stderr=%q", code, stderr)
		}
		if stderr != "" {
			t.Errorf("verify -json should keep stderr empty for verification failures, got %q", stderr)
		}
		report := decodeJSON[botnet.VerifyReport](t, stdout)
		if report.Total != 122 || report.Checked != 120 || report.Failed != 120 || report.OK != 0 || report.Skipped != 2 || report.Passed() {
			t.Errorf("unexpected empty-root report totals: total=%d checked=%d ok=%d failed=%d skipped=%d", report.Total, report.Checked, report.OK, report.Failed, report.Skipped)
		}
		if len(report.Results) != 122 {
			t.Errorf("empty-root results len=%d, want 122", len(report.Results))
		}
	})

	t.Run("empty root text mode reports FAIL and exit 1", func(t *testing.T) {
		code, stdout, stderr := runCLI(t, "verify", "-root", t.TempDir())
		if code != 1 || stderr != "" {
			t.Fatalf("verify text failure exit=%d stderr=%q", code, stderr)
		}
		for _, want := range []string{"verdict:  FAIL", "failed 120", "FAIL  1Birdo/Mirai-Variant [iot-botnets]", "source directory missing", "archive missing"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("failed verify text missing %q:\n%s", want, stdout)
			}
		}
	})

	t.Run("missing explicit root is an error", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "no-such-root")
		code, stdout, stderr := runCLI(t, "verify", "-root", missing)
		if code != 1 || stdout != "" || stderr == "" {
			t.Errorf("verify missing root: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("no collection found from unrelated cwd", func(t *testing.T) {
		t.Chdir(t.TempDir())
		code, stdout, stderr := runCLI(t, "verify", "-json")
		if code != 1 || stdout != "" || !strings.Contains(stderr, "not found") {
			t.Errorf("verify without collection: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	if code, stdout, _ := runCLI(t, "verify", "extra"); code != 2 || stdout != "" {
		t.Errorf("verify positional arg: exit=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCLI(t, "verify", "--does-not-exist"); code != 2 || stdout != "" {
		t.Errorf("verify unknown flag: exit=%d stdout=%q", code, stdout)
	}
}

func TestUsageAndHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		code, stdout, stderr := runCLI(t, args...)
		if code != 0 || stderr != "" || !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "Exit codes:") {
			t.Errorf("%v: exit=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
	for _, args := range [][]string{{}, {"-json"}, {"bogus"}, {"--bogus"}} {
		code, stdout, stderr := runCLI(t, args...)
		if code != 2 || stdout != "" || stderr == "" {
			t.Errorf("%v: exit=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
	if code, stdout, stderr := runCLI(t, "stats", "-h"); code != 0 || stdout != "" || !strings.Contains(stderr, "Usage of") {
		t.Errorf("stats -h: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, stdout, stderr := runCLI(t, "show", "--bogus"); code != 2 || stdout != "" || stderr == "" {
		t.Errorf("show --bogus: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestStripJSONFlag(t *testing.T) {
	args, found := stripJSONFlag([]string{"list", "--json", "--search", "x", "-json=false", "-json=true"})
	if !found || strings.Join(args, " ") != "list --search x" {
		t.Errorf("stripJSONFlag = (%v, %v)", args, found)
	}
	args, found = stripJSONFlag([]string{"stats"})
	if found || strings.Join(args, " ") != "stats" {
		t.Errorf("stripJSONFlag no flag = (%v, %v)", args, found)
	}
}

func TestFormattingHelpers(t *testing.T) {
	for input, want := range map[int64]string{
		0: "0", 5: "5", 999: "999", 1000: "1,000", 1234567: "1,234,567", -1234: "-1,234",
	} {
		if got := commas(input); got != want {
			t.Errorf("commas(%d) = %q, want %q", input, got, want)
		}
	}
	for input, want := range map[int64]string{
		0: "0 B", 1023: "1023 B", 1024: "1.00 KiB", 1048576: "1.00 MiB",
		1466970524: "1.37 GiB", 2464810003: "2.30 GiB",
	} {
		if got := humanBytes(input); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", input, got, want)
		}
	}
	if got := dashIfEmpty("  "); got != "-" {
		t.Errorf("dashIfEmpty(blank) = %q", got)
	}
	if got := dashIfEmpty("note"); got != "note" {
		t.Errorf("dashIfEmpty(note) = %q", got)
	}
}
