package botnet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustGet(t *testing.T, repo string) Entry {
	t.Helper()
	entry, ok := Get(repo)
	if !ok {
		t.Fatalf("Get(%q) not found", repo)
	}
	return entry
}

func writeSourceFixture(t *testing.T, root string, entry Entry) string {
	t.Helper()
	dir := SourcePath(root, entry)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir source fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "placeholder.txt"), []byte("not real source\n"), 0o644); err != nil {
		t.Fatalf("write source fixture: %v", err)
	}
	return dir
}

func writeArchiveFixture(t *testing.T, root string, entry Entry, size int64) string {
	t.Helper()
	path := ArchivePath(root, entry)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir archive fixture: %v", err)
	}
	if err := os.WriteFile(path, make([]byte, int(size)), 0o644); err != nil {
		t.Fatalf("write archive fixture: %v", err)
	}
	return path
}

func TestVerifyPassesOnTempFixture(t *testing.T) {
	root := t.TempDir()
	ddos := mustGet(t, "Modegrati/DDOS")
	ezuri := mustGet(t, "guitmz/ezuri")
	tooLarge := mustGet(t, "illusionsec/DDOS-archive")
	notFound := mustGet(t, "0x4meliorate/toxnet")

	writeSourceFixture(t, root, ddos)
	writeArchiveFixture(t, root, ddos, ddos.ArchiveBytes)
	writeSourceFixture(t, root, ezuri)
	writeArchiveFixture(t, root, ezuri, ezuri.ArchiveBytes)

	report, err := verifyEntries(root, []Entry{ddos, ezuri, tooLarge, notFound})
	if err != nil {
		t.Fatalf("verifyEntries: %v", err)
	}
	if report.Root != filepath.Clean(root) {
		t.Errorf("Root = %q, want %q", report.Root, filepath.Clean(root))
	}
	if report.Total != 4 || report.Checked != 2 || report.OK != 2 || report.Failed != 0 || report.Skipped != 2 {
		t.Fatalf("unexpected report totals: %+v", report)
	}
	if !report.Passed() {
		t.Fatal("report should pass")
	}

	for i, wantEntry := range []Entry{ddos, ezuri} {
		result := report.Results[i]
		if !result.OK || result.Skipped || !result.SourceOK || !result.ArchiveOK {
			t.Errorf("result %d should pass: %+v", i, result)
		}
		if result.Repo != wantEntry.Repo || result.Category != wantEntry.Category || result.Status != StatusDownloaded {
			t.Errorf("result %d identity mismatch: %+v", i, result)
		}
		if result.SourcePath != SourcePath(root, wantEntry) || result.ArchivePath != ArchivePath(root, wantEntry) {
			t.Errorf("result %d paths mismatch: %+v", i, result)
		}
		if result.ArchiveSize != wantEntry.ArchiveBytes || result.ExpectedArchiveBytes != wantEntry.ArchiveBytes {
			t.Errorf("result %d archive size = %d (expected %d), want %d", i, result.ArchiveSize, result.ExpectedArchiveBytes, wantEntry.ArchiveBytes)
		}
		if len(result.Problems) != 0 {
			t.Errorf("result %d has problems: %v", i, result.Problems)
		}
	}
	for i, wantEntry := range []Entry{tooLarge, notFound} {
		result := report.Results[2+i]
		if !result.OK || !result.Skipped || result.SourceOK || result.ArchiveOK {
			t.Errorf("skipped result %d mismatch: %+v", i, result)
		}
		if result.Repo != wantEntry.Repo || result.Status != wantEntry.Status {
			t.Errorf("skipped result %d identity mismatch: %+v", i, result)
		}
		if result.SourcePath != "" || result.ArchivePath != "" || result.ArchiveSize != 0 || len(result.Problems) != 0 {
			t.Errorf("skipped result %d should carry no paths/sizes/problems: %+v", i, result)
		}
	}
}

func TestVerifyDetectsMissingAndMismatchedArtifacts(t *testing.T) {
	root := t.TempDir()
	ddos := mustGet(t, "Modegrati/DDOS")
	ezuri := mustGet(t, "guitmz/ezuri")
	memrun := mustGet(t, "guitmz/memrun")
	skippedEntry := mustGet(t, "illusionsec/DDOS-archive")

	// Wrong archive size, valid source.
	writeSourceFixture(t, root, ddos)
	writeArchiveFixture(t, root, ddos, ddos.ArchiveBytes-1)
	// Empty source directory, valid archive.
	if err := os.MkdirAll(SourcePath(root, ezuri), 0o755); err != nil {
		t.Fatalf("mkdir empty source: %v", err)
	}
	writeArchiveFixture(t, root, ezuri, ezuri.ArchiveBytes)
	// Neither source nor archive exists for memrun.

	report, err := verifyEntries(root, []Entry{ddos, ezuri, memrun, skippedEntry})
	if err != nil {
		t.Fatalf("verifyEntries: %v", err)
	}
	if report.Total != 4 || report.Checked != 3 || report.OK != 0 || report.Failed != 3 || report.Skipped != 1 {
		t.Fatalf("unexpected report totals: %+v", report)
	}
	if report.Passed() {
		t.Fatal("report with three failures must not pass")
	}

	ddosResult := report.Results[0]
	if ddosResult.OK || !ddosResult.SourceOK || ddosResult.ArchiveOK || ddosResult.ArchiveSize != ddos.ArchiveBytes-1 {
		t.Errorf("ddos result mismatch: %+v", ddosResult)
	}
	assertProblemsContain(t, ddosResult, "archive size mismatch", "got 3586 bytes, want 3587")

	ezuriResult := report.Results[1]
	if ezuriResult.OK || ezuriResult.SourceOK || !ezuriResult.ArchiveOK {
		t.Errorf("ezuri result mismatch: %+v", ezuriResult)
	}
	assertProblemsContain(t, ezuriResult, "source directory is empty")

	memrunResult := report.Results[2]
	if memrunResult.OK || memrunResult.SourceOK || memrunResult.ArchiveOK || memrunResult.ArchiveSize != 0 {
		t.Errorf("memrun result mismatch: %+v", memrunResult)
	}
	if len(memrunResult.Problems) != 2 {
		t.Errorf("memrun problems = %v, want 2", memrunResult.Problems)
	}
	assertProblemsContain(t, memrunResult, "source directory missing", "archive missing")

	if skipped := report.Results[3]; !skipped.OK || !skipped.Skipped || skipped.Repo != skippedEntry.Repo {
		t.Errorf("skipped result mismatch: %+v", skipped)
	}
}

func TestVerifyDetectsWrongFileKindsAndEmptyArchive(t *testing.T) {
	root := t.TempDir()
	ddos := mustGet(t, "Modegrati/DDOS")
	ezuri := mustGet(t, "guitmz/ezuri")

	// Source path is a regular file; archive path is a directory.
	if err := os.MkdirAll(filepath.Dir(SourcePath(root, ddos)), 0o755); err != nil {
		t.Fatalf("mkdir source parent: %v", err)
	}
	if err := os.WriteFile(SourcePath(root, ddos), []byte("file, not dir"), 0o644); err != nil {
		t.Fatalf("write source-as-file: %v", err)
	}
	if err := os.MkdirAll(ArchivePath(root, ddos), 0o755); err != nil {
		t.Fatalf("mkdir archive-as-dir: %v", err)
	}
	// Valid source but a zero-byte archive.
	writeSourceFixture(t, root, ezuri)
	writeArchiveFixture(t, root, ezuri, 0)

	report, err := verifyEntries(root, []Entry{ddos, ezuri})
	if err != nil {
		t.Fatalf("verifyEntries: %v", err)
	}
	if report.Checked != 2 || report.Failed != 2 || report.OK != 0 || report.Passed() {
		t.Fatalf("unexpected report: %+v", report)
	}
	ddosResult := report.Results[0]
	if ddosResult.SourceOK || ddosResult.ArchiveOK || ddosResult.ArchiveSize != 0 {
		t.Errorf("ddos wrong-kind result mismatch: %+v", ddosResult)
	}
	assertProblemsContain(t, ddosResult, "source path is not a directory", "archive path is not a regular file")

	ezuriResult := report.Results[1]
	if !ezuriResult.SourceOK || ezuriResult.ArchiveOK || ezuriResult.ArchiveSize != 0 {
		t.Errorf("ezuri empty-archive result mismatch: %+v", ezuriResult)
	}
	assertProblemsContain(t, ezuriResult, "archive is empty")
}

func TestVerifyRootValidation(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := Verify(missing); err == nil {
		t.Error("Verify(missing root) should return an error")
	} else if !strings.Contains(err.Error(), "verify root") {
		t.Errorf("Verify(missing root) error = %v, want mention of verify root", err)
	}

	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := Verify(file); err == nil {
		t.Error("Verify(file root) should return an error")
	} else if !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("Verify(file root) error = %v, want 'not a directory'", err)
	}
}

// TestVerifyLocalCollectionIfPresent exercises Verify against the real
// gitignored collection when it is available. It is skipped in checkouts that
// do not carry botnet-sources/.
func TestVerifyLocalCollectionIfPresent(t *testing.T) {
	root := filepath.Join("..", "..", "botnet-sources")
	if _, err := os.Stat(filepath.Join(root, "_manifests", "catalog.csv")); err != nil {
		t.Skipf("local botnet-sources collection not present: %v", err)
	}
	report, err := Verify(root)
	if err != nil {
		t.Fatalf("Verify(%q): %v", root, err)
	}
	if report.Total != 122 || report.Checked != 120 || report.Skipped != 2 {
		t.Fatalf("unexpected totals: total=%d checked=%d skipped=%d", report.Total, report.Checked, report.Skipped)
	}
	if report.Failed != 0 || report.OK != 120 || !report.Passed() {
		for _, result := range report.Results {
			if !result.OK {
				t.Logf("verify failure: %s: %v", result.Repo, result.Problems)
			}
		}
		t.Fatalf("verify failed: ok=%d failed=%d", report.OK, report.Failed)
	}

	var archiveSum int64
	skipped := map[string]string{}
	for _, result := range report.Results {
		if result.Skipped {
			skipped[result.Repo] = result.Status
			continue
		}
		archiveSum += result.ArchiveSize
	}
	if len(skipped) != 2 || skipped["illusionsec/DDOS-archive"] != StatusTooLarge || skipped["0x4meliorate/toxnet"] != StatusNotFound {
		t.Errorf("unexpected skipped set: %v", skipped)
	}
	if want := Stats().ArchiveBytes; archiveSum != want {
		t.Errorf("on-disk archive byte sum = %d, want catalog total %d", archiveSum, want)
	}
}

func assertProblemsContain(t *testing.T, result VerifyResult, wants ...string) {
	t.Helper()
	joined := strings.Join(result.Problems, " | ")
	for _, want := range wants {
		if !strings.Contains(joined, want) {
			t.Errorf("%s: problems %q do not contain %q", result.Repo, joined, want)
		}
	}
}
