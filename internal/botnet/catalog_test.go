package botnet

import (
	"strings"
	"testing"
)

func TestEmbeddedCatalogCountsAndShape(t *testing.T) {
	all := All()
	if len(all) != 122 {
		t.Fatalf("len(All()) = %d, want 122", len(all))
	}

	statusCounts := make(map[string]int, 3)
	seen := make(map[string]bool, len(all))
	for _, entry := range all {
		if entry.Repo == "" || entry.Category == "" || entry.Status == "" {
			t.Errorf("entry has empty required field: %+v", entry)
		}
		if seen[entry.Repo] {
			t.Errorf("duplicate repo %q", entry.Repo)
		}
		seen[entry.Repo] = true
		statusCounts[entry.Status]++

		owner, name, hasSlash := strings.Cut(entry.Repo, "/")
		if !hasSlash || owner == "" || name == "" || strings.Contains(name, "/") ||
			strings.ContainsAny(entry.Repo, `\`) {
			t.Errorf("repo %q is not in owner/name form", entry.Repo)
		}
		if entry.Success != (entry.Status == StatusDownloaded) {
			t.Errorf("%s: success=%v inconsistent with status=%q", entry.Repo, entry.Success, entry.Status)
		}

		if entry.Success {
			if entry.Branch == "" {
				t.Errorf("%s: downloaded entry has empty branch", entry.Repo)
			}
			if entry.ArchiveBytes <= 0 || entry.Files <= 0 || entry.ExtractedBytes <= 0 {
				t.Errorf("%s: downloaded entry has non-positive sizes: %+v", entry.Repo, entry)
			}
			wantPath := "botnet-sources/" + entry.Category + "/" + RepoDirName(entry.Repo)
			if entry.LocalSourcePath != wantPath {
				t.Errorf("%s: local_source_path=%q, want %q", entry.Repo, entry.LocalSourcePath, wantPath)
			}
		} else {
			if entry.ArchiveBytes != 0 || entry.Files != 0 || entry.ExtractedBytes != 0 {
				t.Errorf("%s: non-downloaded entry has non-zero sizes: %+v", entry.Repo, entry)
			}
			if entry.LocalSourcePath != "" {
				t.Errorf("%s: non-downloaded entry has local_source_path %q", entry.Repo, entry.LocalSourcePath)
			}
		}
	}

	wantStatuses := map[string]int{
		StatusDownloaded: 120,
		StatusTooLarge:   1,
		StatusNotFound:   1,
	}
	if len(statusCounts) != len(wantStatuses) {
		t.Errorf("status kinds = %v, want %v", statusCounts, wantStatuses)
	}
	for status, want := range wantStatuses {
		if statusCounts[status] != want {
			t.Errorf("status %q count = %d, want %d", status, statusCounts[status], want)
		}
	}
}

func TestStatusNormalizationProvenance(t *testing.T) {
	// "downloaded_existing" folds into downloaded, with the original note kept.
	existing, ok := Get("2476818641/Blackout")
	if !ok {
		t.Fatal("Get(2476818641/Blackout) not found")
	}
	if existing.Status != StatusDownloaded || !existing.Success || !strings.Contains(existing.Notes, "already existed") {
		t.Errorf("downloaded_existing normalization mismatch: %+v", existing)
	}
	if existing.LocalSourcePath != "botnet-sources/ddos-tools/2476818641__Blackout" {
		t.Errorf("unexpected local_source_path: %q", existing.LocalSourcePath)
	}

	tooLarge, ok := Get("illusionsec/DDOS-archive")
	if !ok {
		t.Fatal("Get(illusionsec/DDOS-archive) not found")
	}
	if tooLarge.Status != StatusTooLarge || tooLarge.Success || tooLarge.Category != "iot-botnets" {
		t.Errorf("too_large entry mismatch: %+v", tooLarge)
	}

	notFound, ok := Get("0x4meliorate/toxnet")
	if !ok {
		t.Fatal("Get(0x4meliorate/toxnet) not found")
	}
	if notFound.Status != StatusNotFound || notFound.Success || notFound.Category != "c2-frameworks" {
		t.Errorf("not_found entry mismatch: %+v", notFound)
	}

	for raw, want := range map[string]string{
		"downloaded":                     StatusDownloaded,
		"downloaded_existing":            StatusDownloaded,
		" too_large ":                    StatusTooLarge,
		"not_found_or_no_default_branch": StatusNotFound,
		"not_found":                      StatusNotFound,
		"mystery":                        "mystery",
	} {
		if got := NormalizeStatus(raw); got != want {
			t.Errorf("NormalizeStatus(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestGet(t *testing.T) {
	entry, ok := Get("jgamblin/Mirai-Source-Code")
	if !ok {
		t.Fatal("Get(jgamblin/Mirai-Source-Code) not found")
	}
	if entry.Category != "iot-botnets" || entry.Status != StatusDownloaded || !entry.Success ||
		entry.Branch != "master" || entry.ArchiveBytes != 180703 || entry.Files != 79 || entry.ExtractedBytes != 500629 {
		t.Errorf("unexpected entry: %+v", entry)
	}

	for _, key := range []string{
		"JGAMBLIN/MIRAI-SOURCE-CODE",
		"  jgamblin/Mirai-Source-Code  ",
		"Jgamblin/mirai-source-code",
	} {
		if got, ok := Get(key); !ok || got.Repo != entry.Repo {
			t.Errorf("Get(%q) = (%q, %v), want (%q, true)", key, got.Repo, ok, entry.Repo)
		}
	}
	for _, key := range []string{"", "does/not-exist", "jgamblin/Mirai-Source-Code/extra", "jgamblin"} {
		if got, ok := Get(key); ok {
			t.Errorf("Get(%q) unexpectedly found %+v", key, got)
		}
	}
}

func TestAllReturnsCopy(t *testing.T) {
	first := All()
	original := first[0].Repo
	first[0].Repo = "mutated/repo"
	first[0].Notes = "mutated"
	again := All()
	if again[0].Repo != original || again[0].Notes == "mutated" {
		t.Fatalf("All() returned shared backing storage: %+v", again[0])
	}
}

func TestFilter(t *testing.T) {
	all := All()
	if got := Filter(FilterOptions{}); len(got) != len(all) {
		t.Fatalf("FilterOptions{} len = %d, want %d", len(got), len(all))
	}

	categoryCounts := map[string]int{
		"iot-botnets":      21,
		"c2-frameworks":    28,
		"loaders-evasion":  21,
		"ddos-tools":       24,
		"vuln-pocs":        12,
		"ecosystem-extras": 16,
	}
	for category, want := range categoryCounts {
		for _, spelling := range []string{category, strings.ToUpper(category), " " + category + " "} {
			got := Filter(FilterOptions{Category: spelling})
			if len(got) != want {
				t.Errorf("Filter(category=%q) len = %d, want %d", spelling, len(got), want)
			}
			for _, entry := range got {
				if entry.Category != category {
					t.Errorf("Filter(category=%q) returned %s from %q", spelling, entry.Repo, entry.Category)
				}
			}
		}
	}

	statusCounts := map[string]int{
		"downloaded":                     120,
		"DOWNLOADED":                     120,
		"downloaded_existing":            120,
		"too_large":                      1,
		"not_found":                      1,
		"not_found_or_no_default_branch": 1,
		"all":                            122,
	}
	for status, want := range statusCounts {
		if got := Filter(FilterOptions{Status: status}); len(got) != want {
			t.Errorf("Filter(status=%q) len = %d, want %d", status, len(got), want)
		}
	}

	notFoundC2 := Filter(FilterOptions{Category: "c2-frameworks", Status: "not_found"})
	if len(notFoundC2) != 1 || notFoundC2[0].Repo != "0x4meliorate/toxnet" {
		t.Errorf("c2-frameworks + not_found = %+v", notFoundC2)
	}
	tooLargeIoT := Filter(FilterOptions{Category: "iot-botnets", Status: "too_large"})
	if len(tooLargeIoT) != 1 || tooLargeIoT[0].Repo != "illusionsec/DDOS-archive" {
		t.Errorf("iot-botnets + too_large = %+v", tooLargeIoT)
	}

	// Search is case-insensitive and covers repo, category, notes and family terms.
	if got := Filter(FilterOptions{Search: "DDOS-ARCHIVE"}); len(got) != 1 || got[0].Repo != "illusionsec/DDOS-archive" {
		t.Errorf("search DDOS-ARCHIVE = %+v", got)
	}
	mirai := Filter(FilterOptions{Search: "mirai"})
	if len(mirai) < 10 {
		t.Errorf("search mirai returned only %d entries", len(mirai))
	}
	foundTLBots := false
	for _, entry := range mirai {
		if entry.Repo == "threatland/TL-BOTS" {
			foundTLBots = true
		}
		// A match can come from the repo name or from an associated family's
		// id/name/alias (for example TL-BOTS reaches Mirai through its profile).
		matched := strings.Contains(strings.ToLower(entry.Repo), "mirai") ||
			strings.Contains(strings.ToLower(entry.Category), "mirai") ||
			strings.Contains(strings.ToLower(entry.Notes), "mirai")
		for _, profile := range FamiliesFor(entry.Repo) {
			for _, term := range append([]string{profile.ID, profile.Name}, profile.Aliases...) {
				if strings.Contains(strings.ToLower(term), "mirai") {
					matched = true
				}
			}
		}
		if !matched {
			t.Errorf("search mirai returned unrelated entry %s", entry.Repo)
		}
	}
	if !foundTLBots {
		t.Error("search mirai should reach threatland/TL-BOTS through its family profile")
	}

	slowloris := Filter(FilterOptions{Search: "slowloris"})
	if len(slowloris) != 2 {
		t.Fatalf("search slowloris len = %d, want 2: %+v", len(slowloris), slowloris)
	}
	if slowloris[0].Repo != "gkbrk/slowloris" || slowloris[1].Repo != "itsankoff/slowloris" {
		t.Errorf("search slowloris order/content = %s, %s", slowloris[0].Repo, slowloris[1].Repo)
	}
	if got := Filter(FilterOptions{Search: "hARMLESS"}); len(got) != 1 || got[0].Repo != "litemars/hARMless" {
		t.Errorf("search hARMLESS = %+v", got)
	}
	if got := Filter(FilterOptions{Search: "slowloris", Category: "ddos-tools"}); len(got) != 2 {
		t.Errorf("slowloris + ddos-tools len = %d, want 2", len(got))
	}
	if got := Filter(FilterOptions{Search: "slowloris", Category: "c2-frameworks"}); len(got) != 0 {
		t.Errorf("slowloris + c2-frameworks len = %d, want 0", len(got))
	}
	if got := Filter(FilterOptions{Search: "zzzz-no-such-term"}); got == nil || len(got) != 0 {
		t.Errorf("no-match filter = %#v, want non-nil empty slice", got)
	}
	if got := Filter(FilterOptions{Status: "mystery"}); len(got) != 0 {
		t.Errorf("unknown status filter len = %d, want 0", len(got))
	}

	// Multiple search terms are ANDed.
	tox := Filter(FilterOptions{Search: "toxnet c2-frameworks"})
	if len(tox) == 0 {
		t.Error("search 'toxnet c2-frameworks' returned no entries")
	}
	for _, entry := range tox {
		if entry.Category != "c2-frameworks" {
			t.Errorf("multi-term search matched %s (%s)", entry.Repo, entry.Category)
		}
	}

	// Filter preserves catalog order.
	filtered := Filter(FilterOptions{Category: "ddos-tools"})
	var wantOrder []string
	for _, entry := range all {
		if entry.Category == "ddos-tools" {
			wantOrder = append(wantOrder, entry.Repo)
		}
	}
	if len(filtered) != len(wantOrder) {
		t.Fatalf("filtered ddos len = %d, want %d", len(filtered), len(wantOrder))
	}
	for i := range wantOrder {
		if filtered[i].Repo != wantOrder[i] {
			t.Fatalf("filter order mismatch at %d: %s != %s", i, filtered[i].Repo, wantOrder[i])
		}
	}
}

func TestStats(t *testing.T) {
	stats := Stats()
	if stats.Total != 122 || stats.Downloaded != 120 || stats.TooLarge != 1 || stats.NotFound != 1 || stats.Failed != 2 {
		t.Errorf("unexpected counts: %+v", stats)
	}
	if stats.ArchiveBytes != 1466970524 {
		t.Errorf("ArchiveBytes = %d, want 1466970524", stats.ArchiveBytes)
	}
	if stats.ExtractedBytes != 2464810003 {
		t.Errorf("ExtractedBytes = %d, want 2464810003", stats.ExtractedBytes)
	}
	if stats.Files != 89561 {
		t.Errorf("Files = %d, want 89561", stats.Files)
	}
	if stats.ByStatus[StatusDownloaded] != 120 || stats.ByStatus[StatusTooLarge] != 1 || stats.ByStatus[StatusNotFound] != 1 {
		t.Errorf("ByStatus = %v", stats.ByStatus)
	}
	if len(stats.ByStatus) != 3 {
		t.Errorf("len(ByStatus) = %d, want 3: %v", len(stats.ByStatus), stats.ByStatus)
	}

	wantCategories := map[string]CategoryStats{
		"iot-botnets":      {Total: 21, Downloaded: 20},
		"c2-frameworks":    {Total: 28, Downloaded: 27},
		"loaders-evasion":  {Total: 21, Downloaded: 21},
		"ddos-tools":       {Total: 24, Downloaded: 24},
		"vuln-pocs":        {Total: 12, Downloaded: 12},
		"ecosystem-extras": {Total: 16, Downloaded: 16},
	}
	if len(stats.ByCategory) != len(wantCategories) {
		t.Fatalf("len(ByCategory) = %d, want %d: %v", len(stats.ByCategory), len(wantCategories), stats.ByCategory)
	}
	var sumTotal, sumDownloaded, sumArchive, sumExtracted, sumFiles int64
	for name, want := range wantCategories {
		got, ok := stats.ByCategory[name]
		if !ok {
			t.Errorf("missing category %q", name)
			continue
		}
		if got.Total != want.Total || got.Downloaded != want.Downloaded {
			t.Errorf("category %q counts = %+v, want total=%d downloaded=%d", name, got, want.Total, want.Downloaded)
		}
		sumTotal += int64(got.Total)
		sumDownloaded += int64(got.Downloaded)
		sumArchive += got.ArchiveBytes
		sumExtracted += got.ExtractedBytes
		sumFiles += got.Files
	}
	if sumTotal != int64(stats.Total) || sumDownloaded != int64(stats.Downloaded) {
		t.Errorf("category count sums = %d/%d, want %d/%d", sumTotal, sumDownloaded, stats.Total, stats.Downloaded)
	}
	if sumArchive != stats.ArchiveBytes || sumExtracted != stats.ExtractedBytes || sumFiles != stats.Files {
		t.Errorf("category byte/file sums = %d/%d/%d, want %d/%d/%d",
			sumArchive, sumExtracted, sumFiles, stats.ArchiveBytes, stats.ExtractedBytes, stats.Files)
	}

	wantOrder := []string{"c2-frameworks", "ddos-tools", "ecosystem-extras", "iot-botnets", "loaders-evasion", "vuln-pocs"}
	if got := Categories(); strings.Join(got, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("Categories() = %v, want %v", got, wantOrder)
	}
}
