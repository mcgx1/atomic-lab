package botnet

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFamiliesCoverageAndMetadata(t *testing.T) {
	required := []string{
		// major IoT families
		"mirai", "gafgyt-bashlite", "qbot", "mozi", "hajime", "atomic-mirai",
		// C2 projects
		"toxnet", "byob", "arachnec2", "hydra", "axis-c2", "visionc2", "general-c2",
		// loader/evasion profiles
		"panix", "harmless", "rpack", "memfd-elf-loaders",
		// DDoS tool profiles
		"mhddos", "ufonet", "goldeneye", "slowloris",
		// category profiles
		"iot-botnets", "c2-frameworks", "loaders-evasion", "ddos-tools", "vuln-pocs", "ecosystem-extras",
	}
	families := Families()
	if len(families) != len(required) {
		t.Fatalf("len(Families()) = %d, want %d", len(families), len(required))
	}

	byID := make(map[string]FamilyProfile, len(families))
	for _, profile := range families {
		if _, dup := byID[profile.ID]; dup {
			t.Errorf("duplicate profile id %q", profile.ID)
		}
		byID[profile.ID] = profile
	}
	for _, id := range required {
		if _, ok := byID[id]; !ok {
			t.Errorf("missing required profile %q", id)
		}
	}

	categoryRoot := filepath.Join("..", "..")
	covered := make(map[string]bool)
	for _, profile := range families {
		if profile.ID == "" || profile.Name == "" || profile.Summary == "" || profile.Coverage == "" {
			t.Errorf("profile %q has empty identity/summary/coverage", profile.ID)
		}
		if profile.Group == "" {
			t.Errorf("profile %q has empty group", profile.ID)
		}
		if profile.Classification != ClassificationStatic {
			t.Errorf("profile %q classification=%q, want %q", profile.ID, profile.Classification, ClassificationStatic)
		}
		if profile.RuntimeVerified {
			t.Errorf("profile %q claims runtime verification; static profiles must not", profile.ID)
		}
		switch profile.Kind {
		case KindFamily, KindCategory, KindToolkit:
		default:
			t.Errorf("profile %q has unknown kind %q", profile.ID, profile.Kind)
		}
		if len(profile.Capabilities) == 0 {
			t.Errorf("profile %q has no capabilities", profile.ID)
		}
		if profile.Kind == KindCategory && len(profile.CatalogCategories) == 0 {
			t.Errorf("category profile %q has no catalog_categories", profile.ID)
		}
		for _, doc := range profile.SourceDocs {
			if _, err := os.Stat(filepath.Join(categoryRoot, filepath.FromSlash(doc))); err != nil {
				t.Errorf("profile %q source doc %q missing: %v", profile.ID, doc, err)
			}
		}

		seenRepo := make(map[string]bool, len(profile.Repos))
		for _, repo := range append(append([]string{}, profile.Repos...), profile.RelatedRepos...) {
			if seenRepo[repo] {
				t.Errorf("profile %q lists %q twice", profile.ID, repo)
			}
			seenRepo[repo] = true
			if _, ok := Get(repo); !ok {
				t.Errorf("profile %q references repo %q which is not in the catalog", profile.ID, repo)
			}
		}
		for _, repo := range profile.Repos {
			covered[repo] = true
		}
	}

	// Every catalog entry must be reachable through at least one profile's Repos.
	all := All()
	if len(covered) != len(all) {
		t.Errorf("profiles cover %d repos, catalog has %d", len(covered), len(all))
	}
	for _, entry := range all {
		if !covered[entry.Repo] {
			t.Errorf("catalog repo %q is not covered by any profile", entry.Repo)
		}
		if ids := FamilyIDsForRepo(entry.Repo); len(ids) == 0 {
			t.Errorf("catalog repo %q has no associated profile", entry.Repo)
		}
	}

	// Category profiles must exactly match their catalog category.
	for _, profile := range families {
		if profile.Kind != KindCategory {
			continue
		}
		if len(profile.CatalogCategories) != 1 {
			t.Errorf("category profile %q should name exactly one catalog category: %v", profile.ID, profile.CatalogCategories)
			continue
		}
		category := profile.CatalogCategories[0]
		listed := make(map[string]bool, len(profile.Repos))
		for _, repo := range profile.Repos {
			listed[repo] = true
			if entry, ok := Get(repo); ok && entry.Category != category {
				t.Errorf("category profile %q lists %q from category %q", profile.ID, repo, entry.Category)
			}
		}
		for _, entry := range all {
			if entry.Category == category && !listed[entry.Repo] {
				t.Errorf("category profile %q misses %q", profile.ID, entry.Repo)
			}
		}
		switch profile.ID {
		case "iot-botnets":
			if len(profile.Repos) != 21 {
				t.Errorf("iot-botnets profile has %d repos, want 21", len(profile.Repos))
			}
		case "c2-frameworks":
			if len(profile.Repos) != 28 {
				t.Errorf("c2-frameworks profile has %d repos, want 28", len(profile.Repos))
			}
		case "loaders-evasion":
			if len(profile.Repos) != 21 {
				t.Errorf("loaders-evasion profile has %d repos, want 21", len(profile.Repos))
			}
		case "ddos-tools":
			if len(profile.Repos) != 24 {
				t.Errorf("ddos-tools profile has %d repos, want 24", len(profile.Repos))
			}
		case "vuln-pocs":
			if len(profile.Repos) != 12 {
				t.Errorf("vuln-pocs profile has %d repos, want 12", len(profile.Repos))
			}
		case "ecosystem-extras":
			if len(profile.Repos) != 16 {
				t.Errorf("ecosystem-extras profile has %d repos, want 16", len(profile.Repos))
			}
		}
	}
}

func TestFamilyLookup(t *testing.T) {
	cases := map[string]string{
		"mirai":                    "mirai",
		"Mirai":                    "mirai",
		"Mirai botnet":             "mirai",
		"gafgyt":                   "gafgyt-bashlite",
		"Bashlite":                 "gafgyt-bashlite",
		"Gafgyt/Bashlite":          "gafgyt-bashlite",
		"QBot":                     "qbot",
		"mozi":                     "mozi",
		"Hajime":                   "hajime",
		"Atomic-Mirai":             "atomic-mirai",
		"Condi-Mirai":              "atomic-mirai",
		"Atomic-Mirai/Condi-Mirai": "atomic-mirai",
		"ToxNetV2":                 "toxnet",
		"ToxNet/ToxNetV2":          "toxnet",
		"toxnet":                   "toxnet",
		"BYOB":                     "byob",
		"ArachneC2":                "arachnec2",
		"Hydra":                    "hydra",
		"AXIS-C2":                  "axis-c2",
		"VisionC2":                 "visionc2",
		"PANIX":                    "panix",
		"hARMless":                 "harmless",
		"rPack":                    "rpack",
		"memfd":                    "memfd-elf-loaders",
		"MHDDoS":                   "mhddos",
		"UFONet":                   "ufonet",
		"GoldenEye":                "goldeneye",
		"slowloris":                "slowloris",
		"recent-campaign-poc":      "vuln-pocs",
		"recent-campaigns":         "vuln-pocs",
		"iot-botnets":              "iot-botnets",
		"c2-frameworks":            "c2-frameworks",
		"C2":                       "c2-frameworks",
		"loaders-evasion":          "loaders-evasion",
		"ddos-tools":               "ddos-tools",
		"ecosystem-extras":         "ecosystem-extras",
		"  TOXNET  ":               "toxnet",
	}
	for input, wantID := range cases {
		profile, ok := Family(input)
		if !ok {
			t.Errorf("Family(%q) not found", input)
			continue
		}
		if profile.ID != wantID {
			t.Errorf("Family(%q) = %q, want %q", input, profile.ID, wantID)
		}
	}
	for _, input := range []string{"", "no-such-family", "Mirai2"} {
		if profile, ok := Family(input); ok {
			t.Errorf("Family(%q) unexpectedly found %q", input, profile.ID)
		}
	}
}

func TestFamiliesForAndCopySafety(t *testing.T) {
	byob := FamiliesFor("malwaredllc/byob")
	if len(byob) < 2 || byob[0].ID != "byob" {
		t.Fatalf("FamiliesFor(malwaredllc/byob) = %v", profileIDs(byob))
	}
	hasCategory := false
	for _, profile := range byob {
		if profile.ID == "c2-frameworks" {
			hasCategory = true
		}
	}
	if !hasCategory || len(FamiliesFor("MALWAREDLLC/BYOB")) != len(byob) {
		t.Errorf("FamiliesFor(byob) should include its category and be case-insensitive: %v", profileIDs(byob))
	}

	toxRelated := FamiliesFor("TokTok/c-toxcore")
	if len(toxRelated) == 0 || toxRelated[0].ID != "toxnet" {
		t.Errorf("FamiliesFor(TokTok/c-toxcore) should include toxnet as a related profile: %v", profileIDs(toxRelated))
	}

	if got := FamiliesFor("no/such-repo"); got == nil || len(got) != 0 {
		t.Errorf("FamiliesFor(unknown) = %#v, want non-nil empty slice", got)
	}
	if ids := FamilyIDsForRepo("malwaredllc/byob"); len(ids) < 2 || ids[0] != "byob" {
		t.Errorf("FamilyIDsForRepo(byob) = %v", ids)
	}

	// Mutating returned values must not corrupt the package-level data.
	families := Families()
	originalRepo := families[0].Repos[0]
	originalAlias := families[0].Aliases[0]
	families[0].Repos[0] = "mutated/repo"
	families[0].Aliases[0] = "mutated"
	families[0].RuntimeVerified = true
	if _, ok := Get("mutated/repo"); ok {
		t.Fatal("test setup error: mutated/repo exists in the catalog")
	}
	again := Families()
	if again[0].Repos[0] != originalRepo || again[0].Aliases[0] != originalAlias || again[0].RuntimeVerified {
		t.Errorf("Families() shares nested slices with callers: %+v", again[0])
	}
	looked, _ := Family("mirai")
	if looked.Repos[0] != originalRepo || looked.Aliases[0] != originalAlias {
		t.Errorf("Family() shares nested slices with callers: %+v", looked)
	}
	looked.Repos[0] = "mutated/again"
	looked2, _ := Family("mirai")
	if looked2.Repos[0] != originalRepo {
		t.Errorf("Family() second lookup saw caller mutation: %q", looked2.Repos[0])
	}
}

func TestHajimeIsReferenceOnly(t *testing.T) {
	hajime, ok := Family("hajime")
	if !ok {
		t.Fatal("Family(hajime) not found")
	}
	if len(hajime.Repos) != 0 {
		t.Errorf("hajime should have no direct catalog source repos, got %v", hajime.Repos)
	}
	if len(hajime.RelatedRepos) != 0 {
		t.Errorf("hajime should have no related repos in this catalog, got %v", hajime.RelatedRepos)
	}
	if hajime.Classification != ClassificationStatic || hajime.RuntimeVerified {
		t.Errorf("hajime must be static-only: %+v", hajime)
	}
}

func profileIDs(profiles []FamilyProfile) []string {
	ids := make([]string, len(profiles))
	for i, profile := range profiles {
		ids[i] = profile.ID
	}
	return ids
}
