package campaign

import (
	"encoding/json"
	"reflect"
	"testing"
)

func ids(agents []Agent) []string {
	out := make([]string, len(agents))
	for i, a := range agents {
		out[i] = a.AgentID
	}
	return out
}

func TestSelectAgentsFiltersAndOrdering(t *testing.T) {
	agents := []Agent{
		{AgentID: "lab-a2", Arch: "amd64", Online: true, Labels: json.RawMessage(`{"env":"lab","team":"red"}`)},
		{AgentID: "lab-a1", Arch: "amd64", Online: true, Labels: json.RawMessage(`"{\"env\":\"lab\",\"team\":\"blue\"}"`)},
		{AgentID: "lab-b1", Arch: "arm64", Online: true, Labels: json.RawMessage(`{"env":"prod"}`)},
		{AgentID: "edge-1", Arch: "amd64", Online: true, Tags: json.RawMessage(`["gpu","edge"]`)},
		{AgentID: "lab-a3", Arch: "amd64", Online: false, Labels: json.RawMessage(`{"env":"lab"}`)},
	}
	tagsLab, err := ParseTagFilters([]string{"env=lab"})
	if err != nil {
		t.Fatal(err)
	}
	tagsGPU, err := ParseTagFilters([]string{"gpu"})
	if err != nil {
		t.Fatal(err)
	}
	tagsRed, err := ParseTagFilters([]string{"env=lab", "team=red"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		f    AgentFilter
		want []string
	}{
		{name: "all online sorted", f: AgentFilter{}, want: []string{"edge-1", "lab-a1", "lab-a2", "lab-b1"}},
		{name: "prefix", f: AgentFilter{Prefixes: []string{"lab-a"}}, want: []string{"lab-a1", "lab-a2"}},
		{name: "arch", f: AgentFilter{Arches: []string{"arm64"}}, want: []string{"lab-b1"}},
		{name: "label value", f: AgentFilter{Tags: tagsLab}, want: []string{"lab-a1", "lab-a2"}},
		{name: "tag array bare", f: AgentFilter{Tags: tagsGPU}, want: []string{"edge-1"}},
		{name: "multiple labels AND", f: AgentFilter{Tags: tagsRed}, want: []string{"lab-a2"}},
		{name: "prefix and arch", f: AgentFilter{Prefixes: []string{"lab-a"}, Arches: []string{"amd64"}}, want: []string{"lab-a1", "lab-a2"}},
		{name: "exact ids", f: AgentFilter{AgentIDs: []string{"lab-b1", "lab-a1"}}, want: []string{"lab-a1", "lab-b1"}},
		{name: "max after sort", f: AgentFilter{Max: 2}, want: []string{"edge-1", "lab-a1"}},
		{name: "no match", f: AgentFilter{Arches: []string{"riscv64"}}, want: []string{}},
		{name: "offline excluded", f: AgentFilter{AgentIDs: []string{"lab-a3"}}, want: []string{}},
		{name: "tag missing", f: AgentFilter{Tags: []TagRequirement{{Key: "team", Value: "red", HasValue: true}}}, want: []string{"lab-a2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SelectAgents(agents, tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ids(got), tc.want) {
				t.Fatalf("selected=%v, want %v", ids(got), tc.want)
			}
		})
	}
}

func TestSelectAgentsRejectsBadFiltersAndDeduplicates(t *testing.T) {
	if _, err := SelectAgents(nil, AgentFilter{Max: -1}); err == nil {
		t.Fatal("negative Max accepted")
	}
	if _, err := SelectAgents(nil, AgentFilter{Prefixes: []string{""}}); err == nil {
		t.Fatal("empty prefix accepted")
	}
	if _, err := ParseTagFilters([]string{"=value"}); err == nil {
		t.Fatal("empty tag key accepted")
	}
	if _, err := ParseTagFilters([]string{" "}); err == nil {
		t.Fatal("blank tag accepted")
	}
	agents := []Agent{
		{AgentID: "dup", Arch: "amd64", Online: true},
		{AgentID: "dup", Arch: "amd64", Online: true},
	}
	got, err := SelectAgents(agents, AgentFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].AgentID != "dup" {
		t.Fatalf("dedupe result=%v", ids(got))
	}
}
