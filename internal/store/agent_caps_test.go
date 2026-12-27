package store

import (
	"context"
	"testing"
)

func TestAgentCapabilitiesPersistAndRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.UpsertAgent(ctx, Agent{AgentID: "cap-a", Arch: "amd64", OS: "linux", AgentVersion: "1", State: "online", Caps: []string{"noop", "ping", "task_lease_v1"}}); err != nil {
		t.Fatal(err)
	}
	ag, err := s.GetAgent(ctx, "cap-a")
	if err != nil || len(ag.Caps) != 3 || ag.Caps[2] != "task_lease_v1" {
		t.Fatalf("caps round trip: %+v err=%v", ag, err)
	}
	// A legacy refresh with no caps must not erase previously known capabilities.
	if err := s.UpsertAgent(ctx, Agent{AgentID: "cap-a", Arch: "amd64", OS: "linux", AgentVersion: "1", State: "online"}); err != nil {
		t.Fatal(err)
	}
	ag, _ = s.GetAgent(ctx, "cap-a")
	if len(ag.Caps) != 3 || ag.Caps[0] != "noop" {
		t.Fatalf("legacy upsert erased caps: %+v", ag)
	}
	// Explicitly advertising a new set replaces the old one.
	if err := s.UpsertAgent(ctx, Agent{AgentID: "cap-a", Arch: "amd64", OS: "linux", AgentVersion: "2", State: "online", Caps: []string{"noop", "telemetry"}}); err != nil {
		t.Fatal(err)
	}
	ag, _ = s.GetAgent(ctx, "cap-a")
	if len(ag.Caps) != 2 || ag.Caps[1] != "telemetry" {
		t.Fatalf("caps not replaced: %+v", ag)
	}
}
