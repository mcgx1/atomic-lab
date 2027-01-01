package propagatorrpc

import (
	"context"
	"strings"
	"testing"

	"atomic-lab/internal/store"
)

func TestJobFromStoreCarriesCredentialProfile(t *testing.T) {
	// Preferred source: the propagation_jobs.credential_profile column.
	job, err := jobFromStore(&store.PropagationJob{
		ID: "profile-column", Mode: "credential", CredentialProfile: "iot-lab",
		SpecJSON: `{"protocol":"ssh","credential_profile":"spec-fallback"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.CredentialProfile != "iot-lab" {
		t.Fatalf("column profile=%q, want iot-lab", job.CredentialProfile)
	}

	// Compatibility: older/manual specs may only carry the selector in JSON.
	job, err = jobFromStore(&store.PropagationJob{
		ID: "profile-spec", Mode: "credential",
		SpecJSON: `{"protocol":"ssh","credential_profile":"spec-fallback"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.CredentialProfile != "spec-fallback" {
		t.Fatalf("spec profile=%q, want spec-fallback", job.CredentialProfile)
	}
}

func TestMTLSLeaseCarriesProfileAndReportLinksOnlyVerifiedOnlineAgent(t *testing.T) {
	_, st, addr, pki, _ := setupRPC(t)
	ctx := context.Background()
	if _, err := st.CreatePropagationJob(ctx, store.PropagationJob{
		ID: "job-reliable-1", Name: "reliability", Mode: "credential",
		CIDRs: `["127.0.0.0/8"]`, Ports: `[22,23]`, CredentialProfile: "iot-lab",
		Concurrency: 2, CreatedBy: "test", SpecJSON: `{"protocol":"ssh"}`,
	}); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient("https://"+addr, pki.clientCert, pki.clientKey, pki.caCert, "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	job, err := client.Lease(ctx)
	if err != nil || job == nil {
		t.Fatalf("lease: job=%+v err=%v", job, err)
	}
	if job.CredentialProfile != "iot-lab" {
		t.Fatalf("leased job credential_profile=%q, want iot-lab", job.CredentialProfile)
	}
	resp, err := client.Report(ctx, job.ID, ReportRequest{
		WorkerID: "worker-1", LeaseID: job.LeaseID, Final: true,
		Stats: map[string]int{"online": 1, "delivered_no_callback": 1, "delivered": 0},
		Results: []TargetResult{
			{
				Address: "127.0.0.1", Port: 22, Protocol: "ssh", Status: "online", CredentialID: "c1",
				RemotePath: "/tmp/.lab-agent", AgentID: "fresh-agent", VerifiedAt: 1700000000, Verification: "c2_agent_poll_new_ip",
			},
			{
				Address: "127.0.0.2", Port: 22, Protocol: "ssh", Status: "delivered_no_callback", CredentialID: "c2",
				RemotePath: "/tmp/.lab-agent2", AgentID: "must-not-link", VerifiedAt: 1700000001, Verification: "bogus",
			},
		},
	})
	if err != nil || !resp.OK || resp.AssetsUpdated != 2 {
		t.Fatalf("report: resp=%+v err=%v", resp, err)
	}
	onlineAsset, err := st.GetAsset(ctx, "127.0.0.1", 22)
	if err != nil {
		t.Fatal(err)
	}
	if onlineAsset.Status != "online" || onlineAsset.AgentID != "fresh-agent" {
		t.Fatalf("verified online asset wrong: %+v", onlineAsset)
	}
	for _, want := range []string{`"agent_id":"fresh-agent"`, `"verification":"c2_agent_poll_new_ip"`, `"verified_at":1700000000`} {
		if !strings.Contains(onlineAsset.Fingerprint, want) {
			t.Fatalf("online fingerprint missing %s: %s", want, onlineAsset.Fingerprint)
		}
	}
	unconfirmed, err := st.GetAsset(ctx, "127.0.0.2", 22)
	if err != nil {
		t.Fatal(err)
	}
	if unconfirmed.Status != "delivered_no_callback" || unconfirmed.AgentID != "" {
		t.Fatalf("unconfirmed asset must not be linked to an agent: %+v", unconfirmed)
	}
	if strings.Contains(unconfirmed.Fingerprint, "must-not-link") || strings.Contains(unconfirmed.Fingerprint, `"agent_id"`) {
		t.Fatalf("unconfirmed fingerprint leaked unverified agent evidence: %s", unconfirmed.Fingerprint)
	}
}
