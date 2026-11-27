package store

import (
	"context"
	"testing"
	"time"
)

// A row of the trial class adds nothing to a player's risk even when it is written with a
// severity (the pipeline writes such rows as info; this is the store's own guard), and
// the class filter lists the flag-only rows on their own.
func TestTrialRowsAddNoRisk(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000).UTC()
	for name, st := range backends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := st.UpsertDevice(ctx, &Device{DeviceID: "dev-a", TenantID: "t1", PublicKey: []byte{1}, FirstSeen: now, LastSeen: now}); err != nil {
				t.Fatal(err)
			}
			if err := st.PutSession(ctx, &Session{SessionID: "s1", TenantID: "t1", PlayerHash: "max", DeviceID: "dev-a", State: SessionActive, CreatedAt: now, LastHeartbeat: now}); err != nil {
				t.Fatal(err)
			}
			row := func(rule, class string, sev int) Evidence {
				return Evidence{TenantID: "t1", PlayerHash: "max", SessionID: "s1", Source: SourceClient, Rule: rule, Severity: sev, Score: 1, Summary: rule,
					Class: class, Fingerprint: rule, Dedup: rule, ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
			}
			if err := st.AddEvidence(ctx, []Evidence{row("foreign_module", ClassTrial, 4), row("angle_snap", ClassTrial, 0)}); err != nil {
				t.Fatal(err)
			}
			players, err := st.ListPlayers(ctx, "t1", PlayerFilter{Now: now})
			if err != nil || len(players) != 1 || players[0].Risk != 0 {
				t.Fatalf("players: %+v %v", players, err)
			}
			if flagged, _ := st.ListPlayers(ctx, "t1", PlayerFilter{Now: now, FlaggedOnly: true}); len(flagged) != 0 {
				t.Fatalf("flagged on trial rows alone: %+v", flagged)
			}
			if o, err := st.Overview(ctx, "t1", now.Add(-time.Hour), now, now); err != nil || o.FlaggedPlayers != 0 {
				t.Fatalf("overview: %+v %v", o, err)
			}
			if err := st.AddEvidence(ctx, []Evidence{row("code_patch", "integrity", 3)}); err != nil {
				t.Fatal(err)
			}
			trial, err := st.ListEvidence(ctx, "t1", EvidenceFilter{Class: ClassTrial})
			if err != nil || len(trial) != 2 {
				t.Fatalf("flag-only rows: %+v %v", trial, err)
			}
			all, _ := st.ListEvidence(ctx, "t1", EvidenceFilter{})
			if len(all) != 3 {
				t.Fatalf("all rows: %+v", all)
			}
			players, _ = st.ListPlayers(ctx, "t1", PlayerFilter{Now: now})
			if len(players) != 1 || players[0].Risk != RiskWeight[3] {
				t.Fatalf("risk with one counting row: %+v", players)
			}
		})
	}
}
