package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

func TestBuildInsightsPayload(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	for i, sc := range []float64{0.05, 0.06, 0.91} {
		sid := "t-" + string(rune('1'+i))
		tl := uint32(protocol.TrustRankedBoot)
		band := store.OracleBandClear
		if sc > 0.5 {
			tl = protocol.TrustSoftware
			band = store.OracleBandReview
		}
		_ = st.PutSession(ctx, &store.Session{SessionID: sid, TenantID: "demo", PlayerHash: "toggler", TrustLevel: tl, CreatedAt: now.Add(time.Duration(i-3) * time.Hour)})
		_ = st.PutOracleScore(ctx, &store.OracleScore{TenantID: "demo", SessionID: sid, PlayerHash: "toggler", Score: sc, Band: band, UpdatedAt: now.Add(time.Duration(i-3) * time.Hour)})
	}
	_ = st.AddEvidence(ctx, []store.Evidence{
		{TenantID: "demo", PlayerHash: "toggler", SessionID: "t-3", Source: store.SourceGameplay, Rule: "angle_snap", Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.85, ObservedAt: now},
	})
	_ = st.SetSessionLabel(ctx, &store.SessionLabel{TenantID: "demo", SessionID: "t-3", PlayerHash: "toggler", Label: store.LabelConfirmedCheat, CheatType: "aim_assistance", Reviewer: "ada", LabelledAt: now}, store.LabelSet, "")

	p, err := buildInsightsPayload(ctx, st, "demo", now, 7, 28, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.PriorityQueue) != 1 || p.PriorityQueue[0].PlayerHash != "toggler" {
		t.Fatalf("priority queue = %+v, want [toggler]", p.PriorityQueue)
	}
	if len(p.ToggleWatchlist) != 1 || !p.ToggleWatchlist[0].ToggleDetected {
		t.Fatalf("toggle watchlist = %+v, want [toggler]", p.ToggleWatchlist)
	}
	if len(p.Insights.Leaderboard) != 1 || p.Insights.Leaderboard[0].Precision != 1.0 {
		t.Fatalf("leaderboard = %+v, want 100%% precision", p.Insights.Leaderboard)
	}

	var buf bytes.Buffer
	writeInsightsReport(&buf, p)
	out := buf.String()
	for _, want := range []string{"Priority Triage Queue", "Toggle & Escalation Watchlist", "toggler", "Toggle spike", "Gameplay analysis"} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
}
