package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

func TestTrialRulesFlag(t *testing.T) {
	got, err := trialRules(" angle_snap, renderer_replaced ,", "")
	if err != nil || !got["angle_snap"] || !got["renderer_replaced"] || len(got) != 2+len(analyzer.TrialByDefault) {
		t.Fatalf("trial rules: %v %v", got, err)
	}
	if got, err := trialRules("", ""); err != nil || len(got) != len(analyzer.TrialByDefault) {
		t.Fatalf("no flags: %v %v", got, err)
	}
	// A name nothing would honour is refused, so a typing error does not leave a rule counting.
	for _, bad := range []string{"angle_snapp", "economy_no_source", "oracle_score", "driver_unsigned"} {
		if _, err := trialRules(bad, ""); err == nil {
			t.Errorf("-trial-rules %s was accepted", bad)
		}
	}
	if _, err := trialRules("", "angle_snap"); err == nil {
		t.Error("-promote-rules took a rule that does not start on trial")
	}
}

func TestTrialReport(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	now := time.Now()
	row := func(player, rule string, sev analyzer.Severity, trial bool, at time.Time) store.Evidence {
		e := store.Evidence{TenantID: "t1", PlayerHash: player, MatchID: "m-" + player, Source: store.SourceGameplay, Rule: rule,
			Severity: int(sev), Score: 1, Summary: rule, ObservedAt: at}
		provenance.Stamp(&e, analyzer.TierSuspicious, store.ObserverGameServer, provenance.NoSession, e.MatchID, "")
		if trial {
			provenance.Trial(&e, "the rule is on trial")
		}
		return e
	}
	if err := st.AddEvidence(ctx, []store.Evidence{
		row("ann", "angle_snap", analyzer.SeverityLow, true, now),
		row("ann", "headshot_rate", analyzer.SeverityMedium, false, now), // flagged by a rule that counts
		row("bob", "angle_snap", analyzer.SeverityLow, true, now),
		row("bob", "angle_snap", analyzer.SeverityLow, true, now),
		row("cat", "decoy_reaction", analyzer.SeverityHigh, true, now),
		row("old", "angle_snap", analyzer.SeverityLow, true, now.Add(-60*24*time.Hour)),
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := trialReport(ctx, st, "t1", now.Add(-30*24*time.Hour))
	if err != nil || len(rows) != 2 {
		t.Fatalf("report: %+v %v", rows, err)
	}
	snap, decoy := rows[0], rows[1]
	if snap.Rule != "angle_snap" || snap.Rows != 3 || snap.Players != 2 || snap.Flagged != 1 || snap.WouldBe["low"] != 3 {
		t.Errorf("angle_snap: %+v", snap)
	}
	if decoy.Rule != "decoy_reaction" || decoy.Rows != 1 || decoy.Players != 1 || decoy.Flagged != 0 || decoy.WouldBe["high"] != 1 {
		t.Errorf("decoy_reaction: %+v", decoy)
	}
	var out bytes.Buffer
	writeTrialReport(&out, rows, 30)
	if s := out.String(); !strings.Contains(s, "angle_snap") || !strings.Contains(s, "1 of 2") {
		t.Errorf("report text:\n%s", s)
	}
	if other, _ := trialReport(ctx, st, "t2", now.Add(-time.Hour)); len(other) != 0 {
		t.Errorf("another tenant's report: %+v", other)
	}
}
