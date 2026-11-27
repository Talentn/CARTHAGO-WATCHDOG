package bans

import (
	"context"
	"testing"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

// Strong evidence from two independent mechanisms, under a policy that bans on one. When
// the rows are flag-only they are not read: nothing is banned or proposed. A flag-only row
// that is tampered with to claim its rule's tier and class again still counts for nothing
// less than the real thing would, and one that keeps the trial class counts for nothing.
func TestFlagOnlyEvidenceIsNotReadByTheBanPolicy(t *testing.T) {
	ctx := context.Background()
	s, st, _, _ := withPolicy(t, ModeEnforce, analyzer.TierStrong)
	var evs []store.Evidence
	for _, rule := range []string{"foreign_module", "code_changed", analyzer.RuleKnownCheat} {
		e := store.Evidence{TenantID: sess.TenantID, PlayerHash: sess.PlayerHash, SessionID: sess.SessionID, Source: store.SourceClient, Rule: rule,
			Severity: int(analyzer.SeverityCritical), Score: 1, Integrity: true, Summary: rule, ObservedAt: s.Now()}
		provenance.Stamp(&e, analyzer.TierOf(rule), store.ObserverClient, 1, rule, rule)
		provenance.Trial(&e, "the rule is on trial")
		evs = append(evs, e)
	}
	// A row whose stored tier says strong and whose class is still the trial's.
	forged := evs[0]
	forged.Tier, forged.Dedup, forged.Fingerprint = int(analyzer.TierStrong), "forged", "forged"
	evs = append(evs, forged)
	if err := st.AddEvidence(ctx, evs); err != nil {
		t.Fatal(err)
	}
	out, err := s.Consider(ctx, sess)
	if err != nil || out.Ban != nil || out.Proposal != nil || out.Decision.Action != ActionNone || s.Would(sess) {
		t.Fatalf("flag-only evidence reached the policy: %+v %v", out, err)
	}
	if a := Assess(signalsOf(evs), s.Now()); len(a.Counted) != 0 {
		t.Fatalf("flag-only evidence was counted: %+v", a)
	}
	if bans, _ := st.ListBans(ctx, sess.TenantID, 0); len(bans) != 0 {
		t.Fatalf("bans: %+v", bans)
	}
}

func signalsOf(evs []store.Evidence) []Signal {
	out := make([]Signal, len(evs))
	for i := range evs {
		out[i] = SignalOf(&evs[i])
	}
	return out
}
