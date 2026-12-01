package oracle

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

func TestBuildEvidenceBrief_DeterministicAndBlindReviewSafe(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sess := store.Session{SessionID: "s-4", TenantID: "demo", PlayerHash: "bob", TrustLevel: protocol.TrustSoftware, CreatedAt: now}
	score := &store.OracleScore{
		SessionID: "s-4", PlayerHash: "bob", MatchID: "m-1", Score: 0.89, Band: store.OracleBandReview,
		Signals: `[{"key":"aim_snap_rate","label":"Aim snaps","family":"aim","effect":2.8},{"key":"headshot_excess","label":"Headshot rate against rating","family":"aim","effect":-0.5}]`,
	}
	evidence := []store.Evidence{
		{ID: 42, SessionID: "s-4", PlayerHash: "bob", Source: store.SourceGameplay, Rule: "angle_snap", Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.82, ObservedAt: now},
	}
	tel := &store.Telemetry{SessionID: "s-4", CoverageLevel: "degraded"}
	verdict := &store.OracleVerdict{
		Status: store.OracleVerdictOK, Provider: "local", CheatType: "aim_assistance", Confidence: 88, Summary: "Secret AI conclusion.",
	}

	// Blind review mode: IncludeAnalyst=false must never expose the LLM opinion.
	brief := BuildEvidenceBrief(BriefInput{
		Session:        sess,
		Score:          score,
		Evidence:       evidence,
		Telemetry:      tel,
		Verdict:        verdict,
		IncludeAnalyst: false,
	})
	if brief.AnalystEnriched || brief.AnalystNote != "" {
		t.Fatalf("blind brief leaked analyst opinion: %+v", brief)
	}
	rawJSON, _ := json.Marshal(brief)
	js := string(rawJSON)
	for _, secret := range []string{"Secret AI conclusion", "aim_snap_rate", "headshot_excess", "2.8", "threshold"} {
		if strings.Contains(js, secret) {
			t.Errorf("brief leaked internal/hidden token %q:\n%s", secret, js)
		}
	}
	if len(brief.WhyFlagged) == 0 {
		t.Error("expected non-empty WhyFlagged")
	}
	// Verify caution notes cover single-session spike, low sample count, degraded coverage, statistical-only, and counter-signal.
	cautions := strings.Join(brief.CautionNotes, " | ")
	for _, want := range []string{"Single-session spike", "Low sample count", "Scanner coverage was degraded", "Behavioural and statistical signals only", "Counter-signals lowered"} {
		if !strings.Contains(cautions, want) {
			t.Errorf("caution notes missing %q; got: %s", want, cautions)
		}
	}

	// Enriched mode: IncludeAnalyst=true weaves the analyst opinion cleanly.
	enriched := BuildEvidenceBrief(BriefInput{
		Session:        sess,
		Score:          score,
		Evidence:       evidence,
		Telemetry:      tel,
		Verdict:        verdict,
		IncludeAnalyst: true,
	})
	if !enriched.AnalystEnriched || !strings.Contains(enriched.AnalystNote, "Secret AI conclusion.") {
		t.Errorf("enriched brief missing analyst note: %+v", enriched)
	}
}

func TestBuildEvidenceBrief_DegradedTrustWithoutCorroboration(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sess := store.Session{SessionID: "s-1", TenantID: "demo", PlayerHash: "clean-sw", TrustLevel: protocol.TrustSoftware, CreatedAt: now}
	score := &store.OracleScore{SessionID: "s-1", PlayerHash: "clean-sw", Score: 0.06, Band: store.OracleBandClear, Signals: `[]`}
	brief := BuildEvidenceBrief(BriefInput{Session: sess, Score: score})
	if brief.TriageTier != TriageLikelyClean || brief.RecommendedAction != NextClear {
		t.Errorf("clean software session got tier=%s action=%s", brief.TriageTier, brief.RecommendedAction)
	}
	cautions := strings.Join(brief.CautionNotes, " | ")
	if !strings.Contains(cautions, "Degraded or unattested trust level without behavioural or integrity corroboration") {
		t.Errorf("expected degraded-trust caution note, got: %s", cautions)
	}
}
