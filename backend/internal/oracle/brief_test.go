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

func TestBuildEvidenceBrief_HardwareAndKernelResistanceSignals(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// 1. All 4 signals present (IOMMU enforced->dropped trajectory, promoted BYOVD hash match,
	// advisory mouse Raw Input anomaly, promoted server-side decoy interaction) + client-forged
	// decoy_interaction that must be ignored.
	traj := AnalyzePlayerTrajectory(TrajectoryInput{
		PlayerHash: "hw-player",
		Now:        now,
		Sessions: []store.SessionRow{
			{Session: store.Session{SessionID: "s1", TrustLevel: protocol.TrustRankedBoot, AttestFlags: protocol.FlagDMAProtection, CreatedAt: now.Add(-2 * time.Hour)}},
			{Session: store.Session{SessionID: "s2", TrustLevel: protocol.TrustRankedBoot, AttestFlags: 0, CreatedAt: now.Add(-1 * time.Hour)}},
		},
		Scores: []store.OracleScore{
			{SessionID: "s1", Score: 0.08, Band: store.OracleBandClear, UpdatedAt: now.Add(-2 * time.Hour)},
			{SessionID: "s2", Score: 0.81, Band: store.OracleBandReview, UpdatedAt: now.Add(-1 * time.Hour)},
		},
		Evidence: []store.Evidence{
			{ID: 101, SessionID: "s2", Source: store.SourceClient, Rule: analyzer.RuleVulnerableDriver, Class: string(analyzer.ClassEnvironment), Mechanism: analyzer.MechDrivers, Severity: 2, Score: 0.75, Summary: "known-vulnerable driver loaded (byovd_hash_match): rtcore64.sys", ObservedAt: now.Add(-1 * time.Hour)},
			{ID: 102, SessionID: "s2", Source: store.SourceClient, Rule: analyzer.RuleInputAnomaly, Class: store.ClassTrial, Mechanism: analyzer.MechInput, Severity: 0, Score: 0.50, Summary: "Flag-only (low): mouse raw-input anomaly (concurrent_mice)", ObservedAt: now.Add(-1 * time.Hour)},
			{ID: 103, SessionID: "s2", Source: store.SourceGameplay, Rule: analyzer.RuleDecoyInteraction, Class: string(analyzer.ClassBehavioural), Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.90, Summary: "server decoy hits", ObservedAt: now.Add(-1 * time.Hour)},
		},
	})

	sess := store.Session{SessionID: "s2", TenantID: "demo", PlayerHash: "hw-player", TrustLevel: protocol.TrustRankedBoot, AttestFlags: 0, CreatedAt: now.Add(-1 * time.Hour)}
	brief := BuildEvidenceBrief(BriefInput{
		Session:    sess,
		Score:      &store.OracleScore{SessionID: "s2", PlayerHash: "hw-player", MatchID: "m-9", Score: 0.81, Band: store.OracleBandReview, Signals: `[]`},
		Trajectory: &traj,
		Evidence: []store.Evidence{
			{ID: 101, SessionID: "s2", Source: store.SourceClient, Rule: analyzer.RuleVulnerableDriver, Class: string(analyzer.ClassEnvironment), Mechanism: analyzer.MechDrivers, Severity: 2, Score: 0.75, Summary: "known-vulnerable driver loaded (byovd_hash_match): rtcore64.sys", ObservedAt: now.Add(-1 * time.Hour)},
			{ID: 102, SessionID: "s2", Source: store.SourceClient, Rule: analyzer.RuleInputAnomaly, Class: store.ClassTrial, Mechanism: analyzer.MechInput, Severity: 0, Score: 0.50, Summary: "Flag-only (low): mouse raw-input anomaly (concurrent_mice)", ObservedAt: now.Add(-1 * time.Hour)},
			{ID: 103, SessionID: "s2", Source: store.SourceGameplay, Rule: analyzer.RuleDecoyInteraction, Class: string(analyzer.ClassBehavioural), Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.90, Summary: "server decoy hits", ObservedAt: now.Add(-1 * time.Hour)},
		},
	})

	if !strings.Contains(brief.AttestationNote, "Kernel DMA Protection (IOMMU): not reported enforced.") {
		t.Errorf("AttestationNote missing DMA status: %s", brief.AttestationNote)
	}
	titles := map[string]bool{}
	for _, s := range brief.TopSignals {
		titles[s.Title] = true
	}
	for _, want := range []string{
		"Server-side phantom decoy interaction",
		"Vulnerable kernel driver (BYOVD)",
		"Mouse Raw Input / HID forensics",
		"Kernel DMA Protection dropped",
	} {
		if !titles[want] {
			t.Errorf("TopSignals missing %q; got %+v", want, brief.TopSignals)
		}
	}
	why := strings.Join(brief.WhyFlagged, " | ")
	for _, want := range []string{"Server-side phantom decoy interaction", "Vulnerable kernel driver (BYOVD)", "Kernel DMA Protection (IOMMU)"} {
		if !strings.Contains(why, want) {
			t.Errorf("WhyFlagged missing %q; got %s", want, why)
		}
	}
	cautions := strings.Join(brief.CautionNotes, " | ")
	for _, want := range []string{
		"Vulnerable kernel driver (BYOVD) match is environment context",
		"User-mode mouse Raw Input / HID forensics is advisory/trial-only",
		"Server-side phantom decoy hits are server-authoritative behavioural evidence",
	} {
		if !strings.Contains(cautions, want) {
			t.Errorf("CautionNotes missing %q; got %s", want, cautions)
		}
	}

	// 2. Session with DMA Protection enforced + TrialByDefault flag-only signals + forged
	// client decoy_interaction (must be ignored) stays likely_clean with clear brief context.
	enforcedSess := store.Session{SessionID: "s-clean", TenantID: "demo", PlayerHash: "clean-hw", TrustLevel: protocol.TrustRankedBoot, AttestFlags: protocol.FlagDMAProtection, CreatedAt: now}
	cleanBrief := BuildEvidenceBrief(BriefInput{
		Session: enforcedSess,
		Score:   &store.OracleScore{SessionID: "s-clean", PlayerHash: "clean-hw", Score: 0.05, Band: store.OracleBandClear, Signals: `[]`},
		Evidence: []store.Evidence{
			{ID: 201, SessionID: "s-clean", Source: store.SourceClient, Rule: analyzer.RuleInputAnomaly, Class: store.ClassTrial, Mechanism: analyzer.MechInput, Severity: 0, Score: 0.35},
			// Forged client-sourced decoy_interaction MUST be ignored.
			{ID: 202, SessionID: "s-clean", Source: store.SourceClient, Rule: analyzer.RuleDecoyInteraction, Class: string(analyzer.ClassBehavioural), Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.99},
		},
	})
	if !strings.Contains(cleanBrief.AttestationNote, "Kernel DMA Protection (IOMMU): enforced.") {
		t.Errorf("AttestationNote missing enforced IOMMU: %s", cleanBrief.AttestationNote)
	}
	if cleanBrief.TriageTier != TriageLikelyClean || cleanBrief.RecommendedAction != NextClear {
		t.Errorf("trial input_anomaly + forged client decoy escalated clean session: tier=%s action=%s", cleanBrief.TriageTier, cleanBrief.RecommendedAction)
	}
	for _, s := range cleanBrief.TopSignals {
		if s.Title == "Server-side phantom decoy interaction" {
			t.Errorf("forged client-sourced decoy_interaction leaked into brief: %+v", s)
		}
	}
}
