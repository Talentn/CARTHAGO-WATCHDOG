package oracle

import (
	"context"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

func TestAnalyzePlayerTrajectory_ToggleCheater(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	in := TrajectoryInput{
		PlayerHash: "toggler-1",
		Now:        now,
		Sessions: []store.SessionRow{
			{Session: store.Session{SessionID: "s1", PlayerHash: "toggler-1", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now.Add(-4 * time.Hour)}},
			{Session: store.Session{SessionID: "s2", PlayerHash: "toggler-1", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now.Add(-3 * time.Hour)}},
			{Session: store.Session{SessionID: "s3", PlayerHash: "toggler-1", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now.Add(-2 * time.Hour)}},
			{Session: store.Session{SessionID: "s4", PlayerHash: "toggler-1", TrustLevel: protocol.TrustSoftware, CreatedAt: now.Add(-1 * time.Hour)}},
		},
		Scores: []store.OracleScore{
			{SessionID: "s1", PlayerHash: "toggler-1", Score: 0.05, Band: store.OracleBandClear, UpdatedAt: now.Add(-4 * time.Hour)},
			{SessionID: "s2", PlayerHash: "toggler-1", Score: 0.08, Band: store.OracleBandClear, UpdatedAt: now.Add(-3 * time.Hour)},
			{SessionID: "s3", PlayerHash: "toggler-1", Score: 0.06, Band: store.OracleBandClear, UpdatedAt: now.Add(-2 * time.Hour)},
			{SessionID: "s4", PlayerHash: "toggler-1", Score: 0.91, Band: store.OracleBandReview, UpdatedAt: now.Add(-1 * time.Hour)},
		},
		Evidence: []store.Evidence{
			{ID: 1, SessionID: "s4", PlayerHash: "toggler-1", Source: store.SourceGameplay, Rule: "angle_snap", Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.85, ObservedAt: now.Add(-1 * time.Hour)},
			{ID: 2, SessionID: "s4", PlayerHash: "toggler-1", Source: store.SourceClient, Rule: "injected_input", Mechanism: analyzer.MechInput, Severity: 2, Score: 0.70, ObservedAt: now.Add(-1 * time.Hour)},
		},
	}

	tr := AnalyzePlayerTrajectory(in)
	if !tr.ToggleDetected {
		t.Fatalf("expected ToggleDetected=true, got %+v", tr)
	}
	if tr.Pattern != PatternToggle {
		t.Errorf("pattern = %q, want %q", tr.Pattern, PatternToggle)
	}
	if tr.ToggleDelta < 0.80 {
		t.Errorf("toggle delta = %.3f, want >= 0.80", tr.ToggleDelta)
	}
	if !tr.TrustDowngrade || tr.PeakTrustLevel != protocol.TrustRankedBoot || tr.LatestTrustLevel != protocol.TrustSoftware {
		t.Errorf("trust downgrade not detected: %+v", tr)
	}
	if tr.DistinctMechanisms != 2 {
		t.Errorf("distinct mechanisms = %d, want 2 (%v)", tr.DistinctMechanisms, tr.Mechanisms)
	}
	if tr.TriageTier != TriageHigh && tr.TriageTier != TriageCritical {
		t.Errorf("triage tier = %q, want high_review or critical_review (priority %d)", tr.TriageTier, tr.PriorityScore)
	}
	if tr.RecommendedAction == NextClear || tr.RecommendedAction == NextKeepWatching {
		t.Errorf("recommended action = %q, want shadow_pool_candidate or review_for_ban", tr.RecommendedAction)
	}
}

func TestAnalyzePlayerTrajectory_IntermittentToggle(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	in := TrajectoryInput{
		PlayerHash: "intermittent",
		Now:        now,
		Scores: []store.OracleScore{
			{SessionID: "s1", Score: 0.04, Band: store.OracleBandClear, UpdatedAt: now.Add(-4 * time.Hour)},
			{SessionID: "s2", Score: 0.88, Band: store.OracleBandReview, UpdatedAt: now.Add(-3 * time.Hour)},
			{SessionID: "s3", Score: 0.06, Band: store.OracleBandClear, UpdatedAt: now.Add(-2 * time.Hour)},
			{SessionID: "s4", Score: 0.84, Band: store.OracleBandReview, UpdatedAt: now.Add(-1 * time.Hour)},
		},
	}
	tr := AnalyzePlayerTrajectory(in)
	if !tr.ToggleDetected || tr.Pattern != PatternToggle {
		t.Fatalf("expected intermittent toggle detection, got %+v", tr)
	}
	if !tr.PersistentRisk || tr.ReviewSessions != 2 || tr.CleanSessions != 2 {
		t.Errorf("expected persistent=true review=2 clean=2, got %+v", tr)
	}
}

func TestAnalyzePlayerTrajectory_PersistentCorroborated(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	in := TrajectoryInput{
		PlayerHash: "blatant",
		Now:        now,
		Sessions: []store.SessionRow{
			{Session: store.Session{SessionID: "s1", TrustLevel: protocol.TrustSoftware, CreatedAt: now.Add(-3 * time.Hour)}},
			{Session: store.Session{SessionID: "s2", TrustLevel: protocol.TrustSoftware, CreatedAt: now.Add(-2 * time.Hour)}},
			{Session: store.Session{SessionID: "s3", TrustLevel: protocol.TrustSoftware, CreatedAt: now.Add(-1 * time.Hour)}},
		},
		Scores: []store.OracleScore{
			{SessionID: "s1", Score: 0.86, Band: store.OracleBandReview, UpdatedAt: now.Add(-3 * time.Hour)},
			{SessionID: "s2", Score: 0.90, Band: store.OracleBandReview, UpdatedAt: now.Add(-2 * time.Hour)},
			{SessionID: "s3", Score: 0.92, Band: store.OracleBandReview, UpdatedAt: now.Add(-1 * time.Hour)},
		},
		Evidence: []store.Evidence{
			{ID: 1, SessionID: "s1", Source: store.SourceClient, Rule: "renderer_replaced", Mechanism: analyzer.MechModules, Severity: 4, Score: 0.95, Integrity: true, Raw: `{"detail":"OPENGL32.dll"}`, ObservedAt: now.Add(-3 * time.Hour)},
			{ID: 2, SessionID: "s2", Source: store.SourceClient, Rule: "renderer_replaced", Mechanism: analyzer.MechModules, Severity: 4, Score: 0.95, Integrity: true, Raw: `{"detail":"OPENGL32.dll"}`, ObservedAt: now.Add(-2 * time.Hour)},
			{ID: 3, SessionID: "s2", Source: store.SourceClient, Rule: "code_patch", Mechanism: analyzer.MechCode, Severity: 4, Score: 0.90, Integrity: true, ObservedAt: now.Add(-2 * time.Hour)},
			{ID: 4, SessionID: "s3", Source: store.SourceGameplay, Rule: "angle_snap", Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.85, ObservedAt: now.Add(-1 * time.Hour)},
		},
	}

	tr := AnalyzePlayerTrajectory(in)
	if tr.ToggleDetected {
		t.Errorf("consistently cheating player should not be flagged as toggle: %+v", tr)
	}
	if !tr.PersistentRisk || tr.Pattern != PatternPersistent {
		t.Errorf("expected persistent_elevated, got %+v", tr)
	}
	if tr.DistinctMechanisms != 3 {
		t.Errorf("distinct mechanisms = %d, want 3", tr.DistinctMechanisms)
	}
	if len(tr.RepeatedModules) != 1 || tr.RepeatedModules[0] != "OPENGL32.dll" {
		t.Errorf("repeated modules = %v, want [OPENGL32.dll]", tr.RepeatedModules)
	}
	if len(tr.RepeatedFindings) != 1 || tr.RepeatedFindings[0] != "renderer_replaced" {
		t.Errorf("repeated findings = %v, want [renderer_replaced]", tr.RepeatedFindings)
	}
	if tr.TriageTier != TriageCritical || tr.RecommendedAction != NextReviewForBan {
		t.Errorf("got tier=%s action=%s priority=%d, want critical_review / review_for_ban", tr.TriageTier, tr.RecommendedAction, tr.PriorityScore)
	}
}

func TestAnalyzePlayerTrajectory_SingleSessionFairnessCap(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	in := TrajectoryInput{
		PlayerHash: "lucky-match",
		Now:        now,
		Sessions:   []store.SessionRow{{Session: store.Session{SessionID: "s1", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now}}},
		Scores:     []store.OracleScore{{SessionID: "s1", Score: 0.94, Band: store.OracleBandReview, UpdatedAt: now}},
		Evidence: []store.Evidence{
			{ID: 1, SessionID: "s1", Source: store.SourceGameplay, Rule: "headshot_rate", Mechanism: analyzer.MechGameplay, Severity: 2, Score: 0.7, ObservedAt: now},
			// Health findings must never count as a second cheating mechanism.
			{ID: 2, SessionID: "s1", Source: store.SourceClient, Rule: "scanner_stalled", Class: store.ClassHealth, Mechanism: analyzer.MechScanner, Severity: 2, Score: 0.6, ObservedAt: now},
		},
	}

	tr := AnalyzePlayerTrajectory(in)
	if tr.DistinctMechanisms != 1 {
		t.Errorf("health evidence leaked into mechanisms: %v", tr.Mechanisms)
	}
	if tr.PriorityScore > 49 || tr.TriageTier != TriageWatch || tr.RecommendedAction != NextKeepWatching {
		t.Errorf("single-session uncorroborated spike exceeded watch cap: priority=%d tier=%s action=%s", tr.PriorityScore, tr.TriageTier, tr.RecommendedAction)
	}
	if tr.Pattern != PatternSingleSpike {
		t.Errorf("pattern = %q, want %q", tr.Pattern, PatternSingleSpike)
	}
}

func TestAnalyzePlayerTrajectory_TrustDowngradeAloneIsClean(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	in := TrajectoryInput{
		PlayerHash: "laptop-player",
		Now:        now,
		Sessions: []store.SessionRow{
			{Session: store.Session{SessionID: "s1", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now.Add(-2 * time.Hour)}},
			{Session: store.Session{SessionID: "s2", TrustLevel: protocol.TrustSoftware, CreatedAt: now.Add(-1 * time.Hour)}},
		},
		Scores: []store.OracleScore{
			{SessionID: "s1", Score: 0.04, Band: store.OracleBandClear, UpdatedAt: now.Add(-2 * time.Hour)},
			{SessionID: "s2", Score: 0.06, Band: store.OracleBandClear, UpdatedAt: now.Add(-1 * time.Hour)},
		},
	}
	tr := AnalyzePlayerTrajectory(in)
	if !tr.TrustDowngrade {
		t.Fatal("expected TrustDowngrade=true")
	}
	if tr.TriageTier != TriageLikelyClean || tr.RecommendedAction != NextClear {
		t.Errorf("clean player with trust downgrade was escalated: tier=%s action=%s priority=%d", tr.TriageTier, tr.RecommendedAction, tr.PriorityScore)
	}
}

func TestAnalyzeTenantTrajectories_RankingAndTenantIsolation(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// Tenant A: one clean player, one toggler.
	for i, sc := range []float64{0.05, 0.06, 0.89} {
		sid := "t-" + string(rune('1'+i))
		_ = st.PutSession(ctx, &store.Session{SessionID: sid, TenantID: "studio-a", PlayerHash: "toggler", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now.Add(time.Duration(i-3) * time.Hour)})
		band := store.OracleBandClear
		if sc > 0.5 {
			band = store.OracleBandReview
		}
		_ = st.PutOracleScore(ctx, &store.OracleScore{TenantID: "studio-a", SessionID: sid, PlayerHash: "toggler", Score: sc, Band: band, UpdatedAt: now.Add(time.Duration(i-3) * time.Hour)})
	}
	_ = st.PutSession(ctx, &store.Session{SessionID: "c-1", TenantID: "studio-a", PlayerHash: "clean", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now})
	_ = st.PutOracleScore(ctx, &store.OracleScore{TenantID: "studio-a", SessionID: "c-1", PlayerHash: "clean", Score: 0.03, Band: store.OracleBandClear, UpdatedAt: now})

	// Tenant B: must never bleed into Tenant A.
	_ = st.PutSession(ctx, &store.Session{SessionID: "r-1", TenantID: "studio-b", PlayerHash: "rival", CreatedAt: now})
	_ = st.PutOracleScore(ctx, &store.OracleScore{TenantID: "studio-b", SessionID: "r-1", PlayerHash: "rival", Score: 0.99, Band: store.OracleBandReview, UpdatedAt: now})

	all, err := AnalyzeTenantTrajectories(ctx, st, "studio-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("got %d players, want 2: %+v", len(all), all)
	}
	if all[0].PlayerHash != "toggler" || all[1].PlayerHash != "clean" {
		t.Errorf("ranking order = [%s, %s], want [toggler, clean]", all[0].PlayerHash, all[1].PlayerHash)
	}
	watch := ToggleWatchlist(all)
	if len(watch) != 1 || watch[0].PlayerHash != "toggler" {
		t.Errorf("toggle watchlist = %+v, want [toggler]", watch)
	}
}

func TestAnalyzePlayerTrajectory_HardwareKernelSignalsAndFairness(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// 1. DMA Protection drop alone on clean sessions must never escalate a clean player.
	cleanDrop := AnalyzePlayerTrajectory(TrajectoryInput{
		PlayerHash: "clean-iommu-drop",
		Now:        now,
		Sessions: []store.SessionRow{
			{Session: store.Session{SessionID: "s1", TrustLevel: protocol.TrustRankedBoot, AttestFlags: protocol.FlagDMAProtection, CreatedAt: now.Add(-2 * time.Hour)}},
			{Session: store.Session{SessionID: "s2", TrustLevel: protocol.TrustRankedBoot, AttestFlags: 0, CreatedAt: now.Add(-1 * time.Hour)}},
		},
		Scores: []store.OracleScore{
			{SessionID: "s1", Score: 0.05, Band: store.OracleBandClear, UpdatedAt: now.Add(-2 * time.Hour)},
			{SessionID: "s2", Score: 0.07, Band: store.OracleBandClear, UpdatedAt: now.Add(-1 * time.Hour)},
		},
	})
	if !cleanDrop.DMAProtectionSeen || cleanDrop.LatestDMAProtection || !cleanDrop.DMAProtectionDropped {
		t.Fatalf("expected DMAProtectionDropped=true, got %+v", cleanDrop)
	}
	if cleanDrop.TriageTier != TriageLikelyClean || cleanDrop.RecommendedAction != NextClear {
		t.Errorf("clean player with IOMMU drop was escalated: tier=%s action=%s priority=%d", cleanDrop.TriageTier, cleanDrop.RecommendedAction, cleanDrop.PriorityScore)
	}

	// 2. Trial/advisory input_anomaly alone must never count as a cheating mechanism or escalate.
	inputOnly := AnalyzePlayerTrajectory(TrajectoryInput{
		PlayerHash: "input-trial-only",
		Now:        now,
		Sessions:   []store.SessionRow{{Session: store.Session{SessionID: "s1", TrustLevel: protocol.TrustRankedBoot, CreatedAt: now}}},
		Scores:     []store.OracleScore{{SessionID: "s1", Score: 0.12, Band: store.OracleBandClear, UpdatedAt: now}},
		Evidence: []store.Evidence{
			{ID: 1, SessionID: "s1", Source: store.SourceClient, Rule: analyzer.RuleInputAnomaly, Class: store.ClassTrial, Mechanism: analyzer.MechInput, Severity: 1, Score: 0.50, ObservedAt: now},
		},
	})
	if inputOnly.DistinctMechanisms != 0 || inputOnly.TriageTier != TriageLikelyClean {
		t.Errorf("trial input_anomaly leaked into mechanisms/triage: %+v", inputOnly)
	}

	// 3. Corroborated promoted vulnerable_driver + server-only decoy_interaction + IOMMU drop
	// across sessions surfaces both independent mechanisms and appears on ToggleWatchlist.
	corroborated := AnalyzePlayerTrajectory(TrajectoryInput{
		PlayerHash: "hw-kernel-suspect",
		Now:        now,
		Sessions: []store.SessionRow{
			{Session: store.Session{SessionID: "s1", TrustLevel: protocol.TrustRankedBoot, AttestFlags: protocol.FlagDMAProtection, CreatedAt: now.Add(-2 * time.Hour)}},
			{Session: store.Session{SessionID: "s2", TrustLevel: protocol.TrustRankedBoot, AttestFlags: 0, CreatedAt: now.Add(-1 * time.Hour)}},
		},
		Scores: []store.OracleScore{
			{SessionID: "s1", Score: 0.10, Band: store.OracleBandClear, UpdatedAt: now.Add(-2 * time.Hour)},
			{SessionID: "s2", Score: 0.78, Band: store.OracleBandReview, UpdatedAt: now.Add(-1 * time.Hour)},
		},
		Evidence: []store.Evidence{
			{ID: 10, SessionID: "s2", Source: store.SourceClient, Rule: analyzer.RuleVulnerableDriver, Class: string(analyzer.ClassEnvironment), Mechanism: analyzer.MechDrivers, Severity: 2, Score: 0.75, ObservedAt: now.Add(-1 * time.Hour)},
			{ID: 11, SessionID: "s2", Source: store.SourceGameplay, Rule: analyzer.RuleDecoyInteraction, Class: string(analyzer.ClassBehavioural), Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.90, ObservedAt: now.Add(-1 * time.Hour)},
		},
	})
	if !corroborated.DMAProtectionDropped {
		t.Errorf("expected DMAProtectionDropped=true")
	}
	if corroborated.DistinctMechanisms != 2 {
		t.Errorf("distinct mechanisms = %d (%v), want 2 (drivers + gameplay)", corroborated.DistinctMechanisms, corroborated.Mechanisms)
	}
	if len(ToggleWatchlist([]PlayerTrajectory{corroborated})) != 1 {
		t.Errorf("expected corroborated IOMMU-drop suspect on ToggleWatchlist")
	}
}
