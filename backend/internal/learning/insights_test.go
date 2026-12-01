package learning

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans/banstest"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/store"
)

func TestBuildStudioInsights_LeaderboardProposalsAndCalibration(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// Create 4 sessions with evidence from two mechanisms:
	// - modules (code/module integrity): 2 confirmed cheats, 0 cleared -> 100% precision, 0% FP
	// - gameplay (angle_snap): 1 confirmed cheat, 1 cleared -> 50% precision, 50% FP
	// - scanner health: must be excluded from leaderboard
	s1 := f.session("s1", "cheater1", 2*time.Hour)
	s2 := f.session("s2", "cheater2", 2*time.Hour)
	s3 := f.session("s3", "legit1", 2*time.Hour)
	s4 := f.session("s4", "missed1", 2*time.Hour)

	_ = f.st.AddEvidence(ctx, []store.Evidence{
		{TenantID: "demo", PlayerHash: "cheater1", SessionID: "s1", Source: store.SourceClient, Rule: "renderer_replaced", Mechanism: analyzer.MechModules, Severity: 4, Score: 0.95, Integrity: true, ObservedAt: f.now},
		{TenantID: "demo", PlayerHash: "cheater2", SessionID: "s2", Source: store.SourceClient, Rule: "foreign_module", Mechanism: analyzer.MechModules, Severity: 4, Score: 0.90, Integrity: true, ObservedAt: f.now},
		{TenantID: "demo", PlayerHash: "cheater2", SessionID: "s2", Source: store.SourceGameplay, Rule: "angle_snap", Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.80, ObservedAt: f.now},
		{TenantID: "demo", PlayerHash: "legit1", SessionID: "s3", Source: store.SourceGameplay, Rule: "angle_snap", Mechanism: analyzer.MechGameplay, Severity: 2, Score: 0.60, ObservedAt: f.now},
		{TenantID: "demo", PlayerHash: "legit1", SessionID: "s3", Source: store.SourceClient, Rule: "scanner_stalled", Class: store.ClassHealth, Mechanism: analyzer.MechScanner, Severity: 2, Score: 0.60, ObservedAt: f.now},
	})

	// Reviewer labels: s1 confirmed, s2 confirmed, s3 cleared, s4 confirmed (clear band miss).
	for _, l := range []store.SessionLabel{
		{TenantID: "demo", SessionID: s1.SessionID, PlayerHash: "cheater1", Label: store.LabelConfirmedCheat, CheatType: "client_tampering", Reviewer: "ada", LabelledAt: f.now},
		{TenantID: "demo", SessionID: s2.SessionID, PlayerHash: "cheater2", Label: store.LabelConfirmedCheat, CheatType: "mixed", Reviewer: "ada", LabelledAt: f.now},
		{TenantID: "demo", SessionID: s3.SessionID, PlayerHash: "legit1", Label: store.LabelCleared, Reviewer: "ada", LabelledAt: f.now},
		{TenantID: "demo", SessionID: s4.SessionID, PlayerHash: "missed1", Label: store.LabelConfirmedCheat, CheatType: "aim_assistance", Reviewer: "ada", LabelledAt: f.now},
	} {
		if err := f.st.SetSessionLabel(ctx, &l, store.LabelSet, ""); err != nil {
			t.Fatal(err)
		}
	}

	// Oracle scores & verdicts.
	_ = f.st.PutOracleScore(ctx, &store.OracleScore{TenantID: "demo", SessionID: "s1", PlayerHash: "cheater1", Score: 0.95, Band: store.OracleBandReview, UpdatedAt: f.now})
	_ = f.st.PutOracleScore(ctx, &store.OracleScore{TenantID: "demo", SessionID: "s2", PlayerHash: "cheater2", Score: 0.88, Band: store.OracleBandReview, UpdatedAt: f.now})
	_ = f.st.PutOracleScore(ctx, &store.OracleScore{TenantID: "demo", SessionID: "s3", PlayerHash: "legit1", Score: 0.72, Band: store.OracleBandReview, UpdatedAt: f.now})
	_ = f.st.PutOracleScore(ctx, &store.OracleScore{TenantID: "demo", SessionID: "s4", PlayerHash: "missed1", Score: 0.10, Band: store.OracleBandClear, UpdatedAt: f.now})

	_ = f.st.PutOracleVerdict(ctx, &store.OracleVerdict{TenantID: "demo", SessionID: "s1", PlayerHash: "cheater1", Status: store.OracleVerdictOK, Provider: "stub", CheatType: "client_tampering", Confidence: 90, CreatedAt: f.now})
	_ = f.st.PutOracleVerdict(ctx, &store.OracleVerdict{TenantID: "demo", SessionID: "s2", PlayerHash: "cheater2", Status: store.OracleVerdictOK, Provider: "local", CheatType: "mixed", Confidence: 85, CreatedAt: f.now})
	_ = f.st.PutOracleVerdict(ctx, &store.OracleVerdict{TenantID: "demo", SessionID: "s3", PlayerHash: "legit1", Status: store.OracleVerdictOK, Provider: "stub", CheatType: "aim_assistance", Confidence: 65, CreatedAt: f.now})

	// Two banned accounts load an unsigned cheat DLL -> actionable proposal.
	wall := strings.Repeat("ab", 32)
	f.module("s1", "cheater1", "esp.dll", wall, 2)
	f.module("s2", "cheater2", "esp.dll", wall, 2)
	f.module("s3", "legit1", "game.dll", strings.Repeat("cd", 32), 2)
	banstest.Found(t, f.st, f.bans, s1, "known_cheat")
	banstest.Found(t, f.st, f.bans, s2, "known_cheat")

	ins, err := BuildStudioInsights(ctx, f.st, "demo", InsightsOptions{Now: f.now})
	if err != nil {
		t.Fatal(err)
	}

	// Verify leaderboard order & precision math (health excluded).
	if len(ins.Leaderboard) != 2 {
		t.Fatalf("leaderboard len = %d, want 2: %+v", len(ins.Leaderboard), ins.Leaderboard)
	}
	if ins.Leaderboard[0].Mechanism != analyzer.MechModules || ins.Leaderboard[0].Precision != 1.0 || ins.Leaderboard[0].FalsePositiveRate != 0 {
		t.Errorf("top mechanism = %+v, want modules 100%% precision", ins.Leaderboard[0])
	}
	if ins.Leaderboard[1].Mechanism != analyzer.MechGameplay || ins.Leaderboard[1].Precision != 0.5 || ins.Leaderboard[1].FalsePositiveRate != 0.5 {
		t.Errorf("second mechanism = %+v, want gameplay 50%% precision", ins.Leaderboard[1])
	}

	// Verify proposal insight counts.
	if len(ins.Proposals) != 1 {
		t.Fatalf("proposals len = %d, want 1: %+v", len(ins.Proposals), ins.Proposals)
	}
	if p := ins.Proposals[0]; p.DistinctPlayers != 2 || p.BannedSessions != 2 || p.CleanPrevalence != 0 {
		t.Errorf("proposal = %+v, want 2 players, 2 banned sessions, 0 clean prevalence", p)
	}

	// Verify calibration & agreement metrics.
	c := ins.Calibration
	if c.ReviewerLabels != 4 || c.Confirmed != 3 || c.Cleared != 1 {
		t.Errorf("reviewer counts = %+v", c)
	}
	if c.ReviewDecided != 3 || c.ReviewCleared != 1 || c.ClearMissed != 1 {
		t.Errorf("band calibration = %+v", c)
	}
	// s1 agreed (stub), s2 agreed (AI), s3 disagreed (stub accused cleared) -> 2/3 overall, 1/2 stub, 1/1 AI.
	if c.AnalystEvaluated != 3 || c.AnalystAgreed != 2 || c.StubEvaluated != 2 || c.StubAgreed != 1 || c.AIEvaluated != 1 || c.AIAgreed != 1 {
		t.Errorf("agreement = %+v", c)
	}
	if c.DriftLevel != oracle.DriftLevelTooFew {
		t.Errorf("drift level = %q, want %q", c.DriftLevel, oracle.DriftLevelTooFew)
	}
	if len(c.Alerts) == 0 || !strings.Contains(c.Alerts[0], "clear band") {
		t.Errorf("expected clear-band miss alert, got %v", c.Alerts)
	}

	var buf bytes.Buffer
	ins.Write(&buf)
	txt := buf.String()
	for _, want := range []string{"Signal Precision Leaderboard", "Module integrity", "100.0%", "esp.dll", "Oracle-vs-human agreement", "ALERT:"} {
		if !strings.Contains(txt, want) {
			t.Errorf("CLI output missing %q:\n%s", want, txt)
		}
	}
}
