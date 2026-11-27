package pipeline

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

// reactionMatch is a finished match of ten rated players with twenty reaction times
// each, slot 0's being fastMs when that is set.
func reactionMatch(r *rand.Rand, id string, fastMs float64) *pb.GameplayBatch {
	b := &pb.GameplayBatch{MatchId: id, BatchSeq: 1, TickRate: 64, MatchOver: true}
	for slot := uint32(0); slot < 10; slot++ {
		mp := &pb.MatchPlayer{Slot: slot, Mmr: 1500, PlayerHash: fmt.Sprintf("p%d", slot)}
		if slot == 0 {
			mp.SessionId = "s1"
		}
		b.Players = append(b.Players, mp)
		skill := math.Exp(0.3 * r.NormFloat64())
		for i := range 20 {
			ms := 330 * skill * math.Exp(0.3*r.NormFloat64())
			if slot == 0 && fastMs > 0 {
				ms = fastMs + 10*r.Float64()
			}
			tick, target := uint32(1000+400*i)+slot, (slot+1)%10
			b.Visibility = append(b.Visibility, &pb.VisibilityEvent{ObserverSlot: slot, TargetSlot: target, Tick: tick, Visible: true},
				&pb.VisibilityEvent{ObserverSlot: slot, TargetSlot: target, Tick: tick + 300})
			b.Shots = append(b.Shots, &pb.ShotEvent{Slot: slot, Tick: tick + uint32(math.Round(ms*0.064)), TargetSlot: int32(target), Hit: true})
		}
	}
	return b
}

// A tenant's finished matches fill its baseline; a later player far below it is recorded
// by the baseline rule, which is new and therefore flag-only: a row, no risk, no notice.
// Another tenant has its own baseline and starts with none.
func TestCrossMatchBaselineFillsFromFinishedMatchesPerTenant(t *testing.T) {
	p, st, _ := newTest(t, Config{Rules: analyzer.Defaults(), Notices: true})
	n := &notices{}
	p.SetNotifier(n)
	session(st, "s1", "t1", "max")
	r := rand.New(rand.NewPCG(1, 2))
	play := func(tenant, id string, fastMs float64) {
		t.Helper()
		if ok, _, err := p.Gameplay(t.Context(), tenant, reactionMatch(r, id, fastMs)); !ok || err != nil {
			t.Fatalf("match %s: %v %v", id, ok, err)
		}
	}
	// Before there is a baseline: the fast player goes unnoticed (the lobby is too spread
	// out), and so is added to the baseline like anybody else.
	play("t1", "early", 70)
	if all, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{}); len(all) != 0 {
		t.Fatalf("fixture: evidence without a baseline: %+v", all)
	}
	for i := range 22 {
		play("t1", fmt.Sprintf("m%d", i), 0)
	}
	if players, _ := p.baselines["t1"].Size(); players != 230 {
		t.Fatalf("baseline holds %d players, want 230", players)
	}

	play("t1", "late", 70)
	rows, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{MatchID: "late"})
	if len(rows) != 1 || rows[0].Rule != analyzer.RuleReactionBaseline {
		t.Fatalf("evidence about the late match: %+v", rows)
	}
	e := &rows[0]
	if why, sev, ok := provenance.TrialOf(e); !ok || why == "" || sev != "medium" {
		t.Errorf("the baseline rule is new and must be flag-only: %q %q %v", why, sev, ok)
	}
	if e.Class != store.ClassTrial || e.Severity != 0 || e.CountsTowardRisk() || e.Integrity {
		t.Errorf("flag-only row counts: %+v", e)
	}
	if n.of("s1") != nil {
		t.Errorf("flag-only evidence raised a notice: %v", n.of("s1"))
	}
	// The player the rule recorded is not added to what is ordinary; the other nine are.
	if players, _ := p.baselines["t1"].Size(); players != 239 {
		t.Errorf("baseline holds %d players after the late match, want 239", players)
	}

	// Another tenant: no baseline of its own yet, nothing recorded, and its match went
	// into its own baseline and not into the first tenant's.
	play("t2", "late", 70)
	if rows, _ := st.ListEvidence(t.Context(), "t2", store.EvidenceFilter{}); len(rows) != 0 {
		t.Errorf("tenant 2 judged against tenant 1's players: %+v", rows)
	}
	if a, _ := p.baselines["t1"].Size(); a != 239 {
		t.Errorf("tenant 2's match changed tenant 1's baseline: %d", a)
	}
	if b, _ := p.baselines["t2"].Size(); b != 10 {
		t.Errorf("tenant 2's baseline holds %d players, want 10", b)
	}
}

// Promoted, the rule counts like the lobby comparison: suspicious, statistical, and so
// never something the ban policy reads.
func TestPromotedBaselineRuleCountsAndStaysAdvisoryToBans(t *testing.T) {
	rules := analyzer.Defaults()
	delete(rules.Trial, analyzer.RuleReactionBaseline)
	p, st, _ := newTest(t, Config{Rules: rules})
	session(st, "s1", "t1", "max")
	r := rand.New(rand.NewPCG(3, 4))
	for i := range 22 {
		if ok, _, err := p.Gameplay(t.Context(), "t1", reactionMatch(r, fmt.Sprintf("m%d", i), 0)); !ok || err != nil {
			t.Fatalf("match %d: %v %v", i, ok, err)
		}
	}
	if ok, _, err := p.Gameplay(t.Context(), "t1", reactionMatch(r, "late", 70)); !ok || err != nil {
		t.Fatalf("late match: %v %v", ok, err)
	}
	rows, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{MatchID: "late"})
	if len(rows) != 1 || rows[0].Rule != analyzer.RuleReactionBaseline {
		t.Fatalf("evidence: %+v", rows)
	}
	e := rows[0]
	if e.Class != string(analyzer.ClassStatistical) || e.Tier != int(analyzer.TierSuspicious) || !e.CountsTowardRisk() || e.Integrity {
		t.Errorf("promoted row: class %s tier %d integrity %v", e.Class, e.Tier, e.Integrity)
	}
	if analyzer.ClassStatistical.Enforceable() {
		t.Error("statistical evidence is enforceable")
	}
	if bans, _ := st.ListBans(t.Context(), "t1", 0); len(bans) != 0 {
		t.Errorf("a statistical rule banned: %+v", bans)
	}
}
