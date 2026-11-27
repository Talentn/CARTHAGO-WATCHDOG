package pipeline

import (
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

func writablePE() *pb.Finding {
	return finding(pb.FindingCode_FINDING_CODE_UNBACKED_EXEC, 0x1f00000,
		0x4000|uint64(pb.UnbackedFlags_UNBACKED_FLAGS_WRITABLE|pb.UnbackedFlags_UNBACKED_FLAGS_PE_SIGNATURE)<<48, "")
}

// The strongest client evidence there is, with everything that acts on evidence switched
// on: a notice to the player, the automatic kick and a ban policy. With its rules on
// trial it is recorded and nothing else happens; without, all three follow.
func TestRulesOnTrialAreRecordedAndDoNothingElse(t *testing.T) {
	run := func(trial ...string) (*store.Memory, *notices, *kicks, *bansMade) {
		rules := analyzer.Defaults()
		for _, r := range trial {
			rules.Trial[r] = true
		}
		p, st, k := newTest(t, Config{Rules: rules, Notices: true, AutoKick: true})
		n, b := &notices{}, &bansMade{}
		p.SetNotifier(n)
		p.SetBanner(b)
		p.Heartbeat(session(st, "s1", "t1", "max"), hb(unsignedRenderer(), writablePE()))
		flush(p)
		return st, n, k, b
	}

	st, n, k, b := run()
	if len(b.considered) != 1 || len(n.of("s1")) == 0 || k.reason("s1") == "" {
		t.Fatalf("fixture: without a trial the policy saw %v, notices %v, kicks %v", b.considered, n.of("s1"), k.got)
	}
	players, _ := st.ListPlayers(t.Context(), "t1", store.PlayerFilter{})
	if len(players) != 1 || players[0].Risk < store.FlaggedRisk {
		t.Fatalf("fixture: without a trial the player is not flagged: %+v", players)
	}

	st, n, k, b = run("renderer_replaced", "unbacked_exec")
	if len(b.considered) != 0 || n.of("s1") != nil || len(k.got) != 0 {
		t.Fatalf("on trial: the policy saw %v, notices %v, kicks %v", b.considered, n.of("s1"), k.got)
	}
	rows, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{Class: store.ClassTrial, Limit: 100})
	seen := map[string]bool{}
	for i := range rows {
		e := &rows[i]
		seen[e.Rule] = true
		why, sev, ok := provenance.TrialOf(e)
		if !ok || why == "" || e.Tier != int(analyzer.TierAdvisory) || e.Severity != 0 || e.Integrity || e.Mechanism == "" || e.Fingerprint == "" ||
			!strings.HasPrefix(e.Summary, "Flag-only") || !e.ExpiresAt.Equal(e.ObservedAt.Add(analyzer.ClassTrial.Lifetime())) {
			t.Errorf("flag-only row of %s: %+v", e.Rule, e)
		}
		if want := map[string]string{"renderer_replaced": "high", "unbacked_exec": "critical"}[e.Rule]; sev != want {
			t.Errorf("%s: the severity the rule gave is recorded as %q, want %q", e.Rule, sev, want)
		}
	}
	if !seen["renderer_replaced"] || !seen["unbacked_exec"] || len(rows) != 2 {
		t.Fatalf("flag-only rows: %+v", rows)
	}
	players, _ = st.ListPlayers(t.Context(), "t1", store.PlayerFilter{})
	for _, pl := range players {
		if pl.Risk != 0 || pl.EvidenceCount != 0 || pl.Integrity != 0 {
			t.Errorf("on trial: the player has risk %v from %d rows (%d integrity)", pl.Risk, pl.EvidenceCount, pl.Integrity)
		}
	}
	if o, _ := st.Overview(t.Context(), "t1", rows[0].ObservedAt.Add(-1), rows[0].ObservedAt, rows[0].ObservedAt); o.FlaggedPlayers != 0 || o.Evidence != 0 {
		t.Errorf("on trial: the overview counts %d flagged players and %d pieces of evidence", o.FlaggedPlayers, o.Evidence)
	}
}

// The gameplay pair that tells a player (angle_snap with headshot_rate) tells nobody when
// one of the two is on trial, and its row adds nothing to risk.
func TestGameplayRulesOnTrial(t *testing.T) {
	batch := func() *pb.GameplayBatch {
		var yaw, pitch []float32
		y := float32(0)
		for range 8 {
			y += 50
			for range 20 {
				yaw, pitch = append(yaw, y), append(pitch, 0)
			}
		}
		var shots []*pb.ShotEvent
		for i := range 60 {
			shots = append(shots, &pb.ShotEvent{Slot: 1, Tick: uint32(1000 + i), TargetSlot: -1, Hit: true, Headshot: i%10 != 0})
		}
		return &pb.GameplayBatch{MatchId: "m1", BatchSeq: 1, TickRate: 64, MatchOver: true,
			Players: []*pb.MatchPlayer{{Slot: 1, SessionId: "s1", Mmr: 1500}},
			Aim:     []*pb.AimTrack{{Slot: 1, Yaw: yaw, Pitch: pitch}}, Shots: shots}
	}
	run := func(trial ...string) (*store.Memory, *notices) {
		rules := analyzer.Defaults()
		for _, r := range trial {
			rules.Trial[r] = true
		}
		p, st, _ := newTest(t, Config{Rules: rules, Notices: true})
		n := &notices{}
		p.SetNotifier(n)
		session(st, "s1", "t1", "max")
		if ok, _, err := p.Gameplay(t.Context(), "t1", batch()); !ok || err != nil {
			t.Fatalf("batch: %v %v", ok, err)
		}
		return st, n
	}
	st, n := run()
	if len(n.of("s1")) != 1 {
		t.Fatalf("fixture: without a trial the pair raised %v", n.of("s1"))
	}
	all, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{MatchID: "m1"})
	if len(all) != 2 {
		t.Fatalf("fixture: evidence %+v", all)
	}

	st, n = run("angle_snap")
	if n.of("s1") != nil {
		t.Fatalf("angle_snap on trial: notices %v", n.of("s1"))
	}
	all, _ = st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{MatchID: "m1"})
	if len(all) != 2 {
		t.Fatalf("both rules are still recorded: %+v", all)
	}
	for i := range all {
		e := &all[i]
		if _, _, trial := provenance.TrialOf(e); trial != (e.Rule == "angle_snap") {
			t.Errorf("%s: flag-only %v", e.Rule, trial)
		}
		if e.Rule == "angle_snap" && (e.Severity != 0 || e.CountsTowardRisk()) {
			t.Errorf("the row on trial counts: %+v", e)
		}
	}
}
