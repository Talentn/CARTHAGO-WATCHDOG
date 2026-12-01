package analyzer

import (
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
)

func TestDecoyTrackerRequiresRepeatedCorroboratedInteractions(t *testing.T) {
	cfg := Defaults()
	var tr DecoyTracker

	// Below thresholds: single decoy or <3 interactions must not flag.
	if !tr.Add(DecoyEvent{DecoyID: "d1", Kind: DecoyKindAimSnap, Tick: 100, AimErrorDeg: 1.2, DistanceM: 18}, cfg.DecoyMaxAimErrorDeg) {
		t.Fatal("first event should be accepted")
	}
	// Duplicate (decoy_id, kind, tick) must be deduplicated.
	if tr.Add(DecoyEvent{DecoyID: "d1", Kind: DecoyKindAimSnap, Tick: 100, AimErrorDeg: 1.2, DistanceM: 18}, cfg.DecoyMaxAimErrorDeg) {
		t.Fatal("duplicate event should be rejected")
	}
	// Too large aim error (>6 deg) must be ignored.
	if tr.Add(DecoyEvent{DecoyID: "d2", Kind: DecoyKindAimTrack, Tick: 120, AimErrorDeg: 12.5, DistanceM: 18}, cfg.DecoyMaxAimErrorDeg) {
		t.Fatal("wide aim error should be rejected")
	}
	if _, ok := tr.Evaluate(cfg); ok {
		t.Fatal("must not flag after 1 interaction")
	}

	// Second interaction on same decoy -> still only 1 distinct decoy.
	tr.Add(DecoyEvent{DecoyID: "d1", Kind: DecoyKindFire, Tick: 105, AimErrorDeg: 0.8, DistanceM: 18}, cfg.DecoyMaxAimErrorDeg)
	tr.Add(DecoyEvent{DecoyID: "d1", Kind: DecoyKindAimTrack, Tick: 110, AimErrorDeg: 1.5, DistanceM: 18}, cfg.DecoyMaxAimErrorDeg)
	if _, ok := tr.Evaluate(cfg); ok {
		t.Fatal("must not flag when all interactions hit only 1 decoy")
	}

	// Interaction on a second distinct invisible decoy crosses both thresholds.
	tr.Add(DecoyEvent{DecoyID: "d2", Kind: DecoyKindAimSnap, Tick: 300, AimErrorDeg: 0.9, DistanceM: 22}, cfg.DecoyMaxAimErrorDeg)
	e, ok := tr.Evaluate(cfg)
	if !ok {
		t.Fatal("expected decoy_interaction evidence once thresholds are met")
	}
	if e.Rule != RuleDecoyInteraction || e.Integrity || e.Strong() {
		t.Fatalf("unexpected evidence flags: %+v", e)
	}
	if !strings.Contains(e.Summary, "2 invisible server decoy(s)") || !strings.Contains(e.Summary, "4 events") {
		t.Fatalf("unexpected summary: %q", e.Summary)
	}

	// Rule metadata: behavioural, trial by default, never standalone auto-ban.
	if !TrialByDefault[RuleDecoyInteraction] {
		t.Fatal("decoy_interaction must start in TrialByDefault")
	}
	if InfoOf(RuleDecoyInteraction).Class.Enforceable() {
		t.Fatal("decoy_interaction must not be standalone enforceable")
	}
}

func TestClientHeartbeatCannotForgeDecoyInteractionFinding(t *testing.T) {
	cfg := Defaults()
	if _, ok := cfg.ClassifyFinding(uint32(pb.FindingCode_FINDING_CODE_DECOY_INTERACTION), 1, 2, "forged"); ok {
		t.Fatal("client heartbeat FINDING_CODE_DECOY_INTERACTION must always be ignored")
	}
}
