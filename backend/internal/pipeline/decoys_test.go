package pipeline

import (
	"testing"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

func TestPipelineDecoyInteractionsViaGameplayBatchAndClientForgeryRejected(t *testing.T) {
	p, st, k := newTest(t, Config{
		Rules:    analyzer.Defaults(),
		Notices:  true,
		AutoKick: true,
	})
	n, b := &notices{}, &bansMade{}
	p.SetNotifier(n)
	p.SetBanner(b)

	// 1. An untrusted client attempting to forge FINDING_CODE_DECOY_INTERACTION in a
	// heartbeat MUST produce zero evidence.
	sess := session(st, "sess-forger", "t1", "player-forger")
	p.Heartbeat(sess, hb(&pb.Finding{
		Job:    "forged",
		Code:   uint32(pb.FindingCode_FINDING_CODE_DECOY_INTERACTION),
		A:      99,
		B:      99,
		Detail: "phantom-1",
	}))
	flush(p)
	forgedRows, err := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: sess.SessionID, Limit: 10})
	if err != nil || len(forgedRows) != 0 {
		t.Fatalf("forged client decoy finding must be ignored, got %d rows: %+v", len(forgedRows), forgedRows)
	}

	// 2. Authoritative game server reports corroborated decoy interactions in GameplayBatch.
	ok, warn, err := p.Gameplay(t.Context(), "t1", &pb.GameplayBatch{
		MatchId:  "match-decoy-1",
		BatchSeq: 1,
		TickRate: 64,
		Players:  []*pb.MatchPlayer{{Slot: 1, SessionId: sess.SessionID, PlayerHash: sess.PlayerHash}},
		DecoyInteractions: []*pb.DecoyInteraction{
			{Slot: 1, DecoyId: 10, Tick: 100, Kind: pb.DecoyInteractionKind_DECOY_INTERACTION_KIND_AIM_SNAP, AimErrorDeg: 1.0, DistanceM: 15},
			{Slot: 1, DecoyId: 10, Tick: 104, Kind: pb.DecoyInteractionKind_DECOY_INTERACTION_KIND_FIRE, AimErrorDeg: 0.5, DistanceM: 15},
			{Slot: 1, DecoyId: 11, Tick: 260, Kind: pb.DecoyInteractionKind_DECOY_INTERACTION_KIND_AIM_TRACK, AimErrorDeg: 1.8, DistanceM: 24},
		},
	})
	if err != nil || !ok || warn != "" {
		t.Fatalf("Gameplay: ok=%v warn=%q err=%v", ok, warn, err)
	}

	if len(b.considered) != 0 || n.of(sess.SessionID) != nil || len(k.got) != 0 {
		t.Fatalf("decoy_interaction must never standalone auto-ban, notify, or auto-kick: bans=%v notices=%v kicks=%v", b.considered, n.of(sess.SessionID), k.got)
	}
	rows, err := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{MatchID: "match-decoy-1", Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 decoy_interaction row, got %d (err=%v): %+v", len(rows), err, rows)
	}
	if rows[0].Rule != analyzer.RuleDecoyInteraction || rows[0].Class != store.ClassTrial || rows[0].Observer != store.ObserverGameServer {
		t.Fatalf("unexpected row: %+v", rows[0])
	}
}
