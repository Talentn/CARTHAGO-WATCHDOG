package pipeline

import (
	"io"
	"log/slog"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

func unsignedRenderer() *pb.Finding {
	f := finding(pb.FindingCode_FINDING_CODE_MODULE_SIGNATURE, 1,
		uint64(pb.ModuleSignature_MODULE_SIGNATURE_NONE)|uint64(pb.ModulePathClass_MODULE_PATH_CLASS_GAME_DIR)<<8|
			uint64(pb.ObservedFlags_OBSERVED_FLAGS_AT_START|pb.ObservedFlags_OBSERVED_FLAGS_SHADOWS_SYSTEM)<<16, "OPENGL32.dll")
	f.FileSha256 = []byte{1, 2, 3, 4}
	return f
}

// Every row the pipeline stores says what it is and where it came from, and a finding the
// store already holds for a session is not stored, announced or put before the ban policy
// a second time when the gateway has lost its memory of the session.
func TestEvidenceProvenanceAndDurableDedup(t *testing.T) {
	st := store.NewMemory()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	start := func() (*Pipeline, *notices, *bansMade) {
		p := New(Config{Notices: true}, st, st, &kicks{}, log)
		t.Cleanup(p.Close)
		n, b := &notices{}, &bansMade{}
		p.SetNotifier(n)
		p.SetBanner(b)
		return p, n, b
	}
	sess := session(st, "s1", "t1", "max")
	sess.TrustLevel = 2
	debugger := finding(pb.FindingCode_FINDING_CODE_DEBUGGER, 0, uint64(pb.DebugSignal_DEBUG_SIGNAL_DEBUG_PORT), "")

	p, n, b := start()
	p.Heartbeat(sess, hb(unsignedRenderer(), debugger))
	flush(p)
	rows, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: "s1", Limit: 100})
	var strong *store.Evidence
	for i := range rows {
		e := &rows[i]
		info := analyzer.InfoOf(e.Rule)
		if e.Class != string(info.Class) || e.Mechanism != info.Mechanism || e.Tier > int(info.Tier) || e.Observer != store.ObserverClient || e.TrustLevel != 2 ||
			e.Fingerprint == "" || e.Dedup == "" || !e.ExpiresAt.Equal(e.ObservedAt.Add(info.Class.Lifetime())) || e.Occurrences != 1 {
			t.Errorf("provenance of %s: %+v", e.Rule, e)
		}
		if e.Rule == "renderer_replaced" {
			strong = e
		}
	}
	if strong == nil || strong.Tier != int(analyzer.TierStrong) || strong.Class != string(analyzer.ClassIntegrity) || strong.Mechanism != analyzer.MechModules {
		t.Fatalf("the strong row: %+v (rows %+v)", strong, rows)
	}
	if len(b.considered) != 1 || len(n.of("s1")) == 0 {
		t.Fatalf("first time: put before the policy %v, notices %v", b.considered, n.of("s1"))
	}

	// The gateway restarts: a new pipeline over the same store, and the client reports
	// what it reported before.
	p2, n2, b2 := start()
	p2.Heartbeat(sess, hb(unsignedRenderer(), debugger))
	flush(p2)
	again, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: "s1", Limit: 100})
	if len(again) != len(rows) {
		t.Fatalf("a repeated report added rows: %d, then %d", len(rows), len(again))
	}
	for _, e := range again {
		if e.Occurrences != 2 {
			t.Errorf("%s: occurrences %d, want 2", e.Rule, e.Occurrences)
		}
	}
	if len(b2.considered) != 0 || n2.of("s1") != nil {
		t.Fatalf("a repeated report: put before the policy %v, notices %v", b2.considered, n2.of("s1"))
	}

	// The player's next session loads the same file: a new row, the same observation.
	next := session(st, "s2", "t1", "max")
	p2.Heartbeat(next, hb(unsignedRenderer()))
	flush(p2)
	second, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: "s2", Limit: 100})
	if len(second) != 1 || second[0].Fingerprint != strong.Fingerprint || second[0].ID == strong.ID {
		t.Fatalf("the same file in the next session: %+v", second)
	}
	if len(b2.considered) != 1 || b2.considered[0] != "s2" {
		t.Fatalf("new strong evidence was not put before the policy: %v", b2.considered)
	}

	// Evidence below strong is never put before the policy.
	weak := session(st, "s3", "t1", "nia")
	p2.Heartbeat(weak, hb(debugger, finding(pb.FindingCode_FINDING_CODE_OVERLAY_WINDOW, 42, 0x80020, "unknown.exe")))
	flush(p2)
	if len(b2.considered) != 1 {
		t.Fatalf("suspicious evidence was put before the ban policy: %v", b2.considered)
	}
}
