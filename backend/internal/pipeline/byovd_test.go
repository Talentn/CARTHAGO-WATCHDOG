package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/byovd"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

func TestPipelineBYOVDFindingIsSanitizedAndTrialByDefault(t *testing.T) {
	sum := sha256.Sum256([]byte("carthago-test-fixture:pipeline-byovd"))
	sumHex := hex.EncodeToString(sum[:])

	matcher, err := byovd.NewFromPolicy(&byovd.PolicyFile{
		SchemaVersion: byovd.SchemaVersion,
		Entries: []byovd.DriverEntry{
			{Name: "custom.sys", SHA256: sumHex, Family: "FixtureDriver"},
		},
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	rules := analyzer.Defaults()
	rules.BYOVD = matcher
	p, st, k := newTest(t, Config{
		Rules:            rules,
		Notices:          true,
		AutoKick:         true,
		AutoKickSeverity: analyzer.SeverityLow,
	})
	n, b := &notices{}, &bansMade{}
	p.SetNotifier(n)
	p.SetBanner(b)

	sess := session(st, "sess-byovd", "t1", "p1")
	p.Heartbeat(sess, hb(
		&pb.Finding{
			Job:        "vulnerable_drivers",
			Code:       uint32(pb.FindingCode_FINDING_CODE_VULNERABLE_DRIVER),
			Detail:     `C:\Users\alice\Downloads\renamed.sys`,
			FileSha256: sum[:],
		},
		&pb.Finding{
			Job:    "vulnerable_drivers",
			Code:   uint32(pb.FindingCode_FINDING_CODE_VULNERABLE_DRIVER),
			Detail: `C:\Users\alice\Downloads\AsIO2.sys`,
		},
	))
	flush(p)

	if len(b.considered) != 0 || n.of(sess.SessionID) != nil || len(k.got) != 0 {
		t.Fatalf("BYOVD finding must never auto-ban, notify, or auto-kick: bans=%v notices=%v kicks=%v", b.considered, n.of(sess.SessionID), k.got)
	}

	evs, err := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: "sess-byovd", Class: store.ClassTrial, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("got %d trial evidence rows, want 2: %+v", len(evs), evs)
	}
	var sawHash, sawName bool
	for _, ev := range evs {
		if ev.Rule != analyzer.RuleVulnerableDriver {
			t.Errorf("unexpected rule %q", ev.Rule)
		}
		if ev.Integrity || ev.Tier != int(analyzer.TierAdvisory) {
			t.Errorf("vulnerable_driver must be trial advisory non-integrity: %+v", ev)
		}
		if _, _, ok := provenance.TrialOf(&ev); !ok {
			t.Errorf("expected trial provenance on %+v", ev)
		}
		if strings.Contains(ev.Summary, "alice") || strings.Contains(ev.Raw, "alice") {
			t.Errorf("user directory leaked into evidence: summary=%q raw=%q", ev.Summary, ev.Raw)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(ev.Raw), &raw); err != nil {
			t.Fatalf("raw json: %v", err)
		}
		switch raw["match_kind"] {
		case string(byovd.MatchHash):
			sawHash = true
			if raw["sha256"] != sumHex || raw["detail"] != "renamed.sys" {
				t.Errorf("unexpected hash match raw fields: %v", raw)
			}
		case string(byovd.MatchName):
			sawName = true
			if raw["detail"] != "AsIO2.sys" {
				t.Errorf("unexpected name match raw fields: %v", raw)
			}
		}
	}
	if !sawHash || !sawName {
		t.Fatalf("expected both hash and name match rows: sawHash=%v sawName=%v", sawHash, sawName)
	}
}
