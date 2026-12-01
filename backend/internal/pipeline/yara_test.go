package pipeline

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

func yaraFinding(base, offset uint64, kind pb.YaraTargetKind, hits uint8, rule, target string, sum []byte) *pb.Finding {
	b := (offset & ((1 << 48) - 1)) | (uint64(kind)&0xff)<<48 | uint64(hits)<<56
	return &pb.Finding{
		Job:        "yara_scan",
		Code:       uint32(pb.FindingCode_FINDING_CODE_YARA_MATCH),
		A:          base,
		B:          b,
		Detail:     rule,
		Target:     target,
		FileSha256: sum,
	}
}

func TestYaraFindingDefaultTrialModeProducesFlagOnlyEvidenceAndNoAutoBan(t *testing.T) {
	p, st, k := newTest(t, Config{Rules: analyzer.Defaults(), Notices: true, AutoKick: true})
	n, b := &notices{}, &bansMade{}
	p.SetNotifier(n)
	p.SetBanner(b)

	sum := sha256.Sum256([]byte("synthetic-module-payload"))
	sess := session(st, "s-yara-trial", "t1", "player-yara")
	f := yaraFinding(0x7ff610000000, 0x100, pb.YaraTargetKind_YARA_TARGET_KIND_MODULE, 1, "synthetic_marker_alpha", "synthetic_mod.dll", sum[:])
	p.Heartbeat(sess, hb(f))
	// Sending the identical finding again is deduplicated.
	p.Heartbeat(sess, hb(f))
	flush(p)

	if len(b.considered) != 0 || n.of(sess.SessionID) != nil || len(k.got) != 0 {
		t.Fatalf("trial YARA hit must not ban, notify or kick: bans=%v notices=%v kicks=%v", b.considered, n.of(sess.SessionID), k.got)
	}

	rows, err := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{Class: store.ClassTrial, Limit: 20})
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 trial evidence row, got %d (err=%v): %+v", len(rows), err, rows)
	}
	row := rows[0]
	why, sev, ok := provenance.TrialOf(&row)
	if !ok || why == "" || sev != "medium" {
		t.Fatalf("unexpected trial metadata: ok=%v why=%q sev=%q", ok, why, sev)
	}
	if row.Rule != analyzer.RuleYaraMatch || row.Observer != store.ObserverClient || row.Mechanism != analyzer.MechYara || row.Tier != int(analyzer.TierAdvisory) || row.Integrity {
		t.Fatalf("unexpected provenance: %+v", row)
	}
	if row.Fingerprint == "" || !strings.Contains(row.Summary, "synthetic_marker_alpha") || !strings.Contains(row.Summary, "synthetic_mod.dll") {
		t.Fatalf("unexpected fingerprint or summary: %+v", row)
	}

	var raw map[string]any
	if err := json.Unmarshal([]byte(row.Raw), &raw); err != nil {
		t.Fatalf("raw JSON invalid: %v (%s)", err, row.Raw)
	}
	if raw["yara_rule"] != "synthetic_marker_alpha" || raw["yara_target_kind"] != "module" || raw["yara_target"] != "synthetic_mod.dll" {
		t.Fatalf("missing structured YARA fields in raw JSON: %+v", raw)
	}

	players, _ := st.ListPlayers(t.Context(), "t1", store.PlayerFilter{})
	for _, pl := range players {
		if pl.Risk != 0 || pl.EvidenceCount != 0 {
			t.Fatalf("trial YARA hit must add zero risk: %+v", pl)
		}
	}
}

func TestPromotedYaraFindingNeverTriggersStandaloneAutoBanOrKick(t *testing.T) {
	rules := analyzer.Defaults()
	delete(rules.Trial, analyzer.RuleYaraMatch)

	p, st, k := newTest(t, Config{
		Rules:            rules,
		Notices:          true,
		AutoKick:         true,
		AutoKickSeverity: analyzer.SeverityLow,
	})
	n, b := &notices{}, &bansMade{}
	p.SetNotifier(n)
	p.SetBanner(b)

	sess := session(st, "s-yara-promoted", "t1", "player-yara-2")
	f := yaraFinding(0x40000000, 0x40, pb.YaraTargetKind_YARA_TARGET_KIND_MEMORY_REGION, 3, "synthetic_hex_pattern", "", nil)
	p.Heartbeat(sess, hb(f))
	flush(p)

	if len(b.considered) != 0 || n.of(sess.SessionID) != nil || len(k.got) != 0 {
		t.Fatalf("promoted single YARA hit must not auto-ban, notify or auto-kick: bans=%v notices=%v kicks=%v", b.considered, n.of(sess.SessionID), k.got)
	}

	rows, err := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{Limit: 20})
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 evidence row, got %d (err=%v)", len(rows), err)
	}
	row := rows[0]
	if row.Rule != analyzer.RuleYaraMatch || row.Class != string(analyzer.ClassIntegrity) || row.Tier != int(analyzer.TierSuspicious) || row.Integrity {
		t.Fatalf("unexpected promoted row: %+v", row)
	}

	// Even when fed directly into bans.Decide with ModeEnforce and MinTier=TierStrong,
	// a standalone YARA hit cannot produce an automatic ban.
	pol := bans.Policy{
		Mode:     bans.ModeEnforce,
		MinTier:  analyzer.TierStrong,
		Duration: 24 * time.Hour,
	}
	dec := bans.Decide(pol, []bans.Signal{bans.SignalOf(&row)}, row.ObservedAt.Add(time.Second))
	if dec.Action != bans.ActionNone {
		t.Fatalf("standalone YARA finding must never trigger automatic ban: %+v", dec)
	}
}
