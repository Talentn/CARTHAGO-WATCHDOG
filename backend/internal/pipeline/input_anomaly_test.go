package pipeline

import (
	"encoding/json"
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

func TestPipelineInputAnomalyIsTrialZeroRiskAndNeverBansOrKicks(t *testing.T) {
	// Test both default (on trial) and explicitly promoted (still ClassTrial/TierAdvisory).
	for _, promote := range []bool{false, true} {
		name := "default_trial"
		if promote {
			name = "promoted"
		}
		t.Run(name, func(t *testing.T) {
			rules := analyzer.Defaults()
			if promote {
				delete(rules.Trial, analyzer.RuleInputAnomaly)
			}
			p, st, k := newTest(t, Config{
				Rules:            rules,
				Notices:          true,
				AutoKick:         true,
				AutoKickSeverity: analyzer.SeverityLow,
			})
			n, b := &notices{}, &bansMade{}
			p.SetNotifier(n)
			p.SetBanner(b)

			sess := session(st, "sess-input-"+name, "t1", "player-input")
			flags := uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_NULL_DEVICE_BURST |
				pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_POLLING_QUANTIZATION)
			metrics := uint64(12) | uint64(0)<<16 | uint64(1)<<32 | uint64(0)<<40 | uint64(980)<<48
			p.Heartbeat(sess, hb(&pb.Finding{
				Job:    "input_forensics",
				Code:   uint32(pb.FindingCode_FINDING_CODE_INPUT_ANOMALY),
				A:      flags,
				B:      metrics,
				Detail: "null_dev,quant_poll",
			}))
			flush(p)

			if len(b.considered) != 0 || n.of(sess.SessionID) != nil || len(k.got) != 0 {
				t.Fatalf("input_anomaly must never ban, notify, or kick: bans=%v notices=%v kicks=%v", b.considered, n.of(sess.SessionID), k.got)
			}
			rows, err := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: sess.SessionID, Limit: 10})
			if err != nil || len(rows) != 1 {
				t.Fatalf("expected 1 evidence row, got %d (err=%v)", len(rows), err)
			}
			row := rows[0]
			if row.Rule != analyzer.RuleInputAnomaly || row.Integrity || row.Tier != int(analyzer.TierAdvisory) || row.Class != store.ClassTrial {
				t.Fatalf("unexpected row metadata: %+v", row)
			}
			if !promote {
				if _, _, ok := provenance.TrialOf(&row); !ok {
					t.Fatalf("expected trial provenance when unpromoted: %+v", row)
				}
			}
			var raw map[string]any
			if err := json.Unmarshal([]byte(row.Raw), &raw); err != nil {
				t.Fatalf("unmarshal raw: %v", err)
			}
			if raw["detail"] != "null_dev,quant_poll" || !strings.Contains(row.Summary, "polling_quantization") {
				t.Fatalf("unexpected raw=%v summary=%q", raw, row.Summary)
			}
		})
	}
}
