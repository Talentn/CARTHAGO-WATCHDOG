package tune

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/store"
)

func TestDisagreementTracksScoreBandAndOpinionAgainstReviewerLabels(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

	put := func(id, band, provider, verdictType, label, labelType, source string) {
		_ = st.PutOracleScore(ctx, &store.OracleScore{
			TenantID: "studio", SessionID: id, PlayerHash: "p-" + id,
			ModelID: "cob-1", Score: 0.5, Band: band, UpdatedAt: at,
		})
		if provider != "" {
			_ = st.PutOracleVerdict(ctx, &store.OracleVerdict{
				TenantID: "studio", SessionID: id, PlayerHash: "p-" + id,
				Status: store.OracleVerdictOK, Provider: provider, CheatType: verdictType, CreatedAt: at,
			})
		}
		_ = st.SetSessionLabel(ctx, &store.SessionLabel{
			TenantID: "studio", SessionID: id, PlayerHash: "p-" + id,
			Label: label, CheatType: labelType, Reviewer: "rev", Source: source, BanRef: source, LabelledAt: at,
		}, store.LabelSet, "")
	}

	// s1: review band, local AI accuses aim -> reviewer clears (score & AI both disagreed).
	put("s1", store.OracleBandReview, "local", analyst.TypeAim, store.LabelCleared, "", "")
	// s2: clear band, local AI says none -> reviewer confirms aim (score & AI both missed).
	put("s2", store.OracleBandClear, "local", analyst.TypeNone, store.LabelConfirmedCheat, analyst.TypeAim, "")
	// s3: review band, local AI says aim -> reviewer confirms wallhack (both cheat, type disagreed).
	put("s3", store.OracleBandReview, "local", analyst.TypeAim, store.LabelConfirmedCheat, analyst.TypeInformation, "")
	// s4: review band, stub says tampering -> reviewer confirms tampering (agreed + type agreed).
	put("s4", store.OracleBandReview, "stub", analyst.TypeTampering, store.LabelConfirmedCheat, analyst.TypeTampering, "")
	// s5: watch band, reviewer unsure (counted in band, excluded from opinion disagreement).
	put("s5", store.OracleBandWatch, "local", analyst.TypeAim, store.LabelUnsure, "", "")
	// s6: automatic ban label -> excluded from reviewer disagreement counts.
	put("s6", store.OracleBandReview, "local", analyst.TypeTampering, store.LabelConfirmedCheat, analyst.TypeTampering, store.LabelSourceBan)

	rep, err := Disagreement(ctx, st, "studio")
	if err != nil {
		t.Fatal(err)
	}
	if rep.ReviewerLabels != 5 || rep.BanLabels != 1 || rep.Confirmed != 3 || rep.Cleared != 1 || rep.Unsure != 1 {
		t.Fatalf("label totals: %+v", rep)
	}
	if rep.Scored != 5 || rep.ClearedInRev != 1 || rep.ConfirmedClr != 1 {
		t.Fatalf("score band disagreement: %+v", rep)
	}
	if rep.AI.Total != 3 || rep.AI.ClearedAccused != 1 || rep.AI.ConfirmedMissed != 1 || rep.AI.Disagreed() != 2 || rep.AI.BothCheat != 1 || rep.AI.TypeAgreed != 0 {
		t.Fatalf("AI opinion counts: %+v", rep.AI)
	}
	if rep.Stub.Total != 1 || rep.Stub.Disagreed() != 0 || rep.Stub.BothCheat != 1 || rep.Stub.TypeAgreed != 1 {
		t.Fatalf("stub opinion counts: %+v", rep.Stub)
	}
	var buf bytes.Buffer
	rep.Write(&buf)
	for _, want := range []string{"cleared in review band: 1/3", "confirmed cheat in clear band: 1/1", "stub", "ai"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("report output missing %q:\n%s", want, buf.String())
		}
	}
}
