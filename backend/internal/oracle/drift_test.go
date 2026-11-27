package oracle

import (
	"encoding/json"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"carthago/backend/internal/store"
)

func TestPSI(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	draw := func(n int, mean, sd, unknown float64) []float64 {
		out := make([]float64, n)
		for i := range out {
			out[i] = mean + sd*r.NormFloat64()
			if r.Float64() < unknown {
				out[i] = math.NaN()
			}
		}
		return out
	}
	ref := draw(4000, 0, 1, 0.1)
	if got := PSI(ref, ref); got != 0 {
		t.Errorf("a sample against itself: %v", got)
	}
	if got := PSI(ref, draw(4000, 0, 1, 0.1)); got > 0.02 {
		t.Errorf("two samples of one population: %v", got)
	}
	// Half a standard deviation is the textbook "moved" case; one is a different population.
	half, one := PSI(ref, draw(4000, 0.5, 1, 0.1)), PSI(ref, draw(4000, 1, 1, 0.1))
	if half < DriftShifted || one < DriftDrifted || one <= half {
		t.Errorf("shift by 0.5 sd: %v, by 1 sd: %v", half, one)
	}
	// A signal that stops arriving is drift although the values that do arrive are the same.
	if got := PSI(ref, draw(4000, 0, 1, 0.6)); got < DriftDrifted {
		t.Errorf("unknown from 10%% to 60%%: %v", got)
	}
	// A constant, an empty window and a feature that is never known do not divide by zero.
	for _, c := range [][2][]float64{{{1, 1, 1}, {1, 1}}, {nil, {1}}, {{1}, nil}, {{math.NaN(), math.NaN()}, {math.NaN()}}} {
		if got := PSI(c[0], c[1]); got != 0 || math.IsNaN(got) {
			t.Errorf("PSI(%v, %v) = %v", c[0], c[1], got)
		}
	}
	if got := PSI([]float64{1, 1, 1, 1}, []float64{5, 5, 5, 5}); math.IsInf(got, 0) || got < DriftDrifted {
		t.Errorf("disjoint samples: %v", got)
	}
}

func TestMeasureDrift(t *testing.T) {
	r := rand.New(rand.NewPCG(2, 3))
	at := time.Unix(1_700_000_000, 0)
	rows := func(n int, model string, reaction float64, review float64) []store.OracleScore {
		out := make([]store.OracleScore, n)
		for i := range out {
			v := Missing()
			v[FReactionMs] = reaction * math.Exp(0.3*r.NormFloat64())
			v[FHeadshotZ] = r.NormFloat64()
			v[FTrustLevel] = float64(r.IntN(4))
			f, _ := json.Marshal(v)
			s := store.OracleScore{ModelID: model, FeatureVersion: FeatureVersion, Score: 0.05 + 0.03*r.Float64(), Band: store.OracleBandClear,
				Features: string(f), UpdatedAt: at.Add(time.Duration(i) * time.Second)}
			if r.Float64() < review {
				s.Score, s.Band = 0.9, store.OracleBandReview
			}
			out[i] = s
		}
		return out
	}
	same := MeasureDrift(rows(600, "m1", 330, 0.02), rows(600, "m1", 330, 0.02))
	if same.Level != DriftLevelStable || same.Reference != 600 || same.Recent != 600 || same.ModelID != "m1" || len(same.Features) != NumFeatures {
		t.Fatalf("two windows of one population: %+v", same)
	}

	// The game's patch made everybody a third faster: the input the model was fitted to
	// is no longer the input it gets, and the feature that moved is named first.
	moved := MeasureDrift(rows(600, "m1", 330, 0.02), rows(600, "m1", 220, 0.02))
	if moved.Level != DriftLevelDrifted || moved.Features[0].Key != Features[FReactionMs].Key || moved.Features[0].Level != DriftLevelDrifted {
		t.Fatalf("reaction time down a third: level %s, first %+v", moved.Level, moved.Features[0])
	}
	if m := moved.Features[0].Median; m[0] < 300 || m[1] > 250 {
		t.Errorf("medians %v", m)
	}
	if moved.Score.Level != DriftLevelStable {
		t.Errorf("the scores did not move: %+v", moved.Score)
	}

	// Five times as many sessions sent to review: the score distribution says so.
	flagged := MeasureDrift(rows(600, "m1", 330, 0.02), rows(600, "m1", 330, 0.25))
	if flagged.Score.Level == DriftLevelStable || flagged.Review[1] < 5*flagged.Review[0] {
		t.Errorf("review share %v, score %+v", flagged.Review, flagged.Score)
	}

	// Too little to say anything, and scores of another model are not compared.
	if got := MeasureDrift(rows(600, "m1", 330, 0), rows(DriftMinSessions-1, "m1", 220, 0)); got.Level != DriftLevelTooFew || got.Features != nil {
		t.Errorf("199 recent sessions: %+v", got)
	}
	mixed := MeasureDrift(rows(600, "m0", 220, 0), rows(600, "m1", 330, 0))
	if mixed.Level != DriftLevelTooFew || mixed.OtherModel != 600 || mixed.Reference != 0 {
		t.Errorf("reference scored by another model: %+v", mixed)
	}
	if got := MeasureDrift(rows(10, "m1", 330, 0), nil); got.Level != DriftLevelTooFew {
		t.Errorf("no recent sessions: %+v", got)
	}
}
