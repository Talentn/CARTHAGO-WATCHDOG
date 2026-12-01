package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/oracle"
	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

func TestSplitWindows(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	day := 24 * time.Hour
	at := func(d float64) store.OracleScore {
		return store.OracleScore{UpdatedAt: now.Add(-time.Duration(d * float64(day)))}
	}
	ref, rec := splitWindows([]store.OracleScore{at(0), at(6.9), at(7.1), at(34.9), at(35.1), at(-1)}, now, 7, 28)
	if len(rec) != 2 || len(ref) != 2 {
		t.Fatalf("recent %d, reference %d; want 2 and 2: older than both windows and dated in the future are left out", len(rec), len(ref))
	}
}

func TestWriteDrift(t *testing.T) {
	var b bytes.Buffer
	writeDrift(&b, oracle.DriftReport{Level: oracle.DriftLevelTooFew, Recent: 3, Reference: 900, ModelID: "m1"}, 7, 28, false)
	if out := b.String(); !strings.Contains(out, "too few sessions") || strings.Contains(out, "PSI") {
		t.Errorf("too few:\n%s", out)
	}
	b.Reset()
	writeDrift(&b, oracle.DriftReport{Level: oracle.DriftLevelDrifted, Recent: 300, Reference: 900, OtherModel: 4, ModelID: "m1",
		Score:    oracle.Shift{Label: "Oracle score", PSI: 0.02, Level: oracle.DriftLevelStable},
		Features: []oracle.Shift{{Label: "Reaction time", PSI: 0.61, Level: oracle.DriftLevelDrifted, Median: [2]float64{330, 220}, Known: [2]float64{1, 1}}}}, 7, 28, true)
	out := b.String()
	for _, want := range []string{"level: drifted", "Reaction time", "0.610", "4 left out", "Only the latest", "not that the model is wrong"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

// The command against a gateway database: the scores are read back from PostgreSQL with
// their feature vectors and dates, split into the two windows and compared.
func TestDriftReadsAGatewayDatabase(t *testing.T) {
	dsn := pgtest.Schema(t)
	st, err := store.OpenPostgres(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := range 500 {
		v := oracle.Missing()
		at := now.Add(-10 * 24 * time.Hour)
		v[oracle.FReactionMs] = 300 + float64(i%60)
		if i%2 == 1 {
			at, v[oracle.FReactionMs] = now.Add(-time.Hour), 180+float64(i%60)
		}
		features, _ := json.Marshal(v)
		row := &store.OracleScore{TenantID: "t1", SessionID: fmt.Sprintf("s%d", i), PlayerHash: "p", ModelID: "m1", FeatureVersion: oracle.FeatureVersion,
			Score: 0.1, Band: store.OracleBandClear, Signals: "[]", Features: string(features), UpdatedAt: at}
		if err := st.PutOracleScore(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.ListOracleScores(t.Context(), "t1", store.OracleFilter{Limit: store.OracleScoreLimit})
	st.Close()
	if err != nil || len(rows) != 500 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	ref, rec := splitWindows(rows, now, 7, 28)
	r := oracle.MeasureDrift(ref, rec)
	if r.Reference != 250 || r.Recent != 250 || r.Level != oracle.DriftLevelDrifted || r.Features[0].Key != "reaction_time" {
		t.Fatalf("report: %+v", r)
	}
	if err := runDrift([]string{"-database-url", dsn, "-tenant", "t1", "-json"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(store.EnvDatabaseURL, "")
	t.Setenv(store.EnvDatabaseURLFile, "")
	if err := runDrift([]string{"-tenant", "t1"}); err == nil {
		t.Fatal("no database URL, no error")
	}
}
