package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"carthago/backend/internal/oracle"
	"carthago/backend/internal/store"
)

func init() {
	commands["drift"] = command{runDrift, "compare the sessions the model scored lately with those before: scores, bands and every input"}
}

// runDrift reads a gateway's stored scores and reports how the recent ones differ from
// the reference window before them. It reads only; nothing is changed and nothing is sent.
func runDrift(args []string) error {
	fs := flag.NewFlagSet("drift", flag.ExitOnError)
	dbURL := fs.String("database-url", "", "PostgreSQL connection URL (prefer CARTHAGO_DATABASE_URL or -database-url-file)")
	dbURLFile := fs.String("database-url-file", "", "file containing the PostgreSQL connection URL (mode 0600)")
	tenant := fs.String("tenant", "demo", "tenant whose scores to compare")
	recent := fs.Int("recent-days", 7, "the recent window, in days up to now")
	reference := fs.Int("reference-days", 28, "the reference window, in days before the recent one")
	asJSON := fs.Bool("json", false, "write the report as JSON")
	fail := fs.Bool("fail-on-drift", false, "exit with status 3 when the level is \"drifted\", for a scheduled check")
	_ = fs.Parse(args)
	if *recent <= 0 || *reference <= 0 {
		return errors.New("-recent-days and -reference-days must be positive")
	}
	dsn, _, err := store.ResolveDatabaseURL(*dbURL, *dbURLFile)
	if err != nil {
		return err
	}
	if dsn == "" {
		return errors.New("PostgreSQL connection URL required (-database-url, -database-url-file, or CARTHAGO_DATABASE_URL)")
	}
	ctx := context.Background()
	st, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	rows, err := st.ListOracleScores(ctx, *tenant, store.OracleFilter{Limit: store.OracleScoreLimit})
	if err != nil {
		return err
	}
	now := time.Now()
	ref, rec := splitWindows(rows, now, *recent, *reference)
	report := oracle.MeasureDrift(ref, rec)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		writeDrift(os.Stdout, report, *recent, *reference, len(rows) == store.OracleScoreLimit)
	}
	if *fail && report.Level == oracle.DriftLevelDrifted {
		os.Exit(3)
	}
	return nil
}

// splitWindows sorts scores into the recent window (the last recentDays up to now) and
// the reference window (the referenceDays before it). A session has one score row, dated
// when it was last scored.
func splitWindows(rows []store.OracleScore, now time.Time, recentDays, referenceDays int) (reference, recent []store.OracleScore) {
	cut := now.Add(-time.Duration(recentDays) * 24 * time.Hour)
	start := cut.Add(-time.Duration(referenceDays) * 24 * time.Hour)
	for _, s := range rows {
		switch {
		case s.UpdatedAt.After(now) || s.UpdatedAt.Before(start):
		case s.UpdatedAt.Before(cut):
			reference = append(reference, s)
		default:
			recent = append(recent, s)
		}
	}
	return reference, recent
}

func writeDrift(w io.Writer, r oracle.DriftReport, recentDays, referenceDays int, capped bool) {
	fmt.Fprintf(w, "Sessions scored in the last %d days against the %d days before.\n", recentDays, referenceDays)
	fmt.Fprintf(w, "model %s: %d recent, %d reference", r.ModelID, r.Recent, r.Reference)
	if r.OtherModel > 0 {
		fmt.Fprintf(w, ", %d left out (scored by another model or feature version)", r.OtherModel)
	}
	fmt.Fprintln(w)
	if capped {
		fmt.Fprintf(w, "Only the latest %d scores were read; an older reference window may be cut short.\n", store.OracleScoreLimit)
	}
	if r.Level == oracle.DriftLevelTooFew {
		fmt.Fprintf(w, "\nlevel: %s (each window needs %d sessions scored by the same model)\n", r.Level, oracle.DriftMinSessions)
		return
	}
	fmt.Fprintf(w, "\nlevel: %s\n", r.Level)
	fmt.Fprintf(w, "sent to review: %.2f%% before, %.2f%% now; watch: %.2f%% before, %.2f%% now\n\n", 100*r.Review[0], 100*r.Review[1], 100*r.Watch[0], 100*r.Watch[1])
	fmt.Fprintf(w, "%-34s %8s  %-8s %12s %12s %9s %9s\n", "", "PSI", "level", "median then", "median now", "known", "known now")
	line := func(s oracle.Shift) {
		fmt.Fprintf(w, "%-34s %8.3f  %-8s %12.4g %12.4g %8.0f%% %8.0f%%\n", s.Label, s.PSI, s.Level, s.Median[0], s.Median[1], 100*s.Known[0], 100*s.Known[1])
	}
	line(r.Score)
	for _, s := range r.Features {
		line(s)
	}
	fmt.Fprintf(w, "\nPSI below %.2f is called stable, from %.2f drifted. Those are the usual limits for the index, not limits\n", oracle.DriftShifted, oracle.DriftDrifted)
	fmt.Fprintln(w, "measured on this model. A shift means the sessions changed, not that the model is wrong: evaluate it on")
	fmt.Fprintln(w, "labelled sessions (carthago-oracle eval) before trusting or replacing it.")
}
