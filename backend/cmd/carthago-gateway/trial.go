package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

// trialFlags are the two flags that decide which rules run flag-only.
type trialFlags struct{ trial, promote *string }

func trialFlagSet(fs *flag.FlagSet) trialFlags {
	return trialFlags{
		trial:   fs.String("trial-rules", "", "comma-separated rules that run flag-only: their evidence is recorded with what the rule found and counts for nothing (no risk, no notice, no kick, no part in a ban decision). `carthago-gateway trial report` compares them with the rules that count"),
		promote: fs.String("promote-rules", "", "comma-separated rules to take off trial: a rule that is new starts flag-only ("+trialList()+"), and counts only once it is named here"),
	}
}

func trialList() string {
	if len(analyzer.TrialByDefault) == 0 {
		return "none at present"
	}
	var names []string
	for r := range analyzer.TrialByDefault {
		names = append(names, r)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// trialRules is the set of rules on trial: the ones that start there, without the
// promoted ones, with the ones the operator named. A name that is not a rule the pipeline
// writes is refused, so that a misspelt rule is not silently left counting.
func trialRules(trial, promote string) (map[string]bool, error) {
	out := map[string]bool{}
	for r := range analyzer.TrialByDefault {
		out[r] = true
	}
	split := func(s string) []string {
		var names []string
		for _, n := range strings.Split(s, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
		return names
	}
	for _, r := range split(promote) {
		if !analyzer.TrialByDefault[r] {
			return nil, fmt.Errorf("-promote-rules %q: not a rule that starts on trial (%s)", r, trialList())
		}
		delete(out, r)
	}
	for _, r := range split(trial) {
		if !analyzer.Triable(r) {
			return nil, fmt.Errorf("-trial-rules %q: not a rule that can be put on trial; the rules of the economy ledger, of the driver list and of the Oracle cannot, and the others are listed in docs/detection-validation.md", r)
		}
		out[r] = true
	}
	return out, nil
}

const trialUsage = `usage:
  carthago-gateway trial report -tenant ID [-days N] [-data DIR]

What the rules on trial would have done. A rule on trial (-trial-rules, and every rule
that is new until it is named in -promote-rules) is recorded flag-only: its evidence
counts for nothing. The report lists, per rule, how often it fired, about how many
players, and how many of those players the rules that count had flagged anyway. A rule
that mostly fires on players nothing else points at is either finding what the others
miss or is wrong; a person has to look before it is promoted.

The command reads the gateway's database directly, running or not.
`

// trialCommand runs "carthago-gateway trial ...".
func trialCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "report" {
		fmt.Fprint(stderr, trialUsage)
		return 2
	}
	fs := flag.NewFlagSet("trial report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data", "gateway-data", "the gateway's data directory")
	tenant := fs.String("tenant", "", "tenant id of the studio")
	days := fs.Int("days", 30, "how far back to look")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "carthago-gateway trial:", err)
		return 1
	}
	if *tenant == "" {
		return fail(errors.New("-tenant is required"))
	}
	dbPath := filepath.Join(*dataDir, "gateway.db")
	if _, err := os.Stat(dbPath); err != nil {
		return fail(fmt.Errorf("no gateway database at %s: give -data the data directory the gateway runs with", dbPath))
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return fail(err)
	}
	defer st.Close()
	rows, err := trialReport(context.Background(), st, *tenant, time.Now().Add(-time.Duration(*days)*24*time.Hour))
	if err != nil {
		return fail(err)
	}
	writeTrialReport(stdout, rows, *days)
	return 0
}

// trialRow is one rule's line of the report.
type trialRow struct {
	Rule    string
	Why     string
	Rows    int
	Players int
	// Flagged are the players among them whose risk from the rules that count is at or
	// above the flagging line.
	Flagged int
	// WouldBe counts the rows by the severity the rule gave them.
	WouldBe map[string]int
	// Capped: the store returned as many rows as it gives at once, so there may be more.
	Capped bool
}

const trialReportLimit = 1000

func trialReport(ctx context.Context, st store.EvidenceStore, tenant string, since time.Time) ([]trialRow, error) {
	evs, err := st.ListEvidence(ctx, tenant, store.EvidenceFilter{Class: store.ClassTrial, Limit: trialReportLimit})
	if err != nil {
		return nil, err
	}
	flagged := map[string]bool{}
	players, err := st.ListPlayers(ctx, tenant, store.PlayerFilter{FlaggedOnly: true, Limit: 1000})
	if err != nil {
		return nil, err
	}
	for _, p := range players {
		flagged[p.PlayerHash] = true
	}
	byRule := map[string]*trialRow{}
	seen := map[string]map[string]bool{}
	for i := range evs {
		e := &evs[i]
		if e.ObservedAt.Before(since) || e.Bot {
			continue
		}
		why, sev, _ := provenance.TrialOf(e)
		r := byRule[e.Rule]
		if r == nil {
			r = &trialRow{Rule: e.Rule, Why: why, WouldBe: map[string]int{}, Capped: len(evs) == trialReportLimit}
			byRule[e.Rule], seen[e.Rule] = r, map[string]bool{}
		}
		r.Rows++
		r.WouldBe[sev]++
		if !seen[e.Rule][e.PlayerHash] {
			seen[e.Rule][e.PlayerHash] = true
			r.Players++
			if flagged[e.PlayerHash] {
				r.Flagged++
			}
		}
	}
	out := make([]trialRow, 0, len(byRule))
	for _, r := range byRule {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out, nil
}

func writeTrialReport(w io.Writer, rows []trialRow, days int) {
	if len(rows) == 0 {
		fmt.Fprintf(w, "no flag-only evidence in the last %d days\n", days)
		return
	}
	fmt.Fprintf(w, "flag-only evidence of the last %d days (it counted for nothing)\n\n", days)
	fmt.Fprintf(w, "%-24s %6s %8s %22s  %s\n", "rule", "rows", "players", "flagged by other rules", "would have been")
	for _, r := range rows {
		var sev []string
		for _, s := range []string{"critical", "high", "medium", "low", "info"} {
			if n := r.WouldBe[s]; n > 0 {
				sev = append(sev, fmt.Sprintf("%d %s", n, s))
			}
		}
		more := ""
		if r.Capped {
			more = fmt.Sprintf(" (only the latest %d rows were read)", trialReportLimit)
		}
		fmt.Fprintf(w, "%-24s %6d %8d %15d of %-3d  %s%s\n", r.Rule, r.Rows, r.Players, r.Flagged, r.Players, strings.Join(sev, ", "), more)
	}
}
