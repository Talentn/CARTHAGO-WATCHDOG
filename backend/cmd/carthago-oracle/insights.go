package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"carthago/backend/internal/learning"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/store"
)

func init() {
	commands["insights"] = command{runInsights, "studio detection intelligence: priority triage, toggle watchlist, signal precision, cheat proposals, and calibration health"}
}

type insightsPayload struct {
	Tenant          string                    `json:"tenant"`
	GeneratedAt     time.Time                 `json:"generated_at"`
	PriorityQueue   []oracle.PlayerTrajectory `json:"priority_queue"`
	ToggleWatchlist []oracle.PlayerTrajectory `json:"toggle_watchlist"`
	Insights        *learning.StudioInsights  `json:"insights"`
}

func runInsights(args []string) error {
	fs := flag.NewFlagSet("insights", flag.ExitOnError)
	dbURL := fs.String("database-url", "", "PostgreSQL connection URL (prefer CARTHAGO_DATABASE_URL or -database-url-file)")
	dbURLFile := fs.String("database-url-file", "", "file containing the PostgreSQL connection URL (mode 0600)")
	tenant := fs.String("tenant", "demo", "tenant id")
	recent := fs.Int("recent-days", 7, "recent drift window in days")
	reference := fs.Int("reference-days", 28, "reference drift window in days before the recent window")
	top := fs.Int("top", 15, "maximum priority suspects to show")
	asJSON := fs.Bool("json", false, "write the full intelligence report as JSON")
	fs.Parse(args) // #nosec G104 -- flag.ExitOnError exits on parse failure
	if *recent <= 0 || *reference <= 0 {
		return errors.New("-recent-days and -reference-days must be positive")
	}
	if *top <= 0 {
		*top = 15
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

	payload, err := buildInsightsPayload(ctx, st, *tenant, time.Now().UTC(), *recent, *reference, *top)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	writeInsightsReport(os.Stdout, payload)
	return nil
}

type insightsStore interface {
	learning.InsightsStore
	oracle.TrajectoryStore
}

func buildInsightsPayload(ctx context.Context, st insightsStore, tenant string, now time.Time, recentDays, referenceDays, top int) (*insightsPayload, error) {
	trajs, err := oracle.AnalyzeTenantTrajectories(ctx, st, tenant, now)
	if err != nil {
		return nil, err
	}
	ins, err := learning.BuildStudioInsights(ctx, st, tenant, learning.InsightsOptions{
		Now:           now,
		RecentDays:    recentDays,
		ReferenceDays: referenceDays,
	})
	if err != nil {
		return nil, err
	}
	var queue []oracle.PlayerTrajectory
	for _, t := range trajs {
		if t.TriageTier == oracle.TriageLikelyClean {
			continue
		}
		queue = append(queue, t)
		if len(queue) >= top {
			break
		}
	}
	watch := oracle.ToggleWatchlist(trajs)
	if len(watch) > top {
		watch = watch[:top]
	}
	return &insightsPayload{
		Tenant:          tenant,
		GeneratedAt:     now,
		PriorityQueue:   queue,
		ToggleWatchlist: watch,
		Insights:        ins,
	}, nil
}

func writeInsightsReport(w io.Writer, p *insightsPayload) {
	p.Insights.Write(w)

	fmt.Fprintf(w, "\nPriority Triage Queue (%d suspect(s)):\n", len(p.PriorityQueue))
	if len(p.PriorityQueue) == 0 {
		fmt.Fprintln(w, "  no players currently above likely_clean")
	} else {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "Player\tTier\tPriority\tPattern\tDelta\tMechanisms\tNext action")
		for _, t := range p.PriorityQueue {
			delta := fmt.Sprintf("%+d pts", int(math.Round(100*t.ScoreDelta)))
			if t.ToggleDetected {
				delta = fmt.Sprintf("+%d pts (toggle)", int(math.Round(100*t.ToggleDelta)))
			}
			mechs := "none"
			if len(t.Mechanisms) > 0 {
				labels := make([]string, len(t.Mechanisms))
				for i, m := range t.Mechanisms {
					labels[i] = oracle.MechanismLabel(m)
				}
				mechs = fmt.Sprintf("%d (%s)", t.DistinctMechanisms, strings.Join(labels, ", "))
			}
			fmt.Fprintf(tw, "%s\t%s\t%d/100\t%s\t%s\t%s\t%s\n",
				t.PlayerHash, oracle.TriageTierName(t.TriageTier), t.PriorityScore, oracle.PatternName(t.Pattern), delta, mechs, oracle.NextActionName(t.RecommendedAction))
		}
		tw.Flush() // #nosec G104 -- human-readable CLI output
	}

	fmt.Fprintf(w, "\nToggle & Escalation Watchlist (%d player(s)):\n", len(p.ToggleWatchlist))
	if len(p.ToggleWatchlist) == 0 {
		fmt.Fprintln(w, "  none detected")
	} else {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "Player\tPattern\tBaseline -> Peak\tSessions\tTrust downgrade\tNext action")
		for _, t := range p.ToggleWatchlist {
			trust := "no"
			if t.TrustDowngrade {
				trust = fmt.Sprintf("yes (%d -> %d)", t.PeakTrustLevel, t.LatestTrustLevel)
			}
			fmt.Fprintf(tw, "%s\t%s\t%d -> %d\t%d (%d elevated)\t%s\t%s\n",
				t.PlayerHash, oracle.PatternName(t.Pattern), int(math.Round(100*t.BaselineScore)), int(math.Round(100*t.PeakScore)),
				t.SessionCount, t.ElevatedSessions, trust, oracle.NextActionName(t.RecommendedAction))
		}
		tw.Flush() // #nosec G104 -- human-readable CLI output
	}
}
