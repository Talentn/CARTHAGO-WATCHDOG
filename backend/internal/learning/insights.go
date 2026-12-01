package learning

import (
	"context"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/store"
)

// InsightsStore is the read-only slice of the store needed to compute a studio's
// detection intelligence report.
type InsightsStore interface {
	ProposalStore
	ListSessionLabels(ctx context.Context, tenant string, f store.OracleFilter) ([]store.SessionLabel, error)
	ListOracleScores(ctx context.Context, tenant string, f store.OracleFilter) ([]store.OracleScore, error)
	ListOracleVerdicts(ctx context.Context, tenant string, f store.OracleFilter) ([]store.OracleVerdict, error)
	ListEvidence(ctx context.Context, tenant string, f store.EvidenceFilter) ([]store.Evidence, error)
}

// InsightsOptions configures the time windows used for drift analysis in StudioInsights.
type InsightsOptions struct {
	Now           time.Time
	RecentDays    int // default 7
	ReferenceDays int // default 28
}

// MechanismPrecision measures a detection mechanism's real confirmed-cheat precision and
// false-positive rate against the studio's own human-labelled and confirmed-ban sessions.
type MechanismPrecision struct {
	Mechanism         string   `json:"mechanism"`
	Label             string   `json:"label"`
	Rules             []string `json:"rules"`
	SessionsTriggered int      `json:"sessions_triggered"`
	LabeledSessions   int      `json:"labeled_sessions"`
	ConfirmedCheats   int      `json:"confirmed_cheats"`
	ClearedSessions   int      `json:"cleared_sessions"`
	UnsureSessions    int      `json:"unsure_sessions"`
	DecidedCount      int      `json:"decided_count"`
	Precision         float64  `json:"precision"`           // 0..1 when DecidedCount > 0
	FalsePositiveRate float64  `json:"false_positive_rate"` // 0..1 when DecidedCount > 0
}

// ProposalInsight is a ban-learned candidate cheat file with clear studio review counts.
type ProposalInsight struct {
	SHA256          string    `json:"sha256"`
	Names           []string  `json:"names"`
	Signature       string    `json:"signature"`
	DistinctPlayers int       `json:"distinct_players"`
	BannedSessions  int       `json:"banned_sessions"`
	CleanAccounts   int       `json:"clean_accounts"`
	CleanPrevalence float64   `json:"clean_prevalence"`
	BannedShare     float64   `json:"banned_share"`
	TotalSessions   int       `json:"total_sessions"`
	LastSeen        time.Time `json:"last_seen"`
}

// ProposalMeta records the studio baseline context against which proposals were judged.
type ProposalMeta struct {
	MinAccounts      int `json:"min_accounts"`
	Compared         int `json:"compared_accounts"`
	EstablishedClean int `json:"established_clean_accounts"`
}

// CalibrationHealth summarises Oracle-vs-human agreement, false-review rate, and drift
// status from the studio's own reviewer labels and score history.
type CalibrationHealth struct {
	ReviewerLabels    int      `json:"reviewer_labels"`
	BanLabels         int      `json:"ban_labels"`
	Confirmed         int      `json:"confirmed"`
	Cleared           int      `json:"cleared"`
	Unsure            int      `json:"unsure"`
	ReviewDecided     int      `json:"review_decided"`
	ReviewConfirmed   int      `json:"review_confirmed"`
	ReviewCleared     int      `json:"review_cleared"`
	FalseReviewRate   float64  `json:"false_review_rate"`
	ClearDecided      int      `json:"clear_decided"`
	ClearMissed       int      `json:"clear_missed"`
	AnalystEvaluated  int      `json:"analyst_evaluated"`
	AnalystAgreed     int      `json:"analyst_agreed"`
	AgreementRate     float64  `json:"agreement_rate"`
	StubEvaluated     int      `json:"stub_evaluated"`
	StubAgreed        int      `json:"stub_agreed"`
	StubAgreementRate float64  `json:"stub_agreement_rate"`
	AIEvaluated       int      `json:"ai_evaluated"`
	AIAgreed          int      `json:"ai_agreed"`
	AIAgreementRate   float64  `json:"ai_agreement_rate"`
	DriftLevel        string   `json:"drift_level"`
	DriftScorePSI     float64  `json:"drift_score_psi"`
	DriftModelID      string   `json:"drift_model_id,omitempty"`
	DriftRecent       int      `json:"drift_recent"`
	DriftReference    int      `json:"drift_reference"`
	Alerts            []string `json:"alerts,omitempty"`
}

// StudioInsights is the complete detection intelligence snapshot for one tenant.
type StudioInsights struct {
	Tenant       string               `json:"tenant"`
	GeneratedAt  time.Time            `json:"generated_at"`
	Leaderboard  []MechanismPrecision `json:"signal_precision_leaderboard"`
	Proposals    []ProposalInsight    `json:"cheat_proposals"`
	ProposalMeta ProposalMeta         `json:"proposal_meta"`
	Calibration  CalibrationHealth    `json:"calibration_health"`
}

// BuildStudioInsights computes real signal precision, ban-learned cheat proposals, and
// Oracle calibration/agreement/drift health for one tenant. All metrics come strictly
// from stored rows of that tenant.
func BuildStudioInsights(ctx context.Context, st InsightsStore, tenant string, opts InsightsOptions) (*StudioInsights, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	recentDays := opts.RecentDays
	if recentDays <= 0 {
		recentDays = 7
	}
	referenceDays := opts.ReferenceDays
	if referenceDays <= 0 {
		referenceDays = 28
	}

	labels, err := st.ListSessionLabels(ctx, tenant, store.OracleFilter{Limit: store.OracleScoreLimit})
	if err != nil {
		return nil, err
	}
	scores, err := st.ListOracleScores(ctx, tenant, store.OracleFilter{Limit: store.OracleScoreLimit})
	if err != nil {
		return nil, err
	}
	verdicts, err := st.ListOracleVerdicts(ctx, tenant, store.OracleFilter{Limit: store.OracleScoreLimit})
	if err != nil {
		return nil, err
	}
	evidence, err := st.ListEvidence(ctx, tenant, store.EvidenceFilter{MinSeverity: 1, Limit: 1000})
	if err != nil {
		return nil, err
	}
	bans, err := st.ListBans(ctx, tenant, maxBans)
	if err != nil {
		return nil, err
	}
	props, err := FindProposals(ctx, st, tenant)
	if err != nil {
		return nil, err
	}

	out := &StudioInsights{
		Tenant:      tenant,
		GeneratedAt: now,
		ProposalMeta: ProposalMeta{
			MinAccounts:      props.MinAccounts,
			Compared:         props.Compared,
			EstablishedClean: props.EstablishedClean,
		},
	}

	// 1. Proposals enriched with distinct players, banned sessions, and clean prevalence.
	for _, p := range props.List {
		out.Proposals = append(out.Proposals, ProposalInsight{
			SHA256:          p.SHA256,
			Names:           p.Names,
			Signature:       p.Signature,
			DistinctPlayers: p.BannedAccounts,
			BannedSessions:  p.BannedSessions,
			CleanAccounts:   p.CleanAccounts,
			CleanPrevalence: p.CleanPrevalence,
			BannedShare:     p.BannedShare,
			TotalSessions:   p.Sessions,
			LastSeen:        p.LastSeen,
		})
	}

	// 2. Signal Precision Leaderboard across human-labelled & confirmed-ban sessions.
	banByRef := make(map[string]*store.Ban, len(bans))
	sessionOutcome := make(map[string]string, len(labels))
	for i := range bans {
		b := &bans[i]
		banByRef[b.Ref] = b
		if Teaches(b) && b.SessionID != "" {
			sessionOutcome[b.SessionID] = store.LabelConfirmedCheat
		}
	}
	// Human reviewer labels always take precedence over automatic/ban-sourced labels.
	for i := range labels {
		l := &labels[i]
		if store.LabelFromBan(l.Source) {
			if b := banByRef[l.BanRef]; b == nil || !Teaches(b) {
				continue
			}
			if _, exists := sessionOutcome[l.SessionID]; !exists {
				sessionOutcome[l.SessionID] = l.Label
			}
			continue
		}
		sessionOutcome[l.SessionID] = l.Label
	}

	type mechStats struct {
		mech     string
		rules    map[string]bool
		sessions map[string]bool
	}
	mechs := map[string]*mechStats{}
	for i := range evidence {
		e := &evidence[i]
		if e.Bot || e.Severity <= 0 || e.SessionID == "" {
			continue
		}
		if e.Rule == analyzer.RuleDecoyInteraction && e.Source != store.SourceGameplay {
			continue
		}
		info := analyzer.InfoOf(e.Rule)
		if e.Class == store.ClassHealth || e.Class == store.ClassAdvisory || e.Class == store.ClassTrial ||
			info.Class == analyzer.ClassHealth || info.Class == analyzer.ClassAdvisory || info.Class == analyzer.ClassTrial {
			continue
		}
		mech := e.Mechanism
		if mech == "" {
			mech = info.Mechanism
		}
		if mech == "" {
			mech = e.Rule
		}
		if mech == analyzer.MechScanner || mech == analyzer.MechTelem || mech == analyzer.MechAttest || mech == analyzer.MechOracle {
			continue
		}
		ms := mechs[mech]
		if ms == nil {
			ms = &mechStats{mech: mech, rules: map[string]bool{}, sessions: map[string]bool{}}
			mechs[mech] = ms
		}
		if e.Rule != "" {
			ms.rules[e.Rule] = true
		}
		ms.sessions[e.SessionID] = true
	}

	for _, ms := range mechs {
		mp := MechanismPrecision{
			Mechanism:         ms.mech,
			Label:             oracle.MechanismLabel(ms.mech),
			SessionsTriggered: len(ms.sessions),
		}
		for r := range ms.rules {
			mp.Rules = append(mp.Rules, r)
		}
		sort.Strings(mp.Rules)
		for sid := range ms.sessions {
			if outcome, ok := sessionOutcome[sid]; ok {
				mp.LabeledSessions++
				switch outcome {
				case store.LabelConfirmedCheat:
					mp.ConfirmedCheats++
				case store.LabelCleared:
					mp.ClearedSessions++
				case store.LabelUnsure:
					mp.UnsureSessions++
				}
			}
		}
		mp.DecidedCount = mp.ConfirmedCheats + mp.ClearedSessions
		if mp.DecidedCount > 0 {
			mp.Precision = round4(float64(mp.ConfirmedCheats) / float64(mp.DecidedCount))
			mp.FalsePositiveRate = round4(float64(mp.ClearedSessions) / float64(mp.DecidedCount))
		}
		out.Leaderboard = append(out.Leaderboard, mp)
	}
	sort.Slice(out.Leaderboard, func(i, j int) bool {
		a, b := &out.Leaderboard[i], &out.Leaderboard[j]
		aHas, bHas := a.DecidedCount > 0, b.DecidedCount > 0
		if aHas != bHas {
			return aHas
		}
		if aHas && a.Precision != b.Precision {
			return a.Precision > b.Precision
		}
		if aHas && a.FalsePositiveRate != b.FalsePositiveRate {
			return a.FalsePositiveRate < b.FalsePositiveRate
		}
		if a.ConfirmedCheats != b.ConfirmedCheats {
			return a.ConfirmedCheats > b.ConfirmedCheats
		}
		if a.SessionsTriggered != b.SessionsTriggered {
			return a.SessionsTriggered > b.SessionsTriggered
		}
		return a.Mechanism < b.Mechanism
	})

	// 3. Calibration, Reviewer Agreement & Drift Health (human reviewer labels only).
	scoreBySess := make(map[string]*store.OracleScore, len(scores))
	for i := range scores {
		scoreBySess[scores[i].SessionID] = &scores[i]
	}
	verdictBySess := make(map[string]*store.OracleVerdict, len(verdicts))
	for i := range verdicts {
		verdictBySess[verdicts[i].SessionID] = &verdicts[i]
	}

	cal := &out.Calibration
	for i := range labels {
		l := &labels[i]
		if store.LabelFromBan(l.Source) {
			cal.BanLabels++
			continue
		}
		cal.ReviewerLabels++
		switch l.Label {
		case store.LabelConfirmedCheat:
			cal.Confirmed++
		case store.LabelCleared:
			cal.Cleared++
		case store.LabelUnsure:
			cal.Unsure++
		}

		if sc := scoreBySess[l.SessionID]; sc != nil {
			switch sc.Band {
			case store.OracleBandReview:
				if l.Label == store.LabelConfirmedCheat {
					cal.ReviewConfirmed++
					cal.ReviewDecided++
				} else if l.Label == store.LabelCleared {
					cal.ReviewCleared++
					cal.ReviewDecided++
				}
			case store.OracleBandClear:
				if l.Label == store.LabelConfirmedCheat {
					cal.ClearMissed++
					cal.ClearDecided++
				} else if l.Label == store.LabelCleared {
					cal.ClearDecided++
				}
			}
		}

		if l.Label != store.LabelConfirmedCheat && l.Label != store.LabelCleared {
			continue
		}
		vd := verdictBySess[l.SessionID]
		if vd == nil || vd.Status != store.OracleVerdictOK {
			continue
		}
		accused := vd.CheatType != "" && vd.CheatType != analyst.TypeNone && vd.CheatType != analyst.TypeInconclusive
		agreed := (l.Label == store.LabelConfirmedCheat && accused) || (l.Label == store.LabelCleared && !accused)

		cal.AnalystEvaluated++
		if agreed {
			cal.AnalystAgreed++
		}
		if vd.Provider == "stub" {
			cal.StubEvaluated++
			if agreed {
				cal.StubAgreed++
			}
		} else {
			cal.AIEvaluated++
			if agreed {
				cal.AIAgreed++
			}
		}
	}
	if cal.ReviewDecided > 0 {
		cal.FalseReviewRate = round4(float64(cal.ReviewCleared) / float64(cal.ReviewDecided))
	}
	if cal.AnalystEvaluated > 0 {
		cal.AgreementRate = round4(float64(cal.AnalystAgreed) / float64(cal.AnalystEvaluated))
	}
	if cal.StubEvaluated > 0 {
		cal.StubAgreementRate = round4(float64(cal.StubAgreed) / float64(cal.StubEvaluated))
	}
	if cal.AIEvaluated > 0 {
		cal.AIAgreementRate = round4(float64(cal.AIAgreed) / float64(cal.AIEvaluated))
	}

	// Drift check over recent vs reference windows.
	cut := now.Add(-time.Duration(recentDays) * 24 * time.Hour)
	start := cut.Add(-time.Duration(referenceDays) * 24 * time.Hour)
	var refScores, recScores []store.OracleScore
	for _, sc := range scores {
		switch {
		case sc.UpdatedAt.After(now) || sc.UpdatedAt.Before(start):
		case sc.UpdatedAt.Before(cut):
			refScores = append(refScores, sc)
		default:
			recScores = append(recScores, sc)
		}
	}
	drift := oracle.MeasureDrift(refScores, recScores)
	cal.DriftLevel = drift.Level
	cal.DriftScorePSI = drift.Score.PSI
	cal.DriftModelID = drift.ModelID
	cal.DriftRecent = drift.Recent
	cal.DriftReference = drift.Reference

	// Honest, evidence-backed calibration & drift alerts.
	if cal.DriftLevel == oracle.DriftLevelDrifted {
		cal.Alerts = append(cal.Alerts, fmt.Sprintf("Score or input distribution drifted (PSI %.3f); evaluate on labelled sessions before trusting rankings.", cal.DriftScorePSI))
	} else if cal.DriftLevel == oracle.DriftLevelShifted {
		cal.Alerts = append(cal.Alerts, fmt.Sprintf("Score or input distribution shifted (PSI %.3f); monitor reviewer agreement closely.", cal.DriftScorePSI))
	}
	if cal.ReviewDecided >= 10 && cal.FalseReviewRate >= 0.25 {
		cal.Alerts = append(cal.Alerts, fmt.Sprintf("Elevated false-review rate: %.0f%% of review-band sessions (%d of %d) were cleared by reviewers.", 100*cal.FalseReviewRate, cal.ReviewCleared, cal.ReviewDecided))
	}
	if cal.AnalystEvaluated >= 10 && cal.AgreementRate < 0.75 {
		cal.Alerts = append(cal.Alerts, fmt.Sprintf("Oracle analyst agreement with human reviewers is %.0f%% (%d of %d); review disagreements.", 100*cal.AgreementRate, cal.AnalystAgreed, cal.AnalystEvaluated))
	}
	if cal.ClearMissed > 0 {
		cal.Alerts = append(cal.Alerts, fmt.Sprintf("%d confirmed-cheat session(s) scored in the clear band; export labels to evaluate coverage gaps.", cal.ClearMissed))
	}

	return out, nil
}

// Write prints the studio intelligence report as clean plain-text tables.
func (s *StudioInsights) Write(w io.Writer) {
	fmt.Fprintf(w, "Carthago Oracle — Studio Detection Intelligence (tenant %s)\n\n", s.Tenant)

	fmt.Fprintln(w, "Signal Precision Leaderboard (from human-labelled & confirmed-ban sessions):")
	if len(s.Leaderboard) == 0 {
		fmt.Fprintln(w, "  no detection mechanisms recorded yet")
	} else {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "Mechanism\tSessions\tConfirmed\tCleared\tPrecision\tFP rate\tRules")
		for _, m := range s.Leaderboard {
			prec, fp := "—", "—"
			if m.DecidedCount > 0 {
				prec = fmt.Sprintf("%.1f%%", 100*m.Precision)
				fp = fmt.Sprintf("%.1f%%", 100*m.FalsePositiveRate)
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%s\t%s\n",
				m.Label, m.SessionsTriggered, m.ConfirmedCheats, m.ClearedSessions, prec, fp, strings.Join(m.Rules, ", "))
		}
		tw.Flush() // #nosec G104 -- human-readable CLI output
	}

	fmt.Fprintf(w, "\nActionable Cheat Pattern Proposals (%d pending; min banned accounts %d, established clean pool %d):\n",
		len(s.Proposals), s.ProposalMeta.MinAccounts, s.ProposalMeta.EstablishedClean)
	if len(s.Proposals) == 0 {
		fmt.Fprintln(w, "  none pending")
	} else {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "Loaded as\tDistinct players\tBanned sessions\tClean prevalence\tSignature\tSHA-256")
		for _, p := range s.Proposals {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%.2f%%\t%s\t%s\n",
				strings.Join(p.Names, ", "), p.DistinctPlayers, p.BannedSessions, 100*p.CleanPrevalence, p.Signature, p.SHA256[:min(16, len(p.SHA256))]+"...")
		}
		tw.Flush() // #nosec G104 -- human-readable CLI output
	}

	c := &s.Calibration
	fmt.Fprintln(w, "\nCalibration, Reviewer Agreement & Drift Health:")
	fmt.Fprintf(w, "  Reviewer labels: %d (%d confirmed_cheat, %d cleared, %d unsure); ban-sourced labels: %d\n",
		c.ReviewerLabels, c.Confirmed, c.Cleared, c.Unsure, c.BanLabels)
	if c.ReviewDecided > 0 {
		fmt.Fprintf(w, "  False-review rate (cleared in review band): %.1f%% (%d/%d)\n", 100*c.FalseReviewRate, c.ReviewCleared, c.ReviewDecided)
	} else {
		fmt.Fprintln(w, "  False-review rate (cleared in review band): no decided review-band sessions yet")
	}
	if c.AnalystEvaluated > 0 {
		fmt.Fprintf(w, "  Oracle-vs-human agreement: %.1f%% (%d/%d; stub %d/%d, AI %d/%d)\n",
			100*c.AgreementRate, c.AnalystAgreed, c.AnalystEvaluated, c.StubAgreed, c.StubEvaluated, c.AIAgreed, c.AIEvaluated)
	} else {
		fmt.Fprintln(w, "  Oracle-vs-human agreement: no evaluated sessions yet")
	}
	fmt.Fprintf(w, "  Drift status: %s (PSI %.3f; %d recent vs %d reference sessions)\n",
		c.DriftLevel, c.DriftScorePSI, c.DriftRecent, c.DriftReference)
	for _, alert := range c.Alerts {
		fmt.Fprintf(w, "  ALERT: %s\n", alert)
	}
}

func round4(x float64) float64 {
	return math.Round(x*10000) / 10000
}
