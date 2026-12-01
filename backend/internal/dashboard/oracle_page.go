package dashboard

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"

	"carthago/backend/internal/learning"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/store"
)

// sparkBar is one vertical bar in a pure-SVG session trajectory sparkline.
type sparkBar struct {
	X, Y, W, H float64
	Class      string
	Title      string
}

// oracleQueueRow is one player row in the /oracle Priority Triage Queue.
type oracleQueueRow struct {
	T             oracle.PlayerTrajectory
	TierClass     string
	DeltaText     string
	Spark         []sparkBar
	Mechanisms    string
	Why           string
	Caution       string
	TargetSession string
	BlindPending  bool
	Labelled      bool
}

// oracleWatchRow is one player row in the /oracle Toggle & Escalation Watchlist.
type oracleWatchRow struct {
	T             oracle.PlayerTrajectory
	TierClass     string
	BasePct       int
	PeakPct       int
	DeltaPts      int
	TrustChange   string
	TargetSession string
}

// oraclePageData holds all view data for GET /oracle.
type oraclePageData struct {
	Engine        *OracleInfo
	All           bool
	TotalPlayers  int
	PriorityCount int
	ToggleCount   int
	ProposalCount int
	AgreementText string
	DriftLevel    string
	DriftClass    string
	Queue         []oracleQueueRow
	Watchlist     []oracleWatchRow
	Insights      *learning.StudioInsights
	CanAct        bool
}

func triageClass(tier string) string {
	switch tier {
	case oracle.TriageCritical:
		return "review"
	case oracle.TriageHigh:
		return "review"
	case oracle.TriageWatch:
		return "watch"
	default:
		return "clear"
	}
}

func buildSparkBars(points []oracle.SessionPoint) []sparkBar {
	var scored []oracle.SessionPoint
	for _, p := range points {
		if p.Score >= 0 {
			scored = append(scored, p)
		}
	}
	if len(scored) == 0 {
		return nil
	}
	if len(scored) > 8 {
		scored = scored[len(scored)-8:]
	}
	const boxW = 80.0
	const boxH = 18.0
	const gap = 2.0
	n := float64(len(scored))
	barW := math.Min(8.0, (boxW-gap*(n-1))/n)
	startX := boxW - (n*barW + (n-1)*gap)
	if startX < 0 {
		startX = 0
	}
	out := make([]sparkBar, 0, len(scored))
	for i, p := range scored {
		h := math.Max(2.0, math.Round(p.Score*(boxH-2)))
		cls := "sp-clear"
		switch p.Band {
		case store.OracleBandReview:
			cls = "sp-review"
		case store.OracleBandWatch:
			cls = "sp-watch"
		}
		out = append(out, sparkBar{
			X:     math.Round((startX+float64(i)*(barW+gap))*10) / 10,
			Y:     math.Round((boxH-h)*10) / 10,
			W:     math.Round(barW*10) / 10,
			H:     h,
			Class: cls,
			Title: fmt.Sprintf("Session %s: %d/100 (%s)", short(p.SessionID), p.Percent, p.Band),
		})
	}
	return out
}

func (s *Server) oraclePage(w http.ResponseWriter, r *http.Request, tenant string) {
	ctx := r.Context()
	now := s.now()
	all := r.URL.Query().Get("all") == "1"

	trajs, err := oracle.AnalyzeTenantTrajectories(ctx, s.st, tenant, now)
	if err != nil {
		s.fail(w, err)
		return
	}
	ins, err := learning.BuildStudioInsights(ctx, s.st, tenant, learning.InsightsOptions{Now: now})
	if err != nil {
		s.fail(w, err)
		return
	}
	labels, err := s.st.ListSessionLabels(ctx, tenant, store.OracleFilter{Limit: store.OracleScoreLimit})
	if err != nil {
		s.fail(w, err)
		return
	}
	verdicts, err := s.st.ListOracleVerdicts(ctx, tenant, store.OracleFilter{Limit: store.OracleScoreLimit})
	if err != nil {
		s.fail(w, err)
		return
	}
	labelBySess := make(map[string]*store.SessionLabel, len(labels))
	for i := range labels {
		labelBySess[labels[i].SessionID] = &labels[i]
	}
	verdictBySess := make(map[string]*store.OracleVerdict, len(verdicts))
	for i := range verdicts {
		verdictBySess[verdicts[i].SessionID] = &verdicts[i]
	}

	d := oraclePageData{
		Engine:        s.oracle,
		All:           all,
		TotalPlayers:  len(trajs),
		ProposalCount: len(ins.Proposals),
		Insights:      ins,
		DriftLevel:    ins.Calibration.DriftLevel,
		DriftClass:    "clear",
		AgreementText: "—",
	}
	if v, ok := s.CurrentViewer(r); ok {
		d.CanAct = v.Reviewer()
	}
	if ins.Calibration.AnalystEvaluated > 0 {
		d.AgreementText = fmt.Sprintf("%.0f%%", 100*ins.Calibration.AgreementRate)
	}
	switch ins.Calibration.DriftLevel {
	case oracle.DriftLevelDrifted:
		d.DriftClass = "review"
	case oracle.DriftLevelShifted:
		d.DriftClass = "watch"
	}

	watchList := oracle.ToggleWatchlist(trajs)
	d.ToggleCount = len(watchList)

	for i := range trajs {
		t := &trajs[i]
		if t.TriageTier == oracle.TriageCritical || t.TriageTier == oracle.TriageHigh {
			d.PriorityCount++
		}
		if !all && t.TriageTier == oracle.TriageLikelyClean {
			continue
		}
		if len(d.Queue) >= 100 {
			continue
		}
		target := t.HighestSessionID
		if target == "" {
			target = t.LatestSessionID
		}
		lbl := labelBySess[target]
		vd := verdictBySess[target]
		blindPending := isAIOpinion(vd) && vd.Status == store.OracleVerdictOK && !reviewerDecided(lbl)

		row := oracleQueueRow{
			T:             *t,
			TierClass:     triageClass(t.TriageTier),
			Spark:         buildSparkBars(t.Points),
			TargetSession: target,
			BlindPending:  blindPending,
			Labelled:      reviewerDecided(lbl),
		}
		if t.ToggleDetected {
			row.DeltaText = fmt.Sprintf("+%d pts", int(math.Round(100*t.ToggleDelta)))
		} else if t.ScoredSessions >= 2 {
			row.DeltaText = fmt.Sprintf("%+d pts", int(math.Round(100*t.ScoreDelta)))
		} else if t.ScoredSessions == 1 {
			row.DeltaText = fmt.Sprintf("%d/100", int(math.Round(100*t.PeakScore)))
		} else {
			row.DeltaText = "—"
		}
		if len(t.Mechanisms) > 0 {
			names := make([]string, 0, min(3, len(t.Mechanisms)))
			for j := 0; j < len(t.Mechanisms) && j < 3; j++ {
				names = append(names, oracle.MechanismLabel(t.Mechanisms[j]))
			}
			row.Mechanisms = strings.Join(names, ", ")
		}

		// Plain-language deterministic cue (never reveals hidden AI opinions).
		switch {
		case t.ToggleDetected:
			row.Why = fmt.Sprintf("Score jumped +%d pts over clean baseline (%d → %d/100).",
				int(math.Round(100*t.ToggleDelta)), int(math.Round(100*t.BaselineScore)), int(math.Round(100*t.PeakScore)))
		case t.IntegritySessions > 0:
			row.Why = fmt.Sprintf("Client integrity finding(s) across %d session(s).", t.IntegritySessions)
		case t.PersistentRisk:
			row.Why = fmt.Sprintf("Elevated in %d of %d sessions (peak %d/100).", t.ElevatedSessions, t.SessionCount, int(math.Round(100*t.PeakScore)))
		case t.ElevatedSessions == 1:
			row.Why = fmt.Sprintf("Single elevated session (peak %d/100).", int(math.Round(100*t.PeakScore)))
		default:
			row.Why = "No actionable anomaly."
		}
		switch {
		case t.Pattern == oracle.PatternSingleSpike && t.IntegritySessions == 0:
			row.Caution = "Single-session spike only — watch before acting."
		case t.SessionCount <= 1 && t.IntegritySessions == 0:
			row.Caution = "Low sample count (1 session)."
		case t.IntegritySessions == 0 && t.ElevatedSessions > 0:
			row.Caution = "Behavioural signals only — human review required."
		case t.TrustDowngrade && t.ElevatedSessions == 0:
			row.Caution = "Trust dropped without behavioural corroboration."
		}
		d.Queue = append(d.Queue, row)
	}

	for i := range watchList {
		if i >= 25 {
			break
		}
		t := &watchList[i]
		target := t.LatestSessionID
		if target == "" {
			target = t.HighestSessionID
		}
		trustChange := "No change"
		if t.TrustDowngrade {
			trustChange = trustName(t.PeakTrustLevel) + " → " + trustName(t.LatestTrustLevel)
			if t.DMAProtectionDropped {
				trustChange += " (IOMMU dropped)"
			}
		} else if t.DMAProtectionDropped {
			trustChange = "DMA Protection (IOMMU) dropped"
		}
		d.Watchlist = append(d.Watchlist, oracleWatchRow{
			T:             *t,
			TierClass:     triageClass(t.TriageTier),
			BasePct:       int(math.Round(100 * t.BaselineScore)),
			PeakPct:       int(math.Round(100 * t.PeakScore)),
			DeltaPts:      int(math.Round(100 * math.Max(t.ToggleDelta, t.ScoreDelta))),
			TrustChange:   trustChange,
			TargetSession: target,
		})
	}

	s.render(w, http.StatusOK, "oracle_page", page{
		Title:  "Carthago Oracle",
		Nav:    "oracle",
		Tenant: tenant,
		Data:   d,
	})
}

// playerTrajectoryFor computes one player's cross-match trajectory from stored rows.
func (s *Server) playerTrajectoryFor(ctx context.Context, tenant, hash string) (*oracle.PlayerTrajectory, error) {
	sessions, err := s.st.ListSessions(ctx, tenant, store.SessionFilter{PlayerHash: hash, Limit: 100})
	if err != nil {
		return nil, err
	}
	scores, err := s.st.ListOracleScores(ctx, tenant, store.OracleFilter{PlayerHash: hash, Limit: 100})
	if err != nil {
		return nil, err
	}
	evs, err := s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{PlayerHash: hash, MinSeverity: 1, Limit: 300})
	if err != nil {
		return nil, err
	}
	if len(sessions) == 0 && len(scores) == 0 && len(evs) == 0 {
		return nil, nil
	}
	tr := oracle.AnalyzePlayerTrajectory(oracle.TrajectoryInput{
		PlayerHash: hash,
		Sessions:   sessions,
		Scores:     scores,
		Evidence:   evs,
		Now:        s.now(),
	})
	return &tr, nil
}
