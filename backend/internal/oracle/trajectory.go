package oracle

import (
	"context"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

// Triage tiers ordered from highest to lowest reviewer urgency. All tiers are strictly
// advisory and never trigger automatic enforcement.
const (
	TriageCritical    = "critical_review"
	TriageHigh        = "high_review"
	TriageWatch       = "watch"
	TriageLikelyClean = "likely_clean"
)

// Recommended next actions for human moderators. None of these actions execute
// automatically.
const (
	NextReviewForBan = "review_for_ban"
	NextShadowPool   = "shadow_pool_candidate"
	NextKeepWatching = "keep_watching"
	NextClear        = "clear"
)

// Cross-match behavioural patterns recognised across a player's session history.
const (
	PatternToggle      = "toggle_spike"
	PatternPersistent  = "persistent_elevated"
	PatternEscalating  = "escalating"
	PatternSingleSpike = "single_session_spike"
	PatternStableClean = "stable_clean"
)

// TrajectoryStore is the read-only slice of the store needed to analyse a tenant's
// cross-match player trajectories. It cannot modify sessions, bans or evidence.
type TrajectoryStore interface {
	ListSessions(ctx context.Context, tenant string, f store.SessionFilter) ([]store.SessionRow, error)
	ListOracleScores(ctx context.Context, tenant string, f store.OracleFilter) ([]store.OracleScore, error)
	ListEvidence(ctx context.Context, tenant string, f store.EvidenceFilter) ([]store.Evidence, error)
}

// TrajectoryInput holds one player's multi-session history for cross-match analysis.
type TrajectoryInput struct {
	PlayerHash string
	Sessions   []store.SessionRow
	Scores     []store.OracleScore
	Evidence   []store.Evidence
	Now        time.Time
}

// SessionPoint is one chronological session in a player's trajectory.
type SessionPoint struct {
	SessionID     string    `json:"session_id"`
	MatchID       string    `json:"match_id,omitempty"`
	At            time.Time `json:"at"`
	Score         float64   `json:"score"`   // 0..1, or -1 when unscored
	Percent       int       `json:"percent"` // 0..100, or -1 when unscored
	Band          string    `json:"band"`    // clear, watch, review, or ""
	TrustLevel    uint32    `json:"trust_level"`
	DMAProtection bool      `json:"dma_protection,omitempty"`
	MaxSeverity   int       `json:"max_severity"` // -1 when none
	EvidenceCount int       `json:"evidence_count"`
	Integrity     bool      `json:"integrity"`
}

// PlayerTrajectory summarises a player's multi-session risk trajectory, toggle detection,
// cross-match corroboration and deterministic triage recommendation.
type PlayerTrajectory struct {
	PlayerHash           string         `json:"player_hash"`
	SessionCount         int            `json:"session_count"`
	ScoredSessions       int            `json:"scored_sessions"`
	ElevatedSessions     int            `json:"elevated_sessions"`
	ReviewSessions       int            `json:"review_sessions"`
	CleanSessions        int            `json:"clean_sessions"`
	BaselineScore        float64        `json:"baseline_score"`
	RecentScore          float64        `json:"recent_score"`
	PeakScore            float64        `json:"peak_score"`
	ScoreDelta           float64        `json:"score_delta"`
	ToggleDetected       bool           `json:"toggle_detected"`
	ToggleDelta          float64        `json:"toggle_delta"`
	PersistentRisk       bool           `json:"persistent_risk"`
	Pattern              string         `json:"pattern"`
	DistinctMechanisms   int            `json:"distinct_mechanisms"`
	Mechanisms           []string       `json:"mechanisms,omitempty"`
	DistinctRules        int            `json:"distinct_rules"`
	RepeatedFindings     []string       `json:"repeated_findings,omitempty"`
	RepeatedModules      []string       `json:"repeated_modules,omitempty"`
	IntegritySessions    int            `json:"integrity_sessions"`
	MaxSeverity          int            `json:"max_severity"`
	TrustDowngrade       bool           `json:"trust_downgrade"`
	PeakTrustLevel       uint32         `json:"peak_trust_level"`
	LatestTrustLevel     uint32         `json:"latest_trust_level"`
	DMAProtectionSeen    bool           `json:"dma_protection_seen,omitempty"`
	LatestDMAProtection  bool           `json:"latest_dma_protection,omitempty"`
	DMAProtectionDropped bool           `json:"dma_protection_dropped,omitempty"`
	PriorityScore        int            `json:"priority_score"`
	TriageTier           string         `json:"triage_tier"`
	RecommendedAction    string         `json:"recommended_action"`
	LatestSessionID      string         `json:"latest_session_id,omitempty"`
	HighestSessionID     string         `json:"highest_session_id,omitempty"`
	LastSeen             time.Time      `json:"last_seen"`
	Points               []SessionPoint `json:"points,omitempty"`
}

var mechanismLabels = map[string]string{
	analyzer.MechModules:  "Module integrity",
	analyzer.MechCode:     "Code integrity",
	analyzer.MechMemory:   "Memory & threads",
	analyzer.MechHandles:  "Process handles",
	analyzer.MechWindows:  "Overlay windows",
	analyzer.MechDebug:    "Debugger detection",
	analyzer.MechClock:    "Clock integrity",
	analyzer.MechInput:    "Input authenticity",
	analyzer.MechDrivers:  "Kernel drivers",
	analyzer.MechLedger:   "Economy ledger",
	analyzer.MechGameplay: "Gameplay analysis",
	analyzer.MechYara:     "YARA signature",
	analyzer.MechScanner:  "Scanner health",
	analyzer.MechTelem:    "Telemetry link",
	analyzer.MechAttest:   "Device attestation",
}

// MechanismLabel returns a human-readable studio label for a detection mechanism.
func MechanismLabel(mech string) string {
	if label, ok := mechanismLabels[mech]; ok {
		return label
	}
	if mech == "" {
		return "Other"
	}
	parts := strings.Split(mech, "_")
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

// TriageTierName returns a display label for a triage tier.
func TriageTierName(tier string) string {
	switch tier {
	case TriageCritical:
		return "Critical review"
	case TriageHigh:
		return "High review"
	case TriageWatch:
		return "Watch"
	case TriageLikelyClean:
		return "Likely clean"
	default:
		return "Unknown"
	}
}

// NextActionName returns a display label for a recommended next action.
func NextActionName(action string) string {
	switch action {
	case NextReviewForBan:
		return "Review for ban"
	case NextShadowPool:
		return "Shadow pool candidate"
	case NextKeepWatching:
		return "Keep watching"
	case NextClear:
		return "Clear"
	default:
		return "Unknown"
	}
}

// PatternName returns a display label for a cross-match trajectory pattern.
func PatternName(pattern string) string {
	switch pattern {
	case PatternToggle:
		return "Toggle spike"
	case PatternPersistent:
		return "Persistent elevated"
	case PatternEscalating:
		return "Escalating"
	case PatternSingleSpike:
		return "Single-session spike"
	case PatternStableClean:
		return "Stable clean"
	default:
		return "Unknown"
	}
}

// isCheatingMechanism reports whether an evidence row represents a cheating or
// environment detection mechanism rather than scanner/telemetry/attestation health.
func isCheatingMechanism(e *store.Evidence) bool {
	if e.Bot || e.Severity <= 0 {
		return false
	}
	if e.Rule == analyzer.RuleDecoyInteraction && e.Source != store.SourceGameplay {
		return false
	}
	if e.Class == store.ClassHealth || e.Class == store.ClassAdvisory || e.Class == store.ClassTrial {
		return false
	}
	info := analyzer.InfoOf(e.Rule)
	if info.Class == analyzer.ClassHealth || info.Class == analyzer.ClassAdvisory || info.Class == analyzer.ClassTrial {
		return false
	}
	mech := evidenceMechanism(e)
	switch mech {
	case analyzer.MechScanner, analyzer.MechTelem, analyzer.MechAttest, analyzer.MechOracle:
		return false
	}
	return true
}

func evidenceMechanism(e *store.Evidence) string {
	if e.Mechanism != "" {
		return e.Mechanism
	}
	if info := analyzer.InfoOf(e.Rule); info.Mechanism != "" {
		return info.Mechanism
	}
	return e.Rule
}

func extractModuleName(raw string) string {
	if raw == "" {
		return ""
	}
	var payload struct {
		Detail string `json:"detail"`
		Module string `json:"module"`
	}
	if json.Unmarshal([]byte(raw), &payload) != nil {
		return ""
	}
	name := strings.TrimSpace(payload.Detail)
	if name == "" {
		name = strings.TrimSpace(payload.Module)
	}
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// AnalyzePlayerTrajectory evaluates a single player's multi-session history and produces
// cross-match toggle detection, corroboration counts, and a deterministic triage ranking.
func AnalyzePlayerTrajectory(in TrajectoryInput) PlayerTrajectory {
	now := in.Now
	out := PlayerTrajectory{
		PlayerHash:        in.PlayerHash,
		MaxSeverity:       -1,
		Pattern:           PatternStableClean,
		TriageTier:        TriageLikelyClean,
		RecommendedAction: NextClear,
	}

	type sessAgg struct {
		point    SessionPoint
		hasSess  bool
		hasScore bool
	}
	bySess := map[string]*sessAgg{}
	getSess := func(id string) *sessAgg {
		a := bySess[id]
		if a == nil {
			a = &sessAgg{point: SessionPoint{SessionID: id, Score: -1, Percent: -1, MaxSeverity: -1}}
			bySess[id] = a
		}
		return a
	}

	for i := range in.Sessions {
		s := &in.Sessions[i]
		a := getSess(s.SessionID)
		a.hasSess = true
		a.point.At = s.CreatedAt
		a.point.TrustLevel = s.TrustLevel
		a.point.DMAProtection = s.AttestFlags&protocol.FlagDMAProtection != 0
		if s.CreatedAt.After(out.LastSeen) {
			out.LastSeen = s.CreatedAt
		}
	}

	for i := range in.Scores {
		sc := &in.Scores[i]
		a := getSess(sc.SessionID)
		a.hasScore = true
		a.point.Score = sc.Score
		a.point.Percent = int(math.Round(100 * sc.Score))
		a.point.Band = sc.Band
		if sc.MatchID != "" {
			a.point.MatchID = sc.MatchID
		}
		if a.point.At.IsZero() {
			a.point.At = sc.UpdatedAt
		}
		if sc.UpdatedAt.After(out.LastSeen) {
			out.LastSeen = sc.UpdatedAt
		}
	}

	mechSet := map[string]bool{}
	ruleSessions := map[string]map[string]bool{}
	modSessions := map[string]map[string]bool{}
	integritySessions := map[string]bool{}

	for i := range in.Evidence {
		e := &in.Evidence[i]
		if e.Bot || e.Severity <= 0 {
			continue
		}
		if !now.IsZero() && e.Expired(now) {
			continue
		}
		if !isCheatingMechanism(e) {
			continue
		}
		sid := e.SessionID
		if sid == "" {
			sid = "ev-unlinked"
		}
		a := getSess(sid)
		if a.point.At.IsZero() {
			a.point.At = e.ObservedAt
		}
		if e.ObservedAt.After(out.LastSeen) {
			out.LastSeen = e.ObservedAt
		}
		a.point.EvidenceCount++
		if e.Severity > a.point.MaxSeverity {
			a.point.MaxSeverity = e.Severity
		}
		if e.Severity > out.MaxSeverity {
			out.MaxSeverity = e.Severity
		}
		if e.Integrity && e.Severity >= int(analyzer.SeverityMedium) {
			a.point.Integrity = true
			integritySessions[sid] = true
		}

		mech := evidenceMechanism(e)
		if mech != "" {
			mechSet[mech] = true
		}
		if e.Rule != "" {
			if ruleSessions[e.Rule] == nil {
				ruleSessions[e.Rule] = map[string]bool{}
			}
			ruleSessions[e.Rule][sid] = true
		}
		if e.Source == store.SourceClient && (mech == analyzer.MechModules || e.Rule == "known_cheat" || e.Rule == "foreign_module" || e.Rule == "renderer_replaced" || e.Rule == "module_signature") {
			if mod := extractModuleName(e.Raw); mod != "" {
				if modSessions[mod] == nil {
					modSessions[mod] = map[string]bool{}
				}
				modSessions[mod][sid] = true
			}
		}
	}

	points := make([]SessionPoint, 0, len(bySess))
	for _, a := range bySess {
		points = append(points, a.point)
	}
	sort.Slice(points, func(i, j int) bool {
		if !points[i].At.Equal(points[j].At) {
			return points[i].At.Before(points[j].At)
		}
		return points[i].SessionID < points[j].SessionID
	})

	out.Points = points
	out.SessionCount = len(points)
	out.IntegritySessions = len(integritySessions)

	var scored []SessionPoint
	var highSessions int
	var minScore float64 = 1.0
	var peakTrust uint32
	hasRealSession := false

	for i := range points {
		p := &points[i]
		if bySess[p.SessionID].hasSess {
			if !hasRealSession || p.TrustLevel > peakTrust {
				peakTrust = p.TrustLevel
			}
			hasRealSession = true
			out.LatestTrustLevel = p.TrustLevel
			if p.DMAProtection {
				out.DMAProtectionSeen = true
			}
			out.LatestDMAProtection = p.DMAProtection
		}
		out.LatestSessionID = p.SessionID

		elevated := p.Band == store.OracleBandWatch || p.Band == store.OracleBandReview || p.MaxSeverity >= int(analyzer.SeverityMedium)
		if elevated {
			out.ElevatedSessions++
		}
		if p.Band == store.OracleBandReview {
			out.ReviewSessions++
		}
		if p.Score >= 0 {
			scored = append(scored, *p)
			if p.Score > out.PeakScore {
				out.PeakScore = p.Score
				out.HighestSessionID = p.SessionID
			}
			if p.Score < minScore {
				minScore = p.Score
			}
			if p.Score <= 0.25 && p.Band == store.OracleBandClear && p.MaxSeverity < int(analyzer.SeverityMedium) {
				out.CleanSessions++
			}
			if p.Band == store.OracleBandReview || p.Score >= 0.65 {
				highSessions++
			}
		}
	}
	if out.HighestSessionID == "" && len(points) > 0 {
		out.HighestSessionID = out.LatestSessionID
	}

	out.ScoredSessions = len(scored)
	out.PeakTrustLevel = peakTrust
	if hasRealSession && len(in.Sessions) >= 2 && out.PeakTrustLevel > out.LatestTrustLevel && out.PeakTrustLevel >= 2 {
		out.TrustDowngrade = true
	}
	if hasRealSession && len(in.Sessions) >= 2 && out.DMAProtectionSeen && !out.LatestDMAProtection {
		out.DMAProtectionDropped = true
	}

	for m := range mechSet {
		out.Mechanisms = append(out.Mechanisms, m)
	}
	sort.Strings(out.Mechanisms)
	out.DistinctMechanisms = len(out.Mechanisms)
	out.DistinctRules = len(ruleSessions)

	for r, ss := range ruleSessions {
		if len(ss) >= 2 {
			out.RepeatedFindings = append(out.RepeatedFindings, r)
		}
	}
	sort.Strings(out.RepeatedFindings)

	for mod, ss := range modSessions {
		if len(ss) >= 2 {
			out.RepeatedModules = append(out.RepeatedModules, mod)
		}
	}
	sort.Strings(out.RepeatedModules)

	// Cross-match baseline vs recent score trajectory & toggle detection.
	var recentPeak float64
	if n := len(scored); n == 1 {
		out.BaselineScore = round3(scored[0].Score)
		out.RecentScore = round3(scored[0].Score)
		recentPeak = scored[0].Score
	} else if n >= 2 {
		recentCount := 1
		if n >= 4 {
			recentCount = min(2, n/2)
		}
		early := scored[:n-recentCount]
		recent := scored[n-recentCount:]

		earlyVals := make([]float64, len(early))
		for i, p := range early {
			earlyVals[i] = p.Score
		}
		sort.Float64s(earlyVals)
		out.BaselineScore = round3(medianSorted(earlyVals))

		sumRecent := 0.0
		for _, p := range recent {
			sumRecent += p.Score
			if p.Score > recentPeak {
				recentPeak = p.Score
			}
		}
		out.RecentScore = round3(sumRecent / float64(len(recent)))
		out.ScoreDelta = round3(out.RecentScore - out.BaselineScore)
		if jump := recentPeak - out.BaselineScore; jump > 0 {
			out.ToggleDelta = round3(jump)
		}

		// Classic toggle: clean early baseline followed by sharp recent spike.
		if out.BaselineScore <= 0.30 && out.ToggleDelta >= 0.40 && recentPeak >= 0.55 {
			out.ToggleDetected = true
		}
		// Intermittent toggle: alternates between clean sessions and high-risk sessions.
		if !out.ToggleDetected && out.CleanSessions >= 1 && highSessions >= 1 {
			spread := out.PeakScore - minScore
			if spread >= 0.45 && (recentPeak >= 0.55 || highSessions >= 2) {
				out.ToggleDetected = true
				if spread > out.ToggleDelta {
					out.ToggleDelta = round3(spread)
				}
			}
		}
	}

	out.PersistentRisk = out.ElevatedSessions >= 2 && (out.ReviewSessions >= 2 || out.RecentScore >= 0.55 || out.IntegritySessions >= 2 || len(out.RepeatedFindings) > 0)

	// Classify trajectory pattern.
	switch {
	case out.ToggleDetected:
		out.Pattern = PatternToggle
	case out.PersistentRisk && out.ScoreDelta >= 0.25 && out.ScoredSessions >= 3:
		out.Pattern = PatternEscalating
	case out.PersistentRisk:
		out.Pattern = PatternPersistent
	case out.ScoredSessions >= 3 && out.ScoreDelta >= 0.25 && out.RecentScore >= 0.40:
		out.Pattern = PatternEscalating
	case out.ElevatedSessions == 1:
		out.Pattern = PatternSingleSpike
	default:
		out.Pattern = PatternStableClean
	}

	// Deterministic Priority Score (0..100).
	pts := 0.0
	if out.ScoredSessions > 0 {
		recentEff := out.RecentScore
		if out.ToggleDetected && recentPeak > recentEff {
			recentEff = recentPeak
		}
		pts += 22.0*out.PeakScore + 13.0*recentEff
	}
	switch {
	case out.ElevatedSessions >= 3:
		pts += 16
	case out.ElevatedSessions == 2:
		pts += 10
	}
	if out.ReviewSessions >= 2 {
		pts += 4
	}
	switch {
	case out.DistinctMechanisms >= 3:
		pts += 20
	case out.DistinctMechanisms == 2:
		pts += 12
	case out.DistinctMechanisms == 1:
		pts += 4
	}
	if out.IntegritySessions >= 1 {
		switch {
		case out.MaxSeverity >= int(analyzer.SeverityCritical):
			pts += 20
		case out.MaxSeverity >= int(analyzer.SeverityHigh):
			pts += 15
		case out.MaxSeverity >= int(analyzer.SeverityMedium):
			pts += 8
		}
	}
	if out.ToggleDetected {
		if out.DistinctMechanisms >= 2 || out.ElevatedSessions >= 2 || recentPeak >= 0.75 {
			pts += 12
		} else {
			pts += 6
		}
	}
	if out.TrustDowngrade && (out.ElevatedSessions >= 1 || out.DistinctMechanisms >= 1) {
		pts += 5
	} else if out.DMAProtectionDropped && (out.ElevatedSessions >= 1 || out.DistinctMechanisms >= 1) {
		pts += 3
	}
	if len(out.RepeatedFindings) > 0 || len(out.RepeatedModules) > 0 {
		pts += 5
	}

	scoreInt := int(math.Round(pts))
	// Single-session fairness cap: an isolated behavioral spike with no integrity finding
	// and fewer than 2 corroborating mechanisms never escalates past Watch.
	if out.SessionCount <= 1 && out.IntegritySessions == 0 && out.DistinctMechanisms < 2 && scoreInt > 49 {
		scoreInt = 49
	}
	if scoreInt < 0 {
		scoreInt = 0
	}
	if scoreInt > 100 {
		scoreInt = 100
	}
	out.PriorityScore = scoreInt

	strongIntegrity := out.IntegritySessions >= 1 && out.MaxSeverity >= int(analyzer.SeverityHigh)
	corroboratedCritical := out.IntegritySessions >= 1 && out.MaxSeverity >= int(analyzer.SeverityCritical) && (out.DistinctMechanisms >= 2 || out.ReviewSessions >= 1)

	switch {
	case out.PriorityScore >= 80 || corroboratedCritical:
		out.TriageTier = TriageCritical
		if strongIntegrity || (out.DistinctMechanisms >= 2 && out.ElevatedSessions >= 2) {
			out.RecommendedAction = NextReviewForBan
		} else {
			out.RecommendedAction = NextShadowPool
		}
	case out.PriorityScore >= 55:
		out.TriageTier = TriageHigh
		if strongIntegrity {
			out.RecommendedAction = NextReviewForBan
		} else {
			out.RecommendedAction = NextShadowPool
		}
	case out.PriorityScore >= 25 || out.ElevatedSessions >= 1 || out.ToggleDetected:
		out.TriageTier = TriageWatch
		out.RecommendedAction = NextKeepWatching
	default:
		out.TriageTier = TriageLikelyClean
		out.RecommendedAction = NextClear
	}

	return out
}

// AnalyzeTenantTrajectories loads sessions, Oracle scores and evidence for one tenant and
// computes cross-match trajectories for every non-bot player, ranked by PriorityScore.
func AnalyzeTenantTrajectories(ctx context.Context, st TrajectoryStore, tenant string, now time.Time) ([]PlayerTrajectory, error) {
	sessions, err := st.ListSessions(ctx, tenant, store.SessionFilter{Limit: 1000})
	if err != nil {
		return nil, err
	}
	scores, err := st.ListOracleScores(ctx, tenant, store.OracleFilter{Limit: store.OracleScoreLimit})
	if err != nil {
		return nil, err
	}
	evidence, err := st.ListEvidence(ctx, tenant, store.EvidenceFilter{MinSeverity: 1, Limit: 1000})
	if err != nil {
		return nil, err
	}

	byPlayer := map[string]*TrajectoryInput{}
	get := func(hash string) *TrajectoryInput {
		in := byPlayer[hash]
		if in == nil {
			in = &TrajectoryInput{PlayerHash: hash, Now: now}
			byPlayer[hash] = in
		}
		return in
	}
	for i := range sessions {
		if h := sessions[i].PlayerHash; h != "" {
			get(h).Sessions = append(get(h).Sessions, sessions[i])
		}
	}
	for i := range scores {
		if h := scores[i].PlayerHash; h != "" {
			get(h).Scores = append(get(h).Scores, scores[i])
		}
	}
	for i := range evidence {
		if evidence[i].Bot || evidence[i].PlayerHash == "" {
			continue
		}
		get(evidence[i].PlayerHash).Evidence = append(get(evidence[i].PlayerHash).Evidence, evidence[i])
	}

	out := make([]PlayerTrajectory, 0, len(byPlayer))
	for _, in := range byPlayer {
		if len(in.Sessions) == 0 && len(in.Scores) == 0 && len(in.Evidence) == 0 {
			continue
		}
		out = append(out, AnalyzePlayerTrajectory(*in))
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if a.PriorityScore != b.PriorityScore {
			return a.PriorityScore > b.PriorityScore
		}
		if a.ToggleDetected != b.ToggleDetected {
			return a.ToggleDetected
		}
		if a.ElevatedSessions != b.ElevatedSessions {
			return a.ElevatedSessions > b.ElevatedSessions
		}
		if a.PeakScore != b.PeakScore {
			return a.PeakScore > b.PeakScore
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return a.PlayerHash < b.PlayerHash
	})
	return out, nil
}

// ToggleWatchlist filters trajectories to players showing sudden cross-match shifts
// (toggle spikes, escalating trends, or trust-level downgrades paired with elevated risk).
func ToggleWatchlist(trajectories []PlayerTrajectory) []PlayerTrajectory {
	var out []PlayerTrajectory
	for i := range trajectories {
		t := &trajectories[i]
		if t.ToggleDetected || t.Pattern == PatternEscalating || ((t.TrustDowngrade || t.DMAProtectionDropped) && t.ElevatedSessions > 0) {
			out = append(out, *t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if a.ToggleDetected != b.ToggleDetected {
			return a.ToggleDetected
		}
		if a.ToggleDelta != b.ToggleDelta {
			return a.ToggleDelta > b.ToggleDelta
		}
		if a.PriorityScore != b.PriorityScore {
			return a.PriorityScore > b.PriorityScore
		}
		return a.PlayerHash < b.PlayerHash
	})
	return out
}

func medianSorted(xs []float64) float64 {
	n := len(xs)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return xs[n/2]
	}
	return (xs[n/2-1] + xs[n/2]) / 2
}

func round3(x float64) float64 {
	return math.Round(x*1000) / 1000
}
