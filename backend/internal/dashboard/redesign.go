package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"carthago/backend/internal/protocol"
	"carthago/backend/internal/replay"
	"carthago/backend/internal/store"
)

// shellMeta holds sidebar counts and display metadata populated for every signed-in page.
type shellMeta struct {
	StudioInitial string
	StudioGame    string
	ViewerInitial string
	ViewerRole    string
	SessionsCount int
	BansCount     int
	OracleCount   int
	NavOverview   bool
	NavSessions   bool
	NavBans       bool
	NavOracle     bool
	NavSettings   bool
}

// overviewSessionRow is one row in the Overview / Sessions table.
type overviewSessionRow struct {
	SessionID    string
	ShortID      string
	PlayerHash   string
	Avatar       string
	Verdict      string // "High Risk" | "Review" | "Clear" | "Banned"
	VerdictClass string // "vb-high" | "vb-review" | "vb-clear" | "vb-banned"
	FilterKey    string // "high_risk" | "review" | "clear" | "banned"
	Risk         float64
	RiskText     string
	RiskLevel    string  // "high" | "review" | "clear"
	RiskNumClass string
	RiskFillW    float64 // 0..64 in the 64px SVG track
	TrustLevel   uint32
	OracleScore  int // -1 when unscored
	OracleClass  string
	OracleText   string
	OracleMuted  bool
	MapName      string
	Live         bool
	MatchMeta    string
	ShowBan      bool
	CreatedAt    time.Time
}

type priorityCase struct {
	PlayerHash   string
	SessionID    string
	ShortID      string
	Verdict      string
	VerdictClass string
	TrustLevel   uint32
	Summary      string
	SessionMeta  string
	OracleScore  int
	HasScore     bool
	QueueIndex   int
	QueueTotal   int
}

type trustDistSeg struct {
	Level    int
	Code     string
	Name     string
	Count    int
	X        float64
	W        float64
	BarClass string
	DotClass string
}

type filterCounts struct {
	All      int
	HighRisk int
	Review   int
	Clear    int
	Banned   int
}

// overviewData feeds templates/overview.html.
type overviewData struct {
	O             store.Overview
	Flagged       []store.PlayerRow
	Recent        []store.Evidence
	Sessions      []store.SessionRow
	Window        string
	WindowLabel   string
	Query         string
	Filter        string
	Sort          string
	UpdatedUTC    string
	MatchesLabel  string
	NeedsReview   int
	HighRiskCount int
	ReviewCount   int
	AttestedPct   int
	AttestedCount int
	TrustTotal    int
	ActiveBans    int
	Bans7d        int
	Priority      *priorityCase
	TrustSegs     []trustDistSeg
	TrustLegend   []trustDistSeg
	Counts        filterCounts
	FilterAll     bool
	FilterHigh    bool
	FilterReview  bool
	FilterClear   bool
	FilterBanned  bool
	Rows          []overviewSessionRow
	TotalShown    int
	TotalSessions int
}

// investigationView powers the above-the-fold Player Investigation & Replay layout on
// GET /sessions/{id}, paired with the full scanner/evidence/ban sections below the fold.
type investigationView struct {
	ShortID      string
	Verdict      string
	VerdictClass string
	MapName      string
	Live         bool
	DurationText string
	SessionMeta  string
	IsBanned     bool
	CanAct       bool

	RiskText        string
	RiskLevel       string
	RiskNumClass    string
	RiskFillW       float64 // 0..132 in the 132px SVG bar
	TrustCode       string
	TrustName       string
	TrustNote       string
	TPMHeadline     string
	TPMNote         string
	FindingCount    int
	FindingLabel    string
	MechNote        string
	TotalRiskText   string
	OracleScore     int
	HasOracleScore  bool
	OracleReviewed  string
	OracleOpinion   string
	OracleConfLabel string
	OracleSummary   string
	OracleHidden    bool
	CitedChips      []citedChip
	ContribSegs     []contribSeg
	Breakdown       []breakdownItem
	CleanRef        *cleanRefPlayer
	Replay          *sessionReplayView
}

type citedChip struct {
	Label string
	Href  string
}

type contribSeg struct {
	X     float64
	W     float64
	Class string
}

type breakdownItem struct {
	Tone        string // "dot-high" | "dot-amber" | "dot-muted"
	WeightClass string // "w-high" | "w-amber" | ""
	Title       string
	Rule       string
	Detail     string
	WeightText string
	Href       string
}

type cleanRefPlayer struct {
	PlayerHash string
	TrustLevel uint32
	RiskText   string
	Href       string
}

// sessionReplayView is a pure-SVG top-down match replay snapshot with finding stepping,
// rendered without scripts so /sessions/{id} keeps its strict CSP.
type sessionReplayView struct {
	MatchID       string
	MapName       string
	HasRecording  bool
	FullReplayURL string
	FindingIdx    int // 1-based
	FindingTotal  int
	NextFinding   int
	ClockAt       string
	ClockTotal    string
	SeekX         float64 // 0..472
	SeekTicks     []seekTick
	Walls         []svgWallBox
	WallLines     []rpSeg
	FlaggedPath   string
	FlaggedX      float64
	FlaggedY      float64
	FlaggedLabel  string
	FlaggedChipX  float64
	FlaggedChipY  float64
	FlaggedChipW  float64
	CleanPath     string
	CleanX        float64
	CleanY        float64
	CleanLabel    string
	CleanChipX    float64
	CleanChipY    float64
	CleanChipW    float64
	Shots         []rpSeg
	Kills         []rpPt
	CalloutText   string
	CalloutX      float64
	CalloutY      float64
	CalloutW      float64
	TeamOneDots   []rpPt
	TeamTwoDots   []rpPt
}

type seekTick struct {
	X     float64
	Class string
}

type svgWallBox struct {
	X, Y, W, H float64
}

type rpSeg struct {
	X1, Y1, X2, Y2 float64
}

type rpPt struct {
	X, Y float64
}

// settingsData feeds GET /settings.
type settingsData struct {
	Tenant      string
	GameLabel   string
	Domain      string
	Admin       bool
	ActiveBans  int
	OnlineCount int
	MapsCount   int
}

func firstInitial(s string, fallback string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, ':'); idx >= 0 && idx+1 < len(s) {
		s = s[idx+1:]
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return strings.ToUpper(string(r))
		}
	}
	return fallback
}

func studioGameLabel(tenant string, maps ...string) string {
	lt := strings.ToLower(tenant)
	if strings.HasSuffix(lt, "-ac") || strings.Contains(lt, "assaultcube") {
		return "AssaultCube"
	}
	for _, m := range maps {
		if strings.HasPrefix(strings.ToLower(m), "ac_") {
			return "AssaultCube"
		}
	}
	return "Managed Studio"
}

func viewerRoleLabel(v Viewer) string {
	if v.Demo {
		return "Demo login"
	}
	if v.Role == RoleAdmin {
		return "Studio admin"
	}
	return v.Role.Label()
}

func shortSessionHash(id string) string {
	s := strings.TrimPrefix(id, "#")
	if len(s) > 4 {
		return "#" + s[:4]
	}
	return "#" + s
}

func liveDuration(now, start time.Time) string {
	if start.IsZero() || start.Unix() <= 0 {
		return "live"
	}
	d := now.Sub(start)
	if d < time.Minute {
		return "live <1m"
	}
	if d < time.Hour {
		return fmt.Sprintf("live %dm", int(d.Minutes()))
	}
	return fmt.Sprintf("live %dh", int(d.Hours()))
}

func verdictForSession(risk float64, oraclePct int, banned bool) (label, cls, filterKey, riskLevel string) {
	if banned {
		return "Banned", "vb-banned", "banned", "high"
	}
	if risk >= 6.5 || oraclePct >= 80 {
		return "High Risk", "vb-high", "high_risk", "high"
	}
	if risk >= store.FlaggedRisk || oraclePct >= 45 {
		return "Review", "vb-review", "review", "review"
	}
	return "Clear", "vb-clear", "clear", "clear"
}

func clampRisk10(r float64) float64 {
	if r < 0 {
		return 0
	}
	if r > 10 {
		return 10
	}
	return math.Round(r*10) / 10
}

func riskFillWidth(risk, trackW float64) float64 {
	r := clampRisk10(risk)
	if r <= 0 {
		return 0
	}
	w := math.Round((r/10.0)*trackW*10) / 10
	if w < 4 {
		w = 4
	}
	if w > trackW {
		w = trackW
	}
	return w
}

func (s *Server) computeShellMeta(ctx context.Context, tenant string, v Viewer, nav string) shellMeta {
	now := s.now()
	m := shellMeta{
		StudioInitial: firstInitial(tenant, "S"),
		StudioGame:    studioGameLabel(tenant),
		ViewerInitial: firstInitial(v.Name, "A"),
		ViewerRole:    viewerRoleLabel(v),
		NavOverview:   nav == "overview",
		NavSessions:   nav == "sessions" || nav == "players",
		NavBans:       nav == "bans" || nav == "shadow" || nav == "cheats",
		NavOracle:     nav == "oracle",
		NavSettings:   nav == "settings" || nav == "maps" || nav == "users" || nav == "audit" || nav == "economy" || nav == "reports" || nav == "community",
	}
	if v.Demo {
		m.ViewerInitial = "D"
	}
	if tenant == "" {
		return m
	}
	if o, err := s.st.Overview(ctx, tenant, now.Add(-24*time.Hour), now.Add(-s.online), now); err == nil {
		if o.OnlineSessions > 0 {
			m.SessionsCount = o.OnlineSessions
		} else {
			m.SessionsCount = o.Sessions
		}
		m.OracleCount = o.FlaggedPlayers
	}
	if bans, err := s.st.ListBans(ctx, tenant, 500); err == nil {
		for i := range bans {
			b := &bans[i]
			if !b.Lifted() && !b.Expired(now) && !b.Pending(now) && !b.InPool(now) {
				m.BansCount++
			}
		}
	}
	return m
}

func (s *Server) buildOverviewData(ctx context.Context, r *http.Request, tenant string) (overviewData, error) {
	now := s.now()
	win := r.URL.Query().Get("window")
	dur := 24 * time.Hour
	winLabel := "Last 24 hours"
	if win == "7d" {
		dur = 7 * 24 * time.Hour
		winLabel = "Last 7 days"
	} else {
		win = "24h"
	}
	filter := r.URL.Query().Get("filter")
	if filter == "" {
		filter = "all"
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	sortBy := r.URL.Query().Get("sort")

	o, err := s.st.Overview(ctx, tenant, now.Add(-dur), now.Add(-s.online), now)
	if err != nil {
		return overviewData{}, err
	}
	flagged, err := s.st.ListPlayers(ctx, tenant, store.PlayerFilter{FlaggedOnly: true, Limit: 20, Now: now})
	if err != nil {
		return overviewData{}, err
	}
	recent, err := s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{MinSeverity: 1, Limit: 20})
	if err != nil {
		return overviewData{}, err
	}
	sessRows, err := s.st.ListSessions(ctx, tenant, store.SessionFilter{Limit: 200})
	if err != nil {
		return overviewData{}, err
	}
	bans, err := s.st.ListBans(ctx, tenant, 500)
	if err != nil {
		return overviewData{}, err
	}
	scores, err := s.st.ListOracleScores(ctx, tenant, store.OracleFilter{Limit: 200})
	if err != nil {
		return overviewData{}, err
	}
	verdicts, err := s.st.ListOracleVerdicts(ctx, tenant, store.OracleFilter{Limit: 200})
	if err != nil {
		return overviewData{}, err
	}
	labels, err := s.st.ListSessionLabels(ctx, tenant, store.OracleFilter{Limit: 200})
	if err != nil {
		return overviewData{}, err
	}
	allEv, err := s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{MinSeverity: 1, Limit: 500})
	if err != nil {
		return overviewData{}, err
	}
	gameplays, err := s.st.ListGameplaySummaries(ctx, tenant, store.GameplayFilter{Limit: 200})
	if err != nil {
		return overviewData{}, err
	}

	canReview := false
	if v, ok := s.CurrentViewer(r); ok {
		canReview = v.Reviewer()
	}

	activeBanByPlayer := map[string]*store.Ban{}
	activeBans := 0
	bans7d := 0
	for i := range bans {
		b := &bans[i]
		if !b.Lifted() && !b.Expired(now) && !b.Pending(now) && !b.InPool(now) {
			activeBans++
			if _, exists := activeBanByPlayer[b.PlayerHash]; !exists {
				activeBanByPlayer[b.PlayerHash] = b
			}
			if now.Sub(b.BannedAt) <= 7*24*time.Hour {
				bans7d++
			}
		}
	}

	scoreBySess := map[string]*store.OracleScore{}
	for i := range scores {
		scoreBySess[scores[i].SessionID] = &scores[i]
	}
	verdictBySess := map[string]*store.OracleVerdict{}
	for i := range verdicts {
		if verdicts[i].Status == store.OracleVerdictOK {
			verdictBySess[verdicts[i].SessionID] = &verdicts[i]
		}
	}
	labelBySess := map[string]*store.SessionLabel{}
	for i := range labels {
		labelBySess[labels[i].SessionID] = &labels[i]
	}

	evRiskBySess := map[string]float64{}
	topEvBySess := map[string]*store.Evidence{}
	for i := range allEv {
		e := &allEv[i]
		if e.Bot || e.SessionID == "" {
			continue
		}
		if !e.Expired(now) && e.CountsTowardRisk() {
			w := store.RiskWeight[min(e.Severity, len(store.RiskWeight)-1)] * e.Score
			evRiskBySess[e.SessionID] += w
		}
		cur := topEvBySess[e.SessionID]
		if cur == nil || e.Severity > cur.Severity || (e.Severity == cur.Severity && e.Score > cur.Score) {
			topEvBySess[e.SessionID] = e
		}
	}

	mapBySess := map[string]string{}
	mapNames := []string{}
	for i := range gameplays {
		if gameplays[i].SessionID != "" && gameplays[i].MapID != "" {
			if _, ok := mapBySess[gameplays[i].SessionID]; !ok {
				mapBySess[gameplays[i].SessionID] = gameplays[i].MapID
				mapNames = append(mapNames, gameplays[i].MapID)
			}
		}
	}

	onlineCutoff := now.Add(-s.online)
	allRows := make([]overviewSessionRow, 0, len(sessRows))
	counts := filterCounts{}
	var priorityCandidate *overviewSessionRow
	var prioritySummary string
	highRiskN, reviewN := 0, 0

	for i := range sessRows {
		sr := &sessRows[i]
		ban := activeBanByPlayer[sr.PlayerHash]
		isBanned := ban != nil
		rawRisk := evRiskBySess[sr.SessionID]
		risk10 := clampRisk10(rawRisk)
		sc := scoreBySess[sr.SessionID]
		oraclePct := -1
		if sc != nil {
			oraclePct = int(math.Round(100 * sc.Score))
		}
		verdict, vClass, fKey, rLevel := verdictForSession(risk10, oraclePct, isBanned)

		counts.All++
		switch fKey {
		case "high_risk":
			counts.HighRisk++
			highRiskN++
		case "review":
			counts.Review++
			reviewN++
		case "banned":
			counts.Banned++
		default:
			counts.Clear++
		}

		// Oracle summary text (respecting blind human review for AI verdicts).
		oracleText := "No concerns"
		oracleMuted := true
		fullSummary := ""
		vd := verdictBySess[sr.SessionID]
		lbl := labelBySess[sr.SessionID]
		aiHidden := vd != nil && isAIOpinion(vd) && !reviewerDecided(lbl)
		if isBanned {
			who := ban.BannedBy
			if who == "" || who == store.BanAutomatic {
				who = "policy"
			}
			oracleText = fmt.Sprintf("Banned by %s · %s", who, ago(now, ban.BannedAt))
			oracleMuted = false
			fullSummary = oracleText
		} else if vd != nil && !aiHidden && vd.Summary != "" {
			fullSummary = vd.Summary
			oracleText = shortOracleSnippet(vd.Summary)
			oracleMuted = false
		} else if top := topEvBySess[sr.SessionID]; top != nil && (fKey == "high_risk" || fKey == "review") {
			fullSummary = top.Summary
			oracleText = shortOracleSnippet(top.Summary)
			oracleMuted = false
		} else if sc != nil && sc.Band != store.OracleBandClear {
			oracleText = "Flagged for review"
			oracleMuted = false
			fullSummary = "Elevated behavioural score recorded by Carthago Oracle."
		}

		mapName := mapBySess[sr.SessionID]
		if mapName == "" {
			mapName = "—"
		}
		live := sr.State == store.SessionActive && !sr.LastHeartbeat.Before(onlineCutoff)
		sh := shortSessionHash(sr.SessionID)
		meta := sh + " · " + ago(now, sr.LastHeartbeat)
		if live {
			meta = sh + " · " + liveDuration(now, sr.CreatedAt)
		}

		ocClass := "oc-score"
		riskNumClass := "risk-num"
		if fKey == "high_risk" || fKey == "banned" {
			riskNumClass = "risk-num rn-high"
		} else if fKey == "review" {
			riskNumClass = "risk-num rn-review"
		} else {
			riskNumClass = "risk-num rn-clear"
		}
		showOracleScore := oraclePct
		if fKey == "clear" {
			showOracleScore = -1
		}
		row := overviewSessionRow{
			SessionID:    sr.SessionID,
			ShortID:      sh,
			PlayerHash:   sr.PlayerHash,
			Avatar:       firstInitial(sr.PlayerHash, "P"),
			Verdict:      verdict,
			VerdictClass: vClass,
			FilterKey:    fKey,
			Risk:         risk10,
			RiskText:     strconv.FormatFloat(risk10, 'f', 1, 64),
			RiskLevel:    rLevel,
			RiskNumClass: riskNumClass,
			RiskFillW:    riskFillWidth(risk10, 64),
			TrustLevel:   sr.TrustLevel,
			OracleScore:  showOracleScore,
			OracleClass:  ocClass,
			OracleText:   oracleText,
			OracleMuted:  oracleMuted,
			MapName:      mapName,
			Live:         live,
			MatchMeta:    meta,
			ShowBan:      canReview && !isBanned && (fKey == "high_risk" || fKey == "review"),
			CreatedAt:    sr.CreatedAt,
		}
		allRows = append(allRows, row)

		if fKey == "high_risk" || fKey == "review" {
			better := priorityCandidate == nil
			if !better {
				if row.OracleScore > priorityCandidate.OracleScore {
					better = true
				} else if row.OracleScore == priorityCandidate.OracleScore && row.Risk > priorityCandidate.Risk {
					better = true
				}
			}
			if better {
				cp := row
				priorityCandidate = &cp
				prioritySummary = fullSummary
			}
		}
	}

	// Default ordering: surface High Risk & Review first, then Live Clear, then Recent/Banned.
	sort.SliceStable(allRows, func(i, j int) bool {
		switch sortBy {
		case "risk":
			if allRows[i].Risk != allRows[j].Risk {
				return allRows[i].Risk > allRows[j].Risk
			}
		case "risk_asc":
			if allRows[i].Risk != allRows[j].Risk {
				return allRows[i].Risk < allRows[j].Risk
			}
		default:
			pi, pj := overviewRowRank(allRows[i]), overviewRowRank(allRows[j])
			if pi != pj {
				return pi < pj
			}
			if allRows[i].Risk != allRows[j].Risk {
				return allRows[i].Risk > allRows[j].Risk
			}
		}
		return allRows[i].CreatedAt.After(allRows[j].CreatedAt)
	})

	filtered := make([]overviewSessionRow, 0, len(allRows))
	lq := strings.ToLower(query)
	for _, row := range allRows {
		if filter != "all" && row.FilterKey != filter {
			continue
		}
		if lq != "" {
			hay := strings.ToLower(row.PlayerHash + " " + row.SessionID + " " + row.MapName + " " + row.OracleText)
			if !strings.Contains(hay, lq) {
				continue
			}
		}
		filtered = append(filtered, row)
	}

	limit := 6
	if filter != "all" || query != "" || r.URL.Path == "/sessions" {
		limit = 200
	}
	shown := filtered
	if len(shown) > limit {
		shown = shown[:limit]
	}

	// Trust distribution (live or overall sessions).
	tl := o.TrustLevels
	trustTotal := tl[0] + tl[1] + tl[2] + tl[3]
	attested := tl[2] + tl[3]
	attestedPct := 0
	if trustTotal > 0 {
		attestedPct = int(math.Round(100 * float64(attested) / float64(trustTotal)))
	}
	trustSegs, trustLegend := buildTrustDist(tl)

	var prio *priorityCase
	if priorityCandidate != nil {
		meta := fmt.Sprintf("Session %s", priorityCandidate.ShortID)
		if priorityCandidate.MapName != "" && priorityCandidate.MapName != "—" {
			meta += " · " + priorityCandidate.MapName
		}
		if priorityCandidate.Live {
			meta += " · " + strings.TrimPrefix(priorityCandidate.MatchMeta, priorityCandidate.ShortID+" · ")
		} else {
			meta += " · " + ago(now, priorityCandidate.CreatedAt)
		}
		if prioritySummary == "" {
			prioritySummary = "Elevated findings detected in this session. Inspect the replay and evidence breakdown before deciding."
		}
		prio = &priorityCase{
			PlayerHash:   priorityCandidate.PlayerHash,
			SessionID:    priorityCandidate.SessionID,
			ShortID:      priorityCandidate.ShortID,
			Verdict:      priorityCandidate.Verdict,
			VerdictClass: priorityCandidate.VerdictClass,
			TrustLevel:   priorityCandidate.TrustLevel,
			Summary:      prioritySummary,
			SessionMeta:  meta,
			OracleScore:  priorityCandidate.OracleScore,
			HasScore:     priorityCandidate.OracleScore >= 0,
			QueueIndex:   1,
			QueueTotal:   highRiskN + reviewN,
		}
	}

	gameLabel := studioGameLabel(tenant, mapNames...)
	matchesLabel := fmt.Sprintf("Across %d matches", o.Matches)
	if gameLabel == "AssaultCube" && o.Matches > 0 {
		matchesLabel = fmt.Sprintf("Across %d AssaultCube matches", o.Matches)
	} else if o.Matches == 1 {
		matchesLabel = "Across 1 match"
	} else if o.Matches == 0 {
		matchesLabel = fmt.Sprintf("From %d players", o.Players)
	}

	return overviewData{
		O:             o,
		Flagged:       flagged,
		Recent:        recent,
		Sessions:      sessRows,
		Window:        win,
		WindowLabel:   winLabel,
		Query:         query,
		Filter:        filter,
		Sort:          sortBy,
		UpdatedUTC:    now.UTC().Format("15:04 UTC"),
		MatchesLabel:  matchesLabel,
		NeedsReview:   highRiskN + reviewN,
		HighRiskCount: highRiskN,
		ReviewCount:   reviewN,
		AttestedPct:   attestedPct,
		AttestedCount: attested,
		TrustTotal:    trustTotal,
		ActiveBans:    activeBans,
		Bans7d:        bans7d,
		Priority:      prio,
		TrustSegs:     trustSegs,
		TrustLegend:   trustLegend,
		Counts:        counts,
		FilterAll:     filter == "all",
		FilterHigh:    filter == "high_risk",
		FilterReview:  filter == "review",
		FilterClear:   filter == "clear",
		FilterBanned:  filter == "banned",
		Rows:          shown,
		TotalShown:    len(shown),
		TotalSessions: len(filtered),
	}, nil
}

func overviewRowRank(r overviewSessionRow) int {
	switch r.FilterKey {
	case "high_risk":
		return 0
	case "review":
		return 1
	case "clear":
		if r.Live {
			return 2
		}
		return 3
	default:
		return 4
	}
}

func shortOracleSnippet(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, ".!?\n"); idx > 0 && idx <= 52 {
		return s[:idx]
	}
	if len(s) > 48 {
		return strings.TrimSpace(s[:45]) + "…"
	}
	return s
}

func buildTrustDist(levels [4]int) (segs []trustDistSeg, legend []trustDistSeg) {
	// Order TL3, TL2, TL1 (and TL0 only if present) to match Figma 18:43.
	order := []struct {
		lvl      int
		code     string
		name     string
		barClass string
		dotClass string
	}{
		{3, "TL3", "Ranked boot", "td-tl3", "dot-tl3"},
		{2, "TL2", "Attested", "td-tl2", "dot-tl2"},
		{1, "TL1", "TPM key", "td-tl1", "dot-tl1"},
		{0, "TL0", "Software", "td-tl0", "dot-tl0"},
	}
	total := levels[0] + levels[1] + levels[2] + levels[3]
	const totalW = 316.0
	const gap = 3.0
	nonZero := 0
	for _, o := range order {
		if levels[o.lvl] > 0 {
			nonZero++
		}
	}
	avail := totalW
	if nonZero > 1 {
		avail = totalW - gap*float64(nonZero-1)
	}
	x := 0.0
	for _, o := range order {
		c := levels[o.lvl]
		if o.lvl > 0 || c > 0 {
			legend = append(legend, trustDistSeg{
				Level: o.lvl, Code: o.code, Name: o.name, Count: c,
				BarClass: o.barClass, DotClass: o.dotClass,
			})
		}
		if c == 0 || total == 0 {
			continue
		}
		w := math.Round((avail*float64(c)/float64(total))*10) / 10
		if w < 6 {
			w = 6
		}
		segs = append(segs, trustDistSeg{
			Level: o.lvl, Code: o.code, Name: o.name, Count: c,
			X: x, W: w, BarClass: o.barClass, DotClass: o.dotClass,
		})
		x += w + gap
	}
	return segs, legend
}

func (s *Server) buildInvestigationView(ctx context.Context, r *http.Request, tenant string, d *sessionData) *investigationView {
	now := s.now()
	sess := d.S
	sh := shortSessionHash(sess.SessionID)

	// Calculate session risk & breakdown items from real evidence (respecting CountsTowardRisk).
	type contribRaw struct {
		title, rule, detail, href string
		weight                    float64
		severity                  int
		mechanism                 string
		observedAt                time.Time
		evID                      int64
	}
	var contribs []contribRaw
	totalRisk := 0.0
	mechs := map[string]bool{}
	for i := range d.Evidence {
		e := &d.Evidence[i]
		if e.Bot || e.Severity <= 0 {
			continue
		}
		w := 0.0
		if !e.Expired(now) && e.CountsTowardRisk() {
			w = store.RiskWeight[min(e.Severity, len(store.RiskWeight)-1)] * e.Score
			totalRisk += w
		}
		m := e.Mechanism
		if m == "" {
			m = e.Source
		}
		if m != "" {
			mechs[m] = true
		}
		contribs = append(contribs, contribRaw{
			title:      humanRuleTitle(e.Rule),
			rule:       e.Rule,
			detail:     e.Summary,
			href:       fmt.Sprintf("/evidence/%d", e.ID),
			weight:     w,
			severity:   e.Severity,
			mechanism:  m,
			observedAt: e.ObservedAt,
			evID:       e.ID,
		})
	}
	sort.SliceStable(contribs, func(i, j int) bool {
		if contribs[i].weight != contribs[j].weight {
			return contribs[i].weight > contribs[j].weight
		}
		return contribs[i].severity > contribs[j].severity
	})

	risk10 := clampRisk10(totalRisk)
	oraclePct := -1
	if d.Oracle != nil && d.Oracle.Score != nil {
		oraclePct = d.Oracle.Percent
	}
	isBanned := d.Ban.Standing != nil && !d.Ban.Pending && !d.Ban.Shadow
	verdict, vClass, _, rLevel := verdictForSession(risk10, oraclePct, isBanned)

	mapName := ""
	if len(d.Gameplay) > 0 && d.Gameplay[0].MapID != "" {
		mapName = d.Gameplay[0].MapID
	}
	live := sess.State == store.SessionActive && !sess.LastHeartbeat.Before(now.Add(-s.online))
	durText := ago(now, sess.LastHeartbeat)
	if live {
		durText = liveDuration(now, sess.CreatedAt)
	}

	// TPM status headline & note derived from trust level and attest flags.
	tpmHead, tpmNote := tpmStatusCopy(sess.TrustLevel, sess.AttestFlags)
	trustNote := shortTrustNote(sess.TrustLevel)
	if traj, err := s.playerTrajectoryFor(ctx, tenant, sess.PlayerHash); err == nil && traj != nil && traj.TrustDowngrade {
		trustNote = fmt.Sprintf("Dropped from TL%d at match start", traj.PeakTrustLevel)
	}

	canAct := false
	if v, ok := s.CurrentViewer(r); ok {
		canAct = v.Reviewer()
	}

	ivRiskCls := "stat-big rn-clear"
	if rLevel == "high" {
		ivRiskCls = "stat-big rn-high"
	} else if rLevel == "review" {
		ivRiskCls = "stat-big rn-review"
	}

	iv := &investigationView{
		ShortID:       sh,
		Verdict:       verdict,
		VerdictClass:  vClass,
		MapName:       mapName,
		Live:          live,
		DurationText:  durText,
		IsBanned:      isBanned,
		CanAct:        canAct,
		RiskText:      strconv.FormatFloat(risk10, 'f', 1, 64),
		RiskLevel:     rLevel,
		RiskNumClass:  ivRiskCls,
		RiskFillW:     riskFillWidth(risk10, 132),
		TrustCode:     fmt.Sprintf("TL%d", sess.TrustLevel),
		TrustName:     trustName(sess.TrustLevel),
		TrustNote:     trustNote,
		TPMHeadline:   tpmHead,
		TPMNote:       tpmNote,
		FindingCount:  len(contribs),
		FindingLabel:  plural(len(contribs), "finding", "findings"),
		MechNote:      plural(len(mechs), "independent mechanism", "independent mechanisms"),
		TotalRiskText: fmt.Sprintf("%s risk in total", strconv.FormatFloat(risk10, 'f', 1, 64)),
		OracleScore:   oraclePct,
		HasOracleScore: oraclePct >= 0,
	}
	if len(contribs) == 0 {
		iv.MechNote = "No risk findings recorded"
	}

	// Build Oracle Verdict card content (respecting blind review!).
	if d.Oracle != nil {
		if d.Oracle.Score != nil {
			iv.OracleReviewed = "Reviewed " + d.Oracle.Score.UpdatedAt.UTC().Format("15:04 UTC")
		}
		if d.Oracle.Verdict != nil {
			vd := d.Oracle.Verdict
			if vd.Hidden {
				iv.OracleHidden = true
				iv.OracleOpinion = "Hidden until labelled"
				iv.OracleConfLabel = "Blind review active"
				iv.OracleSummary = "An AI opinion is stored for this session and stays hidden until you record a reviewer label below."
			} else if vd.OK {
				iv.OracleReviewed = "Reviewed " + vd.V.CreatedAt.UTC().Format("15:04 UTC")
				iv.OracleOpinion = oracleOpinionHeadline(vd.V.CheatType, vd.V.Confidence)
				iv.OracleConfLabel = confidenceBandLabel(vd.V.Confidence)
				iv.OracleSummary = vd.V.Summary
				for _, c := range vd.Cited {
					href := ""
					if len(c.Evidence) > 0 {
						href = fmt.Sprintf("/evidence/%d", c.Evidence[0])
					}
					iv.CitedChips = append(iv.CitedChips, citedChip{Label: c.Rule, Href: href})
				}
			} else {
				iv.OracleOpinion = "Review pending"
				iv.OracleConfLabel = "Rules evidence stands alone"
				iv.OracleSummary = "No analyst opinion available yet; review the telemetry and evidence breakdown below."
			}
		} else {
			iv.OracleOpinion = "No cheating indicated"
			iv.OracleConfLabel = "Baseline check"
			iv.OracleSummary = "Neither detection rules nor the behavioural model flagged this session for analyst review."
		}
	} else {
		iv.OracleOpinion = "Advisory ready"
		iv.OracleConfLabel = "No Oracle score yet"
		iv.OracleSummary = "No behavioural model score has been recorded for this session yet."
	}
	if len(iv.CitedChips) == 0 && !iv.OracleHidden {
		seen := map[string]bool{}
		for _, c := range contribs {
			if seen[c.rule] || len(iv.CitedChips) >= 4 {
				continue
			}
			seen[c.rule] = true
			iv.CitedChips = append(iv.CitedChips, citedChip{Label: c.rule, Href: c.href})
		}
	}

	// Build Evidence breakdown rows + segmented contribution bar.
	const barW = 340.0
	const segGap = 3.0
	maxItems := min(len(contribs), 5)
	if maxItems > 0 {
		sumW := 0.0
		for i := 0; i < maxItems; i++ {
			sumW += math.Max(contribs[i].weight, 0.2)
		}
		avail := barW - segGap*float64(maxItems-1)
		x := 0.0
		for i := 0; i < maxItems; i++ {
			c := contribs[i]
			tone, barCls, wCls := "dot-muted", "cb-muted", "eb-weight mono"
			if i == 0 && (c.severity >= 3 || c.weight >= 3.0) {
				tone, barCls, wCls = "dot-high", "cb-high", "eb-weight mono w-high"
			} else if c.severity >= 3 || c.weight >= 2.0 {
				tone, barCls, wCls = "dot-amber", "cb-amber", "eb-weight mono w-amber"
			}
			wt := "+0.0"
			if c.weight > 0 {
				wt = fmt.Sprintf("+%.1f", c.weight)
			}
			iv.Breakdown = append(iv.Breakdown, breakdownItem{
				Tone:        tone,
				WeightClass: wCls,
				Title:       c.title,
				Rule:       c.rule,
				Detail:     c.detail,
				WeightText: wt,
				Href:       c.href,
			})
			sw := math.Round((avail*math.Max(c.weight, 0.2)/sumW)*10) / 10
			if sw < 8 {
				sw = 8
			}
			iv.ContribSegs = append(iv.ContribSegs, contribSeg{X: x, W: sw, Class: barCls})
			x += sw + segGap
		}
	}

	// Build 2D top-down SVG replay & same-match clean reference from real MatchReplay if present.
	findingIdx := 1
	if f, err := strconv.Atoi(r.URL.Query().Get("finding")); err == nil && f >= 1 {
		findingIdx = f
	}
	iv.Replay, iv.CleanRef = s.buildSessionReplaySVG(ctx, tenant, sess, d.Replays, d.Evidence, findingIdx)
	if iv.MapName == "" && iv.Replay != nil && iv.Replay.MapName != "" {
		iv.MapName = iv.Replay.MapName
	}

	// Assemble header meta pill text.
	parts := []string{sh}
	if iv.MapName != "" {
		parts = append(parts, iv.MapName)
	}
	parts = append(parts, durText)
	iv.SessionMeta = strings.Join(parts, " · ")

	return iv
}

func humanRuleTitle(rule string) string {
	switch rule {
	case "angle_snap":
		return "Aim snap through walls"
	case "foreign_module", "unsigned_module":
		return "Unsigned module loaded"
	case "trust_drop", "trust_downgrade":
		return "Trust level dropped"
	case "code_patch":
		return "Game memory patched"
	case "api_hook":
		return "Renderer hook detected"
	case "manual_map":
		return "Manually mapped image"
	case "wallhack", "info_leak":
		return "Hidden target tracking"
	case "aimbot", "aim_lock":
		return "Machine aim lock"
	case "speed_hack":
		return "Clock manipulation"
	}
	s := strings.ReplaceAll(rule, "_", " ")
	if s == "" {
		return "Detection finding"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func shortTrustNote(level uint32) string {
	switch level {
	case protocol.TrustRankedBoot:
		return "Ranked boot policy met this session"
	case protocol.TrustAttested:
		return "TPM quote verified this session"
	case protocol.TrustTPMKey:
		return "Key present; ranked boot quote missing"
	default:
		return "Software device key; no TPM"
	}
}

func tpmStatusCopy(level uint32, flags uint64) (string, string) {
	switch level {
	case protocol.TrustRankedBoot:
		if flags&protocol.FlagDMAProtection != 0 {
			return "Ranked boot attested", "Secure Boot, HVCI & DMA protection verified"
		}
		return "Ranked boot attested", "TPM quote & ranked boot policy verified"
	case protocol.TrustAttested:
		return "TPM quote verified", "AK bound to EK; ranked boot quote not met"
	case protocol.TrustTPMKey:
		return "Boot not attested", "Key present, ranked boot quote missing"
	default:
		return "No TPM attestation", "Software device key only"
	}
}

func oracleOpinionHeadline(cheatType string, conf int) string {
	if cheatType == "none" {
		return "No cheating indicated"
	}
	if cheatType == "inconclusive" {
		return "Inconclusive"
	}
	if conf >= 75 {
		return "Likely cheating"
	}
	return cheatNames[cheatType]
}

func confidenceBandLabel(conf int) string {
	switch {
	case conf >= 75:
		return "High confidence"
	case conf >= 45:
		return "Medium confidence"
	default:
		return "Low confidence"
	}
}

func (s *Server) buildSessionReplaySVG(ctx context.Context, tenant string, sess *store.Session, replays []store.MatchReplay, evidence []store.Evidence, findingIdx int) (*sessionReplayView, *cleanRefPlayer) {
	rv := &sessionReplayView{
		FindingIdx:   1,
		FindingTotal: 1,
		NextFinding:  1,
		ClockAt:      "00:00",
		ClockTotal:   "00:00",
	}
	if len(replays) == 0 {
		return rv, nil
	}
	rec, err := s.st.GetMatchReplay(ctx, tenant, replays[0].MatchID)
	if err != nil {
		return rv, nil
	}
	data, err := replay.Decode(rec.Data)
	if err != nil {
		return rv, nil
	}

	rv.HasRecording = true
	rv.MatchID = rec.MatchID
	rv.MapName = data.Map
	if rv.MapName == "" {
		rv.MapName = short(rec.MatchID)
	}
	rv.ClockTotal = clock(data.DurationMs)
	rv.FullReplayURL = matchURL(rec.MatchID) + "?player=" + url.QueryEscape(sess.PlayerHash)

	// Decode delta-encoded player trajectories.
	type decPlayer struct {
		slot    uint32
		name    string
		session string
		team    uint32
		t, x, y []int32
	}
	players := make([]decPlayer, 0, len(data.Players))
	bySlot := map[uint32]*decPlayer{}
	var flaggedP *decPlayer
	for _, p := range data.Players {
		dp := decPlayer{
			slot: p.Slot, name: p.Name, session: p.Session, team: p.Team,
			t: undeltaI32(p.T), x: undeltaI32(p.X), y: undeltaI32(p.Y),
		}
		players = append(players, dp)
	}
	for i := range players {
		bySlot[players[i].slot] = &players[i]
		if players[i].name == sess.PlayerHash || players[i].session == sess.SessionID {
			flaggedP = &players[i]
		}
	}
	if flaggedP == nil && len(players) > 0 {
		flaggedP = &players[0]
	}

	// Pick clean reference player in same match (lowest risk, preferring TL3/TL2).
	var cleanP *decPlayer
	var cleanRef *cleanRefPlayer
	for i := range players {
		p := &players[i]
		if flaggedP != nil && p.slot == flaggedP.slot {
			continue
		}
		if p.session == "" {
			continue
		}
		ps, err := s.st.GetSession(ctx, p.session)
		if err != nil || ps.TenantID != tenant {
			continue
		}
		evs, _ := s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{SessionID: p.session, MinSeverity: 1, Limit: 20})
		hasRisk := false
		for _, e := range evs {
			if !e.Bot && e.CountsTowardRisk() {
				hasRisk = true
				break
			}
		}
		if hasRisk {
			continue
		}
		if cleanRef == nil || ps.TrustLevel > cleanRef.TrustLevel {
			cleanP = p
			cleanRef = &cleanRefPlayer{
				PlayerHash: p.name,
				TrustLevel: ps.TrustLevel,
				RiskText:   "0.0",
				Href:       "/sessions/" + url.PathEscape(ps.SessionID),
			}
		}
	}

	// Collect finding timestamps on the match timeline.
	type fMoment struct {
		ms    int64
		cls   string
		label string
	}
	var moments []fMoment
	for _, e := range evidence {
		if e.Bot || e.Severity <= 0 {
			continue
		}
		ms := data.DurationMs / 3
		if at, ok := data.WallMs(e.ObservedAt); ok && at > 0 {
			ms = min(at, data.DurationMs)
		}
		var raw struct {
			BatchSeq *int64 `json:"batch_seq"`
		}
		if json.Unmarshal([]byte(e.Raw), &raw) == nil && raw.BatchSeq != nil {
			if bms, ok := data.BatchMs(*raw.BatchSeq); ok {
				ms = min(bms, data.DurationMs)
			}
		}
		cls := "tick-amber"
		if e.Severity >= 3 {
			cls = "tick-red"
		}
		moments = append(moments, fMoment{ms: ms, cls: cls, label: e.Summary})
	}
	// Also inspect kills by flagged player to anchor the most dramatic moment.
	var flaggedKills []replay.Shot
	if flaggedP != nil {
		for _, sh := range data.Shots {
			if uint32(sh[1]) == flaggedP.slot && sh[4] == 1 {
				flaggedKills = append(flaggedKills, sh)
			}
		}
	}
	if len(moments) == 0 && len(flaggedKills) > 0 {
		moments = append(moments, fMoment{ms: int64(flaggedKills[0][0]), cls: "tick-red", label: "Flagged engagement"})
	}
	if len(moments) == 0 {
		moments = append(moments, fMoment{ms: data.DurationMs / 2, cls: "tick-amber", label: ""})
	}
	sort.SliceStable(moments, func(i, j int) bool { return moments[i].ms < moments[j].ms })

	rv.FindingTotal = len(moments)
	if findingIdx < 1 || findingIdx > rv.FindingTotal {
		findingIdx = 1
	}
	rv.FindingIdx = findingIdx
	rv.NextFinding = (findingIdx % rv.FindingTotal) + 1
	focusMs := moments[findingIdx-1].ms
	if len(flaggedKills) > 0 && findingIdx == 1 {
		// Anchor finding 1 right after the kill moment so shots & kills are visible.
		focusMs = min(int64(flaggedKills[len(flaggedKills)-1][0])+2000, data.DurationMs)
	}
	rv.ClockAt = clock(focusMs)
	rv.FullReplayURL = fmt.Sprintf("%s?player=%s&t=%d", matchURL(rec.MatchID), url.QueryEscape(sess.PlayerHash), focusMs)

	// Build seek bar coordinates (472px wide).
	const seekW = 472.0
	if data.DurationMs > 0 {
		rv.SeekX = math.Round(float64(focusMs)/float64(data.DurationMs)*seekW*10) / 10
		for _, m := range moments {
			tx := math.Round(float64(m.ms)/float64(data.DurationMs)*seekW*10) / 10
			rv.SeekTicks = append(rv.SeekTicks, seekTick{X: tx, Class: m.cls})
		}
	}

	// Coordinate projection into 728×460 SVG viewport.
	const svgW, svgH, pad = 728.0, 460.0, 46.0
	b := data.Bounds
	_, lines, _ := s.matchOutline(ctx, tenant, data)
	for _, l := range lines {
		if l[0] < b[0] {
			b[0] = l[0]
		}
		if l[2] < b[0] {
			b[0] = l[2]
		}
		if l[1] < b[1] {
			b[1] = l[1]
		}
		if l[3] < b[1] {
			b[1] = l[3]
		}
		if l[0] > b[2] {
			b[2] = l[0]
		}
		if l[2] > b[2] {
			b[2] = l[2]
		}
		if l[1] > b[3] {
			b[3] = l[1]
		}
		if l[3] > b[3] {
			b[3] = l[3]
		}
	}
	bw := math.Max(float64(b[2]-b[0]), 200)
	bh := math.Max(float64(b[3]-b[1]), 200)
	k := math.Min((svgW-2*pad)/bw, (svgH-2*pad)/bh)
	ox := (svgW-bw*k)/2 - float64(b[0])*k
	oy := (svgH+bh*k)/2 + float64(b[1])*k
	sx := func(wx float64) float64 { return math.Round((ox+wx*k)*10) / 10 }
	sy := func(wy float64) float64 { return math.Round((oy-wy*k)*10) / 10 }

	// Map walls (axis-aligned boxes from outline if grouped or wall lines directly).
	if len(lines) > 0 {
		rv.Walls, rv.WallLines = groupOutlineBoxes(lines, sx, sy)
	}

	stepMs := int64(data.StepMs)
	if stepMs <= 0 {
		stepMs = replay.StepMs
	}
	focusStep := int32(focusMs / stepMs)

	poseAt := func(p *decPlayer, step int32) (float64, float64, bool) {
		if p == nil || len(p.t) == 0 {
			return 0, 0, false
		}
		idx := 0
		for i := range p.t {
			if p.t[i] <= step {
				idx = i
			} else {
				break
			}
		}
		return sx(float64(p.x[idx])), sy(float64(p.y[idx])), true
	}

	buildPath := func(p *decPlayer, upTo int32) string {
		if p == nil || len(p.t) == 0 {
			return ""
		}
		var pts []string
		for i := range p.t {
			if p.t[i] > upTo && len(pts) > 0 {
				break
			}
			pts = append(pts, fmt.Sprintf("%.1f,%.1f", sx(float64(p.x[i])), sy(float64(p.y[i]))))
		}
		return strings.Join(pts, " ")
	}

	if flaggedP != nil {
		rv.FlaggedPath = buildPath(flaggedP, focusStep)
		if fx, fy, ok := poseAt(flaggedP, focusStep); ok {
			rv.FlaggedX, rv.FlaggedY = fx, fy
			rv.FlaggedLabel = flaggedP.name
			rv.FlaggedChipW = float64(len(rv.FlaggedLabel))*7.4 + 14
			rv.FlaggedChipX = math.Max(16, math.Min(svgW-rv.FlaggedChipW-16, fx-rv.FlaggedChipW-10))
			rv.FlaggedChipY = math.Max(16, fy-30)
		}
	}
	if cleanP != nil {
		rv.CleanPath = buildPath(cleanP, focusStep)
		if cx, cy, ok := poseAt(cleanP, focusStep); ok {
			rv.CleanX, rv.CleanY = cx, cy
			rv.CleanLabel = cleanP.name + " · 0.0"
			rv.CleanChipW = float64(len(rv.CleanLabel))*7.4 + 14
			rv.CleanChipX = math.Max(16, math.Min(svgW-rv.CleanChipW-16, cx+10))
			rv.CleanChipY = math.Max(16, cy-28)
		}
	}

	// Draw flagged player's shots & kills near the focus window.
	killSumX, killSumY, killN := 0.0, 0.0, 0
	lastKillMs := int64(0)
	if flaggedP != nil {
		for _, sh := range data.Shots {
			if uint32(sh[1]) != flaggedP.slot {
				continue
			}
			shMs := int64(sh[0])
			if shMs > focusMs || focusMs-shMs > 30_000 {
				continue
			}
			shStep := int32(shMs / stepMs)
			fx, fy, ok1 := poseAt(flaggedP, shStep)
			target := bySlot[uint32(sh[2])]
			if !ok1 || target == nil {
				continue
			}
			tx, ty, ok2 := poseAt(target, shStep)
			if !ok2 {
				continue
			}
			rv.Shots = append(rv.Shots, rpSeg{X1: fx, Y1: fy, X2: tx, Y2: ty})
			if sh[4] == 1 {
				rv.Kills = append(rv.Kills, rpPt{X: tx, Y: ty})
				killSumX += tx
				killSumY += ty
				killN++
				lastKillMs = shMs
			}
		}
	}
	if killN > 0 {
		label := fmt.Sprintf("%d kill · %s", killN, clock(lastKillMs))
		if killN > 1 {
			label = fmt.Sprintf("%d kills through wall · %s", killN, clock(lastKillMs))
		}
		rv.CalloutText = label
		rv.CalloutW = float64(len(label))*7.4 + 16
		rv.CalloutX = math.Max(16, math.Min(svgW-rv.CalloutW-16, (killSumX/float64(killN))-rv.CalloutW/2))
		rv.CalloutY = math.Min(svgH-34, (killSumY/float64(killN))+16)
	}

	// Other players (Team one = white dots, Team two = muted grey dots).
	teamOne := uint32(0)
	for i := range players {
		p := &players[i]
		if (flaggedP != nil && p.slot == flaggedP.slot) || (cleanP != nil && p.slot == cleanP.slot) {
			continue
		}
		if teamOne == 0 && p.team != 0 {
			teamOne = p.team
		}
		if px, py, ok := poseAt(p, focusStep); ok {
			pt := rpPt{X: px, Y: py}
			if p.team == teamOne || p.team == 1 {
				rv.TeamOneDots = append(rv.TeamOneDots, pt)
			} else {
				rv.TeamTwoDots = append(rv.TeamTwoDots, pt)
			}
		}
	}
	return rv, cleanRef
}

func undeltaI32(in []int32) []int32 {
	out := make([]int32, len(in))
	if len(in) == 0 {
		return out
	}
	out[0] = in[0]
	for i := 1; i < len(in); i++ {
		out[i] = out[i-1] + in[i]
	}
	return out
}

// groupOutlineBoxes turns consecutive 4-line closed rectangles into filled wall boxes,
// leaving any other segments as plain architectural wall lines.
func groupOutlineBoxes(lines [][4]int32, sx, sy func(float64) float64) ([]svgWallBox, []rpSeg) {
	var boxes []svgWallBox
	var rem []rpSeg
	i := 0
	for i < len(lines) {
		if i+3 < len(lines) {
			g := lines[i : i+4]
			minX, maxX := math.Inf(1), math.Inf(-1)
			minY, maxY := math.Inf(1), math.Inf(-1)
			axisAligned := true
			for _, l := range g {
				ax, ay, bx, by := float64(l[0]), float64(l[1]), float64(l[2]), float64(l[3])
				if ax != bx && ay != by {
					axisAligned = false
					break
				}
				minX = math.Min(minX, math.Min(ax, bx))
				maxX = math.Max(maxX, math.Max(ax, bx))
				minY = math.Min(minY, math.Min(ay, by))
				maxY = math.Max(maxY, math.Max(ay, by))
			}
			if axisAligned && maxX > minX && maxY > minY {
				closed := true
				for _, l := range g {
					ax, ay, bx, by := float64(l[0]), float64(l[1]), float64(l[2]), float64(l[3])
					onEdge := (ax == bx && (ax == minX || ax == maxX)) || (ay == by && (ay == minY || ay == maxY))
					if !onEdge {
						closed = false
						break
					}
				}
				if closed {
					x1, x2 := sx(minX), sx(maxX)
					y1, y2 := sy(maxY), sy(minY)
					boxes = append(boxes, svgWallBox{X: x1, Y: y1, W: math.Max(1, x2-x1), H: math.Max(1, y2-y1)})
					i += 4
					continue
				}
			}
		}
		l := lines[i]
		rem = append(rem, rpSeg{X1: sx(float64(l[0])), Y1: sy(float64(l[1])), X2: sx(float64(l[2])), Y2: sy(float64(l[3]))})
		i++
	}
	return boxes, rem
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, tenant string) {
	ctx := r.Context()
	now := s.now()
	d := settingsData{
		Tenant:    tenant,
		GameLabel: studioGameLabel(tenant),
		Domain:    tenant + ".carthagowatchdog.com",
	}
	if v, ok := s.CurrentViewer(r); ok {
		d.Admin = v.Admin()
	}
	if o, err := s.st.Overview(ctx, tenant, now.Add(-24*time.Hour), now.Add(-s.online), now); err == nil {
		d.OnlineCount = o.OnlineSessions
	}
	if bans, err := s.st.ListBans(ctx, tenant, 500); err == nil {
		for i := range bans {
			if !bans[i].Lifted() && !bans[i].Expired(now) && !bans[i].Pending(now) && !bans[i].InPool(now) {
				d.ActiveBans++
			}
		}
	}
	if maps, err := s.st.ListMapOutlines(ctx, tenant); err == nil {
		d.MapsCount = len(maps)
	}
	s.render(w, http.StatusOK, "settings", page{Title: "Settings", Nav: "settings", Tenant: tenant, Data: d})
}

func (s *Server) buildSessionsPageData(ctx context.Context, r *http.Request, tenant string) (overviewData, error) {
	d, err := s.buildOverviewData(ctx, r, tenant)
	if err != nil {
		return d, err
	}
	// On /sessions show up to 200 matching rows instead of overview's 6-row preview.
	return d, nil
}
