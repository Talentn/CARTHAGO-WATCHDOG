package oracle

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

// BriefSignal is one human-readable contributing signal in a structured EvidenceBrief.
// It uses studio-facing labels only and never exposes raw model feature keys, weights or
// thresholds.
type BriefSignal struct {
	Category    string  `json:"category"` // behaviour_model | client_integrity | gameplay_rule | environment | input_forensics | cross_match | attestation
	Title       string  `json:"title"`
	Detail      string  `json:"detail"`
	Direction   string  `json:"direction"` // raises | lowers | context
	Strength    string  `json:"strength"`  // strong | moderate | weak
	Mechanism   string  `json:"mechanism,omitempty"`
	EvidenceIDs []int64 `json:"evidence_ids,omitempty"`
}

// EvidenceBrief is a structured, studio-friendly triage brief for a session. It works
// deterministically from the behaviour model, stored evidence, telemetry coverage and
// optional cross-match player trajectory, and enriches cleanly when an optional LLM
// analyst verdict is enabled and permitted (after blind human review).
type EvidenceBrief struct {
	SessionID         string        `json:"session_id"`
	PlayerHash        string        `json:"player_hash"`
	TriageTier        string        `json:"triage_tier"`
	PriorityScore     int           `json:"priority_score"`
	RecommendedAction string        `json:"recommended_action"`
	Headline          string        `json:"headline"`
	WhyFlagged        []string      `json:"why_flagged"`
	CautionNotes      []string      `json:"caution_notes"`
	TopSignals        []BriefSignal `json:"top_signals"`
	Corroboration     string        `json:"corroboration"`
	AttestationNote   string        `json:"attestation_note"`
	AnalystEnriched   bool          `json:"analyst_enriched"`
	AnalystNote       string        `json:"analyst_note,omitempty"`
}

// BriefInput gathers the facts used to build an EvidenceBrief.
type BriefInput struct {
	Session    store.Session
	Score      *store.OracleScore
	Evidence   []store.Evidence
	Telemetry  *store.Telemetry
	Trajectory *PlayerTrajectory
	Verdict    *store.OracleVerdict
	// IncludeAnalyst controls whether Verdict is woven into the brief. Callers rendering
	// an unlabelled session or player page MUST keep this false when an AI opinion is
	// hidden pending blind human review.
	IncludeAnalyst bool
}

var briefTrustLabels = [4]string{"Software key (no TPM)", "TPM key (unattested)", "Hardware attested", "Ranked boot"}

// BuildEvidenceBrief synthesises a deterministic, explainable studio EvidenceBrief for
// one session, optionally enriched with cross-match trajectory and revealed analyst text.
func BuildEvidenceBrief(in BriefInput) EvidenceBrief {
	b := EvidenceBrief{
		SessionID:  in.Session.SessionID,
		PlayerHash: in.Session.PlayerHash,
	}

	// Build a single-session fallback trajectory when no cross-match trajectory was passed.
	var traj PlayerTrajectory
	if in.Trajectory != nil {
		traj = *in.Trajectory
	} else {
		ti := TrajectoryInput{
			PlayerHash: in.Session.PlayerHash,
			Sessions:   []store.SessionRow{{Session: in.Session}},
			Evidence:   in.Evidence,
		}
		if in.Score != nil {
			ti.Scores = []store.OracleScore{*in.Score}
		}
		traj = AnalyzePlayerTrajectory(ti)
	}

	b.TriageTier = traj.TriageTier
	b.PriorityScore = traj.PriorityScore
	b.RecommendedAction = traj.RecommendedAction

	// 1. Inspect stored session evidence by mechanism and class.
	type mechAgg struct {
		mech      string
		rules     map[string]bool
		maxSev    int
		integrity bool
		ids       []int64
		count     int
		envOnly   bool
	}
	mechs := map[string]*mechAgg{}
	hasIntegrity := false
	hasGameplayOrStat := false
	hasOnlyEnvOrLow := true
	hasHealthIssue := false

	// Track the three dedicated hardware/kernel resistance signals across both
	// promoted and TrialByDefault (flag-only) rows so reviewers see clear context
	// and safe caution notes without violating trial/advisory invariants.
	var (
		byovdCount, byovdMaxSev     int
		byovdHashMatch, byovdActive bool
		byovdIDs                    []int64

		inputCount int
		inputIDs   []int64

		decoyCount, decoyMaxSev int
		decoyActive             bool
		decoyIDs                []int64
	)

	for i := range in.Evidence {
		e := &in.Evidence[i]
		if e.Bot {
			continue
		}
		switch e.Rule {
		case analyzer.RuleVulnerableDriver:
			byovdCount++
			if strings.Contains(e.Summary, "byovd_hash_match") {
				byovdHashMatch = true
			}
			if e.Class != store.ClassTrial && e.Severity > 0 {
				byovdActive = true
				if e.Severity > byovdMaxSev {
					byovdMaxSev = e.Severity
				}
			}
			if len(byovdIDs) < 6 {
				byovdIDs = append(byovdIDs, e.ID)
			}
			continue
		case analyzer.RuleInputAnomaly:
			inputCount++
			if len(inputIDs) < 6 {
				inputIDs = append(inputIDs, e.ID)
			}
			continue
		case analyzer.RuleDecoyInteraction:
			if e.Source != store.SourceGameplay {
				continue
			}
			decoyCount++
			if e.Class != store.ClassTrial && e.Severity > 0 {
				decoyActive = true
				hasGameplayOrStat = true
				if e.Severity > decoyMaxSev {
					decoyMaxSev = e.Severity
				}
				if e.Severity >= int(analyzer.SeverityMedium) {
					hasOnlyEnvOrLow = false
				}
			}
			if len(decoyIDs) < 6 {
				decoyIDs = append(decoyIDs, e.ID)
			}
			continue
		}
		if e.Severity <= 0 {
			continue
		}
		info := analyzer.InfoOf(e.Rule)
		if e.Class == store.ClassHealth || info.Class == analyzer.ClassHealth {
			hasHealthIssue = true
			continue
		}
		if !isCheatingMechanism(e) {
			continue
		}
		mech := evidenceMechanism(e)
		m := mechs[mech]
		if m == nil {
			m = &mechAgg{mech: mech, rules: map[string]bool{}, envOnly: true}
			mechs[mech] = m
		}
		m.rules[e.Rule] = true
		if e.Severity > m.maxSev {
			m.maxSev = e.Severity
		}
		if e.Integrity && e.Severity >= int(analyzer.SeverityMedium) {
			m.integrity = true
			hasIntegrity = true
		}
		if info.Class == analyzer.ClassStatistical || info.Class == analyzer.ClassBehavioural {
			hasGameplayOrStat = true
		}
		if info.Class != analyzer.ClassEnvironment && e.Severity >= int(analyzer.SeverityMedium) {
			m.envOnly = false
			hasOnlyEnvOrLow = false
		}
		m.count++
		if len(m.ids) < 6 {
			m.ids = append(m.ids, e.ID)
		}
	}
	if len(mechs) == 0 && !byovdActive && !decoyActive {
		hasOnlyEnvOrLow = false
	}

	// Sort mechanisms by severity then count.
	mechList := make([]*mechAgg, 0, len(mechs))
	for _, m := range mechs {
		mechList = append(mechList, m)
	}
	sort.Slice(mechList, func(i, j int) bool {
		if mechList[i].maxSev != mechList[j].maxSev {
			return mechList[i].maxSev > mechList[j].maxSev
		}
		if mechList[i].integrity != mechList[j].integrity {
			return mechList[i].integrity
		}
		if mechList[i].count != mechList[j].count {
			return mechList[i].count > mechList[j].count
		}
		return mechList[i].mech < mechList[j].mech
	})

	for _, m := range mechList {
		rules := make([]string, 0, len(m.rules))
		for r := range m.rules {
			rules = append(rules, r)
		}
		sort.Strings(rules)
		cat := "gameplay_rule"
		if m.integrity {
			cat = "client_integrity"
		}
		str := "weak"
		switch {
		case m.maxSev >= int(analyzer.SeverityHigh):
			str = "strong"
		case m.maxSev >= int(analyzer.SeverityMedium):
			str = "moderate"
		}
		label := MechanismLabel(m.mech)
		detail := fmt.Sprintf("%s (%s severity, %d %s)", strings.Join(rules, ", "), briefSeverityWord(m.maxSev), m.count, pluralWord(m.count, "finding", "findings"))
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:    cat,
			Title:       label,
			Detail:      detail,
			Direction:   "raises",
			Strength:    str,
			Mechanism:   label,
			EvidenceIDs: m.ids,
		})
		if m.maxSev >= int(analyzer.SeverityMedium) && !m.envOnly {
			b.WhyFlagged = append(b.WhyFlagged, fmt.Sprintf("%s fired on %s (%s severity).", label, strings.Join(rules, ", "), briefSeverityWord(m.maxSev)))
		}
	}

	// Dedicated structured briefs for the hardware/kernel resistance signals.
	if decoyCount > 0 {
		dir, str := "context", "weak"
		detail := fmt.Sprintf("Repeated interactions with invisible server-only decoys (%d %s, flag-only trial)", decoyCount, pluralWord(decoyCount, "finding", "findings"))
		if decoyActive {
			dir = "raises"
			if decoyMaxSev >= int(analyzer.SeverityHigh) {
				str = "strong"
			} else {
				str = "moderate"
			}
			detail = fmt.Sprintf("Repeated interactions with invisible server-only decoys (%s severity, %d %s)", briefSeverityWord(decoyMaxSev), decoyCount, pluralWord(decoyCount, "finding", "findings"))
			if decoyMaxSev >= int(analyzer.SeverityMedium) {
				b.WhyFlagged = append(b.WhyFlagged, fmt.Sprintf("Server-side phantom decoy interaction fired on repeated corroborated aiming or firing against invisible decoys (%s severity).", briefSeverityWord(decoyMaxSev)))
			}
		}
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:    "gameplay_rule",
			Title:       "Server-side phantom decoy interaction",
			Detail:      detail,
			Direction:   dir,
			Strength:    str,
			Mechanism:   MechanismLabel(analyzer.MechGameplay),
			EvidenceIDs: decoyIDs,
		})
	}
	if byovdCount > 0 {
		matchKind := "documented vulnerable driver family name match"
		str := "weak"
		dir := "context"
		if byovdHashMatch {
			matchKind = "exact SHA-256 blocklist match"
			str = "moderate"
		}
		suffix := ", flag-only trial"
		if byovdActive {
			suffix = ""
			if byovdHashMatch && byovdMaxSev >= int(analyzer.SeverityMedium) {
				dir = "raises"
				b.WhyFlagged = append(b.WhyFlagged, "Vulnerable kernel driver (BYOVD) matched an exact SHA-256 blocklist entry (corroborating kernel-surface context).")
			}
		}
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:    "environment",
			Title:       "Vulnerable kernel driver (BYOVD)",
			Detail:      fmt.Sprintf("%s (%d %s%s)", strings.ToUpper(matchKind[:1])+matchKind[1:], byovdCount, pluralWord(byovdCount, "finding", "findings"), suffix),
			Direction:   dir,
			Strength:    str,
			Mechanism:   MechanismLabel(analyzer.MechDrivers),
			EvidenceIDs: byovdIDs,
		})
	}
	if inputCount > 0 {
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:    "input_forensics",
			Title:       "Mouse Raw Input / HID forensics",
			Detail:      fmt.Sprintf("Advisory user-mode mouse/HID anomaly observed (%d %s, trial/advisory only)", inputCount, pluralWord(inputCount, "finding", "findings")),
			Direction:   "context",
			Strength:    "weak",
			Mechanism:   MechanismLabel(analyzer.MechInput),
			EvidenceIDs: inputIDs,
		})
	}

	// 2. Behaviour model signals (using human labels only, never raw keys or floats).
	var loweringLabels []string
	if in.Score != nil {
		var sigs []Signal
		_ = json.Unmarshal([]byte(in.Score.Signals), &sigs)
		for _, sg := range sigs {
			if sg.Label == "" || sg.Effect == 0 {
				continue
			}
			dir := "raises"
			if sg.Effect < 0 {
				dir = "lowers"
				loweringLabels = append(loweringLabels, sg.Label)
			}
			str := briefEffectStrength(sg.Effect)
			if len(b.TopSignals) < 8 {
				b.TopSignals = append(b.TopSignals, BriefSignal{
					Category:  "behaviour_model",
					Title:     sg.Label,
					Detail:    fmt.Sprintf("Behaviour model signal (%s score, %s effect)", dir, str),
					Direction: dir,
					Strength:  str,
				})
			}
		}
		pct := int(math.Round(100 * in.Score.Score))
		if in.Score.Band == store.OracleBandReview {
			b.WhyFlagged = append(b.WhyFlagged, fmt.Sprintf("Behaviour model placed this session in the review band (score %d/100).", pct))
		} else if in.Score.Band == store.OracleBandWatch {
			b.WhyFlagged = append(b.WhyFlagged, fmt.Sprintf("Behaviour model placed this session in the watch band (score %d/100).", pct))
		}
	}

	// 3. Cross-match trajectory context.
	if traj.ToggleDetected {
		deltaPts := int(math.Round(100 * traj.ToggleDelta))
		basePts := int(math.Round(100 * traj.BaselineScore))
		peakPts := int(math.Round(100 * traj.PeakScore))
		detail := fmt.Sprintf("Score jumped +%d pts from clean baseline (%d/100) to peak (%d/100) across %d sessions.", deltaPts, basePts, peakPts, traj.SessionCount)
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:  "cross_match",
			Title:     "Cross-match toggle shift",
			Detail:    detail,
			Direction: "raises",
			Strength:  "strong",
		})
		b.WhyFlagged = append(b.WhyFlagged, "Possible toggle behaviour: "+detail)
	} else if traj.PersistentRisk {
		detail := fmt.Sprintf("%d of %d sessions elevated (recent mean %d/100).", traj.ElevatedSessions, traj.SessionCount, int(math.Round(100*traj.RecentScore)))
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:  "cross_match",
			Title:     "Persistent cross-match risk",
			Detail:    detail,
			Direction: "raises",
			Strength:  "strong",
		})
		b.WhyFlagged = append(b.WhyFlagged, "Persistent elevated risk across multiple matches: "+detail)
	}
	if len(traj.RepeatedModules) > 0 {
		b.WhyFlagged = append(b.WhyFlagged, fmt.Sprintf("Suspicious module(s) repeated across multiple sessions: %s.", strings.Join(traj.RepeatedModules, ", ")))
	}
	if traj.TrustDowngrade {
		fromTrust := briefTrustLabels[min(traj.PeakTrustLevel, 3)]
		toTrust := briefTrustLabels[min(traj.LatestTrustLevel, 3)]
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:  "attestation",
			Title:     "Trust level downgrade",
			Detail:    fmt.Sprintf("Dropped from %s to %s across recent sessions.", fromTrust, toTrust),
			Direction: "context",
			Strength:  "moderate",
		})
		if traj.ElevatedSessions > 0 {
			b.WhyFlagged = append(b.WhyFlagged, fmt.Sprintf("Device trust downgraded from %s to %s alongside elevated risk.", fromTrust, toTrust))
		}
	}
	if traj.DMAProtectionDropped {
		b.TopSignals = append(b.TopSignals, BriefSignal{
			Category:  "attestation",
			Title:     "Kernel DMA Protection dropped",
			Detail:    "IOMMU / Kernel DMA Protection was enforced in an earlier session but not in the latest session.",
			Direction: "context",
			Strength:  "moderate",
		})
		if traj.ElevatedSessions > 0 {
			b.WhyFlagged = append(b.WhyFlagged, "Kernel DMA Protection (IOMMU) was enforced in prior sessions but absent during elevated risk.")
		}
	}

	// 4. Corroboration & Attestation summaries.
	if traj.DistinctMechanisms == 0 {
		b.Corroboration = fmt.Sprintf("No detection mechanisms fired across %d %s.", max(1, traj.SessionCount), pluralWord(max(1, traj.SessionCount), "session", "sessions"))
	} else {
		names := make([]string, 0, len(traj.Mechanisms))
		for _, m := range traj.Mechanisms {
			names = append(names, MechanismLabel(m))
		}
		b.Corroboration = fmt.Sprintf("%d independent %s across %d %s (%s).",
			traj.DistinctMechanisms, pluralWord(traj.DistinctMechanisms, "mechanism", "mechanisms"),
			max(1, traj.SessionCount), pluralWord(max(1, traj.SessionCount), "session", "sessions"),
			strings.Join(names, ", "))
	}

	trustIdx := min(in.Session.TrustLevel, 3)
	attNote := "Device trust: " + briefTrustLabels[trustIdx] + "."
	if in.Session.AttestFlags&protocol.FlagDMAProtection != 0 {
		attNote += " Kernel DMA Protection (IOMMU): enforced."
	} else if in.Session.TrustLevel >= protocol.TrustAttested {
		attNote += " Kernel DMA Protection (IOMMU): not reported enforced."
	}
	if in.Session.AttestFlags&protocol.FlagAttestationExpired != 0 {
		attNote += " Attestation expired before renewal."
	}
	if in.Telemetry != nil && in.Telemetry.CoverageLevel != "" {
		attNote += fmt.Sprintf(" Scanner coverage: %s.", in.Telemetry.CoverageLevel)
	}
	b.AttestationNote = attNote

	// 5. Counter-Evidence / Caution Notes (fairness guardrails for moderators).
	if traj.Pattern == PatternSingleSpike && !hasIntegrity {
		b.CautionNotes = append(b.CautionNotes, "Single-session spike only — no prior elevated sessions on record; watch before acting.")
	}
	if traj.SessionCount <= 1 {
		b.CautionNotes = append(b.CautionNotes, "Low sample count (1 session recorded) — limited player baseline for comparison.")
	}
	if in.Session.TrustLevel <= protocol.TrustTPMKey && !hasIntegrity && !hasGameplayOrStat && (in.Score == nil || in.Score.Band == store.OracleBandClear) {
		b.CautionNotes = append(b.CautionNotes, "Degraded or unattested trust level without behavioural or integrity corroboration — does not prove cheating.")
	} else if traj.TrustDowngrade && traj.ElevatedSessions == 0 {
		b.CautionNotes = append(b.CautionNotes, "Trust level dropped with no suspicious activity — player may have switched machines or disabled TPM.")
	}
	if traj.DMAProtectionDropped && traj.ElevatedSessions == 0 {
		b.CautionNotes = append(b.CautionNotes, "Kernel DMA Protection (IOMMU) was not active compared to prior sessions, with no suspicious activity — player may have changed hardware or BIOS settings.")
	}
	if byovdCount > 0 {
		b.CautionNotes = append(b.CautionNotes, "Vulnerable kernel driver (BYOVD) match is environment context (legitimate RGB, hardware monitoring, and motherboard utilities also ship vulnerable drivers) — never triggers a standalone auto-ban without independent corroboration.")
	}
	if inputCount > 0 {
		b.CautionNotes = append(b.CautionNotes, "User-mode mouse Raw Input / HID forensics is advisory/trial-only (legitimate multi-mouse setups, trackpads, KVM switches, or accessibility tools can trigger HID indicators) — never justifies a standalone ban or kick.")
	}
	if decoyCount > 0 {
		b.CautionNotes = append(b.CautionNotes, "Server-side phantom decoy hits are server-authoritative behavioural evidence (never accepted from the client), but still require human review and multi-mechanism corroboration before enforcement.")
	}
	if hasHealthIssue || (in.Telemetry != nil && (in.Telemetry.CoverageLevel == "degraded" || in.Telemetry.CoverageLevel == "none")) {
		b.CautionNotes = append(b.CautionNotes, "Scanner coverage was degraded or had health gaps in this session — missing scans are never proof of cheating.")
	}
	if !hasIntegrity && (hasGameplayOrStat || (in.Score != nil && in.Score.Band != store.OracleBandClear)) {
		b.CautionNotes = append(b.CautionNotes, "Behavioural and statistical signals only (no client integrity finding) — advisory only, never justifies an automatic ban.")
	}
	if hasOnlyEnvOrLow {
		b.CautionNotes = append(b.CautionNotes, "Only low-severity or environment findings (overlays, background tools) — verify benign software before acting.")
	}
	if len(loweringLabels) > 0 && len(b.WhyFlagged) > 0 {
		b.CautionNotes = append(b.CautionNotes, fmt.Sprintf("Counter-signals lowered the model score (%s), partially offsetting the alert.", strings.Join(loweringLabels, ", ")))
	}
	if in.Score != nil && in.Score.MatchID == "" && !hasIntegrity {
		b.CautionNotes = append(b.CautionNotes, "No match gameplay telemetry recorded for this session — score reflects client context only.")
	}

	// 6. Optional analyst enrichment (only when allowed by blind-review policy).
	if in.IncludeAnalyst && in.Verdict != nil && in.Verdict.Status == store.OracleVerdictOK {
		b.AnalystEnriched = true
		kind := strings.ReplaceAll(in.Verdict.CheatType, "_", " ")
		if in.Verdict.Summary != "" {
			b.AnalystNote = fmt.Sprintf("Analyst (%s, %d%% confidence, %s): %s", in.Verdict.Provider, in.Verdict.Confidence, kind, in.Verdict.Summary)
		} else {
			b.AnalystNote = fmt.Sprintf("Analyst (%s, %d%% confidence): %s", in.Verdict.Provider, in.Verdict.Confidence, kind)
		}
	}

	// 7. Headline synthesis.
	switch {
	case len(b.WhyFlagged) == 0:
		b.Headline = "No actionable anomaly in this session."
	case traj.ToggleDetected:
		b.Headline = fmt.Sprintf("Toggle pattern flagged for %s (priority %d/100).", strings.ToLower(NextActionName(b.RecommendedAction)), b.PriorityScore)
	case hasIntegrity && traj.DistinctMechanisms >= 2:
		b.Headline = fmt.Sprintf("Corroborated integrity & behavioural risk — %s (priority %d/100).", strings.ToLower(NextActionName(b.RecommendedAction)), b.PriorityScore)
	case hasIntegrity:
		b.Headline = fmt.Sprintf("Client integrity anomaly — %s (priority %d/100).", strings.ToLower(NextActionName(b.RecommendedAction)), b.PriorityScore)
	case traj.PersistentRisk:
		b.Headline = fmt.Sprintf("Persistent multi-match anomaly — %s (priority %d/100).", strings.ToLower(NextActionName(b.RecommendedAction)), b.PriorityScore)
	default:
		b.Headline = fmt.Sprintf("%s — %s (priority %d/100).", TriageTierName(b.TriageTier), strings.ToLower(NextActionName(b.RecommendedAction)), b.PriorityScore)
	}

	if len(b.TopSignals) > 6 {
		b.TopSignals = b.TopSignals[:6]
	}
	return b
}

func briefSeverityWord(sev int) string {
	words := [5]string{"info", "low", "medium", "high", "critical"}
	if sev >= 0 && sev < len(words) {
		return words[sev]
	}
	return "unknown"
}

func briefEffectStrength(effect float64) string {
	switch a := math.Abs(effect); {
	case a >= 2:
		return "strong"
	case a >= 0.75:
		return "moderate"
	}
	return "weak"
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
