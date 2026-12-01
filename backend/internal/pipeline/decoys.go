package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

type decoyTrackState struct {
	tracker  analyzer.DecoyTracker
	reported bool
	lastSeen time.Time
}

const maxDecoyTrackStates = 8192

// DecoyInteractions records authenticated game-server phantom decoy interaction events for
// one player in a match. It is safe for concurrent callers: state updates are serialized on
// the pipeline worker goroutine.
//
// If sessionID is provided, it is verified against the authenticated tenant so a server
// cannot attach evidence to another tenant's session. Evidence is written with
// SourceGameplay / ObserverGameServer and honours TrialByDefault and never triggers
// standalone auto-ban or auto-kick.
func (p *Pipeline) DecoyInteractions(
	ctx context.Context,
	tenant, matchID, sessionID, playerHash string,
	events []analyzer.DecoyEvent,
) (recorded int, flagged bool, err error) {
	if len(events) == 0 {
		return 0, false, nil
	}
	trust := provenance.NoSession
	resolvedSession := ""
	resolvedPlayer := playerHash
	if sessionID != "" && p.sessions != nil {
		s, err := p.sessions.GetSession(ctx, sessionID)
		if err != nil || s.TenantID != tenant {
			return 0, false, fmt.Errorf("session %q does not belong to tenant %q", sessionID, tenant)
		}
		resolvedSession = s.SessionID
		resolvedPlayer = s.PlayerHash
		trust = int(s.TrustLevel)
	}
	if resolvedPlayer == "" {
		return 0, false, fmt.Errorf("player or valid session_id is required")
	}

	type result struct {
		recorded int
		flagged  bool
		err      error
	}
	res := make(chan result, 1)
	at := p.cfg.Now()
	fn := func() {
		rec, flg, e := p.onDecoyInteractions(tenant, matchID, resolvedSession, resolvedPlayer, trust, events, at)
		res <- result{rec, flg, e}
	}
	select {
	case p.q <- fn:
	case <-p.stop:
		return 0, false, ErrBusy
	case <-ctx.Done():
		return 0, false, ctx.Err()
	}
	select {
	case r := <-res:
		return r.recorded, r.flagged, r.err
	case <-ctx.Done():
		return 0, false, ctx.Err()
	}
}

func (p *Pipeline) onDecoyInteractions(
	tenant, matchID, sessionID, playerHash string,
	trust int,
	events []analyzer.DecoyEvent,
	at time.Time,
) (int, bool, error) {
	if p.decoys == nil {
		p.decoys = map[[3]string]*decoyTrackState{}
	}
	key := [3]string{tenant, matchID, playerHash}
	st := p.decoys[key]
	if st == nil {
		if len(p.decoys) >= maxDecoyTrackStates {
			return 0, false, ErrBusy
		}
		st = &decoyTrackState{}
		p.decoys[key] = st
	}
	st.lastSeen = at

	recorded := 0
	for _, ev := range events {
		if st.tracker.Add(ev, p.cfg.Rules.DecoyMaxAimErrorDeg) {
			recorded++
		}
	}
	if st.reported {
		return recorded, true, nil
	}
	e, ok := st.tracker.Evaluate(p.cfg.Rules)
	if !ok {
		return recorded, false, nil
	}
	e = p.cfg.Rules.Mark(e)
	st.reported = true

	rawBytes, _ := json.Marshal(map[string]any{
		"finding_code":    pb.FindingCode_FINDING_CODE_DECOY_INTERACTION.String(),
		"match_id":        matchID,
		"interactions":    st.tracker.Count(),
		"distinct_decoys": st.tracker.DistinctDecoys(),
		"decoy_ids":       st.tracker.DecoyIDs(),
	})
	row := store.Evidence{
		TenantID:   tenant,
		PlayerHash: playerHash,
		SessionID:  sessionID,
		MatchID:    matchID,
		Source:     store.SourceGameplay,
		Rule:       e.Rule,
		Severity:   int(e.Severity),
		Score:      e.Score,
		Integrity:  false,
		Summary:    e.Summary,
		Raw:        string(rawBytes),
		ObservedAt: at,
	}
	provenance.Stamp(&row, analyzer.TierSuspicious, store.ObserverGameServer, trust, matchID, "")
	if e.Trial != "" {
		provenance.Trial(&row, e.Trial)
	}
	if err := p.st.AddEvidence(context.Background(), []store.Evidence{row}); err != nil {
		st.reported = false
		return recorded, false, err
	}
	word := "detection"
	if row.Class == store.ClassTrial {
		word = "flag-only detection"
	}
	p.log.Info(word, "match", matchID, "player", playerHash, "rule", row.Rule, "severity", analyzer.Severity(row.Severity).String(), "summary", row.Summary)
	return recorded, true, nil
}
