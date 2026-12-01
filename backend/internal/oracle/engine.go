package oracle

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/pipeline"
	"carthago/backend/internal/store"
)

// Store is what the engine reads and writes. It reads evidence and telemetry the
// pipeline stored; it writes only Oracle rows.
type Store interface {
	store.OracleStore
	ListEvidence(ctx context.Context, tenant string, f store.EvidenceFilter) ([]store.Evidence, error)
	GetTelemetry(ctx context.Context, tenant, sessionID string) (*store.Telemetry, error)
	GetSession(ctx context.Context, sessionID string) (*store.Session, error)
}

// CaseEnqueuer persists an Oracle score and queued case together with a durable River
// background job inside one PostgreSQL transaction.
type CaseEnqueuer interface {
	PutOracleScoreAndEnqueueCase(ctx context.Context, score *store.OracleScore, c *store.OracleCase) error
	EnqueueOracleCase(ctx context.Context, tenant, sessionID string, dueAt time.Time) error
}

type Config struct {
	Bundle *Bundle
	// Analyst is nil when the analyst is off; sessions are still scored.
	Analyst *analyst.Analyst
	// Enqueuer, when set, runs analyst case reviews and retries through durable River jobs
	// on PostgreSQL instead of the in-process polling loop.
	Enqueuer CaseEnqueuer
	// PseudonymKey keys the pseudonyms in case files. It should outlive a restart, or the
	// same case gets a new name and is judged again.
	PseudonymKey []byte
	// ReviewLive lets the analyst review a session while it is still connected. By
	// default a case waits until the session has ended (closed, kicked, or silent for
	// EndedAfter): the analyst's model is the one expensive thing the Oracle runs, and on
	// a machine that also hosts the game it should not compete with a match in progress.
	// Scoring is unaffected; it is cheap and always live.
	ReviewLive bool
	// EndedAfter is how long a session must have sent no heartbeat to count as ended.
	// Default 2 minutes.
	EndedAfter time.Duration
	// Settle is how long a session's evidence must have been quiet before its case goes
	// to the analyst, so a burst of findings makes one case and not ten. Default 20 s.
	Settle time.Duration
	// Rescore bounds how often a heartbeat without new evidence rescores a session.
	Rescore time.Duration
	// RetryAfter is how long a case that got no verdict waits before its first retry.
	// Later retries double the wait up to RetryMax. Default 10 minutes.
	RetryAfter time.Duration
	// RetryMax caps the wait between retries of a failed or rate-limited case. Default 6 h.
	RetryMax time.Duration
	// CaseMaxAge is how long a case keeps being retried before it is given up on.
	// Default 7 days.
	CaseMaxAge time.Duration
	// QueueSize bounds the events waiting to be scored. Default 4096.
	QueueSize int
	Now       func() time.Time
}

// Status describes the running engine for the startup line and the dashboard label. It
// holds names and versions only.
type Status struct {
	BundleID       string
	ModelID        string
	FeatureVersion int
	Analyst        string // provider name, or "off"
	AnalystModel   string
	PromptVersion  string
}

// Engine is the running Oracle. It implements pipeline.Observer.
type Engine struct {
	cfg    Config
	st     Store
	log    *slog.Logger
	pseudo *analyst.Pseudonymiser

	events        chan event
	cases         chan caseJob
	done          chan [2]string
	flushReq      chan chan struct{}
	eventsPending atomic.Int64
	dropped       atomic.Uint64

	// Owned by the scoring goroutine. The analyst's case queue itself lives in the store
	// (oracle_cases) so waiting and failed cases outlive a restart; inFlight and
	// deferredLive hold only this process's transient state.
	sessions     map[[2]string]*sessionState
	inFlight     map[[2]string]bool
	deferredLive map[[2]string]time.Time
	waiters      []chan struct{}

	// seenMu guards lastSeen for ProcessCase calls arriving from River worker goroutines.
	seenMu   sync.RWMutex
	lastSeen map[[2]string]time.Time
}

type event struct {
	match   bool
	tenant  string
	matchID string
	players []pipeline.MatchPlayer
	sess    store.Session
	fresh   bool
	at      time.Time
}

type sessionState struct {
	sess     store.Session
	loaded   bool        // the stored score was looked up
	gameplay Vector      // the match part of the highest-scoring match; missing when none
	own      BaselineOwn // that match's values of the baseline's own signals
	matchID  string
	scoredAt time.Time
	seenAt   time.Time
}

type caseJob struct {
	key    [2]string
	sess   store.Session
	queued store.OracleCase
	c      *analyst.Case
	hash   string
}

var _ pipeline.Observer = (*Engine)(nil)

func New(cfg Config, st Store, log *slog.Logger) (*Engine, error) {
	if cfg.Bundle == nil {
		return nil, ErrNoBundle
	}
	if len(cfg.PseudonymKey) < 16 {
		return nil, errors.New("oracle: pseudonym key must be at least 16 bytes")
	}
	if cfg.Settle <= 0 {
		cfg.Settle = 20 * time.Second
	}
	if cfg.EndedAfter <= 0 {
		cfg.EndedAfter = 2 * time.Minute
	}
	if cfg.Rescore <= 0 {
		cfg.Rescore = time.Minute
	}
	if cfg.RetryAfter <= 0 {
		cfg.RetryAfter = 10 * time.Minute
	}
	if cfg.RetryMax <= 0 {
		cfg.RetryMax = max(6*time.Hour, cfg.RetryAfter)
	}
	if cfg.CaseMaxAge <= 0 {
		cfg.CaseMaxAge = 7 * 24 * time.Hour
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 4096
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Engine{
		cfg:          cfg,
		st:           st,
		log:          log,
		pseudo:       analyst.NewPseudonymiser(cfg.PseudonymKey),
		events:       make(chan event, cfg.QueueSize),
		cases:        make(chan caseJob, 64),
		done:         make(chan [2]string, 64),
		flushReq:     make(chan chan struct{}, 16),
		sessions:     map[[2]string]*sessionState{},
		inFlight:     map[[2]string]bool{},
		deferredLive: map[[2]string]time.Time{},
		lastSeen:     map[[2]string]time.Time{},
	}, nil
}

func (e *Engine) Status() Status {
	m := e.cfg.Bundle.Manifest
	s := Status{BundleID: m.BundleID, ModelID: m.Behaviour.ID, FeatureVersion: m.Behaviour.FeatureVersion, Analyst: "off"}
	if a := e.cfg.Analyst; a != nil {
		s.Analyst, s.AnalystModel, s.PromptVersion = a.Provider().Name(), a.Provider().Model(), a.PromptVersion()
	}
	return s
}

func (e *Engine) offer(ev event) {
	e.eventsPending.Add(1)
	select {
	case e.events <- ev:
	default:
		e.eventsPending.Add(-1)
		if e.dropped.Add(1) == 1 {
			e.log.Warn("Carthago Oracle is behind: scoring events are being dropped")
		}
	}
}

// MatchFinished and SessionActivity are called on the pipeline's worker. They queue and
// return.
func (e *Engine) MatchFinished(tenant, matchID string, players []pipeline.MatchPlayer, at time.Time) {
	e.offer(event{match: true, tenant: tenant, matchID: matchID, players: players, at: at})
}

func (e *Engine) SessionActivity(sess store.Session, newEvidence bool, at time.Time) {
	e.offer(event{sess: sess, fresh: newEvidence, at: at})
}

// Run scores sessions and reviews cases until ctx is done. When Config.Enqueuer is set
// (PostgreSQL + River), analyst reviews are executed by River workers via ProcessCase
// instead of an in-process polling goroutine.
func (e *Engine) Run(ctx context.Context) {
	var wg sync.WaitGroup
	if e.cfg.Enqueuer == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.reviewLoop(ctx)
		}()
	} else {
		e.requeueWaiting(ctx)
	}
	interval := max(min(e.cfg.Settle, 5*time.Second)/2, 5*time.Millisecond)
	if e.cfg.Enqueuer != nil {
		interval = time.Minute
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	if e.cfg.Enqueuer == nil {
		// Pick up any cases left waiting in the store before this process started.
		e.sweep(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			e.releaseWaiters()
			return
		case ev := <-e.events:
			e.handle(ctx, ev)
			e.eventsPending.Add(-1)
			e.checkWaiters(ctx)
		case k := <-e.done:
			delete(e.inFlight, k)
			e.checkWaiters(ctx)
		case <-tick.C:
			if e.cfg.Enqueuer == nil {
				e.sweep(ctx)
			} else {
				e.pruneSessionCache()
			}
			e.checkWaiters(ctx)
		case w := <-e.flushReq:
			e.waiters = append(e.waiters, w)
			if e.cfg.Enqueuer == nil {
				e.sweep(ctx)
			}
			e.checkWaiters(ctx)
		}
	}
}

func (e *Engine) pruneSessionCache() {
	now := e.cfg.Now()
	for k, s := range e.sessions {
		if !e.inFlight[k] && now.Sub(s.seenAt) > 2*time.Hour {
			delete(e.sessions, k)
			e.seenMu.Lock()
			delete(e.lastSeen, k)
			e.seenMu.Unlock()
		}
	}
}

// requeueWaiting ensures every waiting oracle_cases row in the database has a River job
// after startup (deduplicated by River's uniqueness constraints).
func (e *Engine) requeueWaiting(ctx context.Context) {
	if e.cfg.Analyst == nil || e.cfg.Enqueuer == nil {
		return
	}
	horizon := e.cfg.Now().Add(365 * 24 * time.Hour)
	due, err := e.st.DueOracleCases(ctx, horizon, 512)
	if err != nil {
		e.log.Warn("Carthago Oracle: read waiting cases on startup", "err", err)
		return
	}
	for i := range due {
		c := &due[i]
		if err := e.cfg.Enqueuer.EnqueueOracleCase(ctx, c.TenantID, c.SessionID, c.DueAt); err != nil {
			e.log.Warn("Carthago Oracle: requeue case on startup", "session", c.SessionID, "err", err)
		}
	}
}

// Flush waits until everything queued so far has been scored and every due or newly
// settling case has been tried (or found to need no review). Cases waiting for a later
// retry or for a live session to end do not block Flush. For tests and the offline tools.
func (e *Engine) Flush(ctx context.Context) {
	wait := make(chan struct{})
	select {
	case e.flushReq <- wait:
	case <-ctx.Done():
		return
	}
	select {
	case <-wait:
	case <-ctx.Done():
	}
}

func (e *Engine) releaseWaiters() {
	for _, w := range e.waiters {
		close(w)
	}
	e.waiters = nil
}

func (e *Engine) checkWaiters(ctx context.Context) {
	if len(e.waiters) == 0 || e.eventsPending.Load() > 0 || len(e.inFlight) > 0 {
		return
	}
	if e.cfg.Analyst != nil && e.cfg.Enqueuer == nil {
		now := e.cfg.Now()
		due, err := e.st.DueOracleCases(ctx, now.Add(e.cfg.Settle), 64)
		if err == nil {
			hasDueNow := false
			for i := range due {
				if !due[i].DueAt.After(now) {
					hasDueNow = true
					break
				}
			}
			if hasDueNow {
				e.sweep(ctx)
				if len(e.inFlight) > 0 {
					return
				}
				due, err = e.st.DueOracleCases(ctx, now.Add(e.cfg.Settle), 64)
			}
			if err == nil {
				for i := range due {
					c := &due[i]
					k := [2]string{c.TenantID, c.SessionID}
					if !c.DueAt.After(now) {
						return
					}
					if c.Attempts == 0 {
						if d, ok := e.deferredLive[k]; !ok || c.DueAt.Before(d) {
							return // freshly queued case waiting out Settle
						}
					}
				}
			}
		}
	}
	e.releaseWaiters()
}

func (e *Engine) state(ctx context.Context, sess store.Session) *sessionState {
	k := [2]string{sess.TenantID, sess.SessionID}
	s := e.sessions[k]
	if s == nil {
		s = &sessionState{gameplay: Missing(), own: NoOwnSignals()}
		e.sessions[k] = s
	}
	s.sess = sess
	if !s.loaded {
		// After a restart the best match so far is taken back from the stored score.
		s.loaded = true
		if row, err := e.st.GetOracleScore(ctx, sess.TenantID, sess.SessionID); err == nil && row != nil &&
			row.FeatureVersion == FeatureVersion && row.MatchID != "" {
			var v Vector
			if json.Unmarshal([]byte(row.Features), &v) == nil {
				for i := NumGameplay; i < NumFeatures; i++ {
					v[i] = math.NaN()
				}
				s.gameplay, s.matchID = v, row.MatchID
				if b, _, err := ParseBaseline(row.Features); err == nil {
					s.own = b.Own()
				}
			}
		}
	}
	return s
}

func (e *Engine) handle(ctx context.Context, ev event) {
	if !ev.match {
		s := e.state(ctx, ev.sess)
		s.seenAt = ev.at
		e.recordSeen([2]string{ev.sess.TenantID, ev.sess.SessionID}, ev.at)
		if ev.fresh || s.scoredAt.IsZero() || ev.at.Sub(s.scoredAt) >= e.cfg.Rescore {
			e.score(ctx, s, nil, NoOwnSignals(), "", ev.at)
		}
		return
	}
	for i := range ev.players {
		p := &ev.players[i]
		s := e.state(ctx, p.Session)
		s.seenAt = ev.at
		e.recordSeen([2]string{p.Session.TenantID, p.Session.SessionID}, ev.at)
		g := Missing()
		GameplayFeatures(&g, p)
		e.score(ctx, s, &g, OwnSignals(p), ev.matchID, ev.at)
	}
}

func (e *Engine) recordSeen(k [2]string, at time.Time) {
	e.seenMu.Lock()
	e.lastSeen[k] = at
	e.seenMu.Unlock()
}

// score rescores a session and stores the result. With a new match, the match replaces
// the session's best one if it scores higher under the session's current client evidence.
func (e *Engine) score(ctx context.Context, s *sessionState, match *Vector, own BaselineOwn, matchID string, at time.Time) {
	sess := s.sess
	evidence, err := LoadSessionEvidence(ctx, e.st, sess.TenantID, sess.SessionID, DefaultEvidenceLimit)
	if err != nil {
		e.log.Warn("Carthago Oracle: read evidence", "session", sess.SessionID, "err", err)
		return
	}
	tel, err := e.st.GetTelemetry(ctx, sess.TenantID, sess.SessionID)
	if err != nil {
		tel = nil
	}
	model := e.cfg.Bundle.Model
	full := func(g Vector) Vector {
		ClientFeatures(&g, sess.TrustLevel, evidence, tel)
		return g
	}
	v := full(s.gameplay)
	if match != nil {
		if nv := full(*match); s.matchID == "" || first(model.Score(nv)) > first(model.Score(v)) {
			s.gameplay, s.own, s.matchID, v = *match, own, matchID, nv
		}
	}
	s.scoredAt = at
	row := e.cfg.Bundle.ScoreRow(sess, v, s.matchID, at)
	row.Features = WithBaseline(row.Features, s.own, CertainFinding(evidence))
	band := row.Band
	needsCase := e.cfg.Analyst != nil && (band == store.OracleBandReview || flaggedByRules(evidence))
	if needsCase && e.cfg.Enqueuer != nil {
		now := e.cfg.Now()
		c := &store.OracleCase{
			TenantID:   sess.TenantID,
			SessionID:  sess.SessionID,
			PlayerHash: sess.PlayerHash,
			DueAt:      now.Add(e.cfg.Settle),
			CreatedAt:  now,
		}
		if err := e.cfg.Enqueuer.PutOracleScoreAndEnqueueCase(ctx, row, c); err != nil {
			e.log.Warn("Carthago Oracle: store score and enqueue case", "session", sess.SessionID, "err", err)
			return
		}
		e.log.Debug("Carthago Oracle scored", "session", sess.SessionID, "band", band)
		delete(e.deferredLive, [2]string{sess.TenantID, sess.SessionID})
		return
	}
	if err := e.st.PutOracleScore(ctx, row); err != nil {
		e.log.Warn("Carthago Oracle: store score", "session", sess.SessionID, "err", err)
		return
	}
	e.log.Debug("Carthago Oracle scored", "session", sess.SessionID, "band", band)
	if needsCase {
		now := e.cfg.Now()
		if _, err := e.st.QueueOracleCase(ctx, &store.OracleCase{
			TenantID:   sess.TenantID,
			SessionID:  sess.SessionID,
			PlayerHash: sess.PlayerHash,
			DueAt:      now.Add(e.cfg.Settle),
			CreatedAt:  now,
		}); err != nil {
			e.log.Warn("Carthago Oracle: queue case", "session", sess.SessionID, "err", err)
			return
		}
		delete(e.deferredLive, [2]string{sess.TenantID, sess.SessionID})
	}
}

func first(score float64, _ [NumFeatures]float64) float64 { return score }

// ScoreRow scores a feature vector with the bundle's model and returns the row the
// engine stores for the session.
func (b *Bundle) ScoreRow(sess store.Session, v Vector, matchID string, at time.Time) *store.OracleScore {
	sc, contrib := b.Model.Score(v)
	signals, _ := json.Marshal(TopSignals(contrib, 5))
	features, _ := json.Marshal(v)
	return &store.OracleScore{TenantID: sess.TenantID, SessionID: sess.SessionID, PlayerHash: sess.PlayerHash, MatchID: matchID,
		ModelID: b.Manifest.Behaviour.ID, FeatureVersion: FeatureVersion, Score: math.Round(sc*1e4) / 1e4, Band: b.Manifest.Thresholds.Band(sc),
		Signals: string(signals), Features: string(features), UpdatedAt: at}
}

// CaseInput gathers what a case is built from: the session, its stored evidence (oldest
// first, so a case's evidence ids do not shift when newer rows arrive) and its score row,
// which may be nil.
func CaseInput(sess store.Session, evidence []store.Evidence, row *store.OracleScore) analyst.Input {
	evidence = append([]store.Evidence(nil), evidence...)
	sort.SliceStable(evidence, func(i, j int) bool { return evidence[i].ID < evidence[j].ID })
	in := analyst.Input{TenantID: sess.TenantID, PlayerHash: sess.PlayerHash, SessionID: sess.SessionID,
		TrustLevel: sess.TrustLevel, AttestFlags: sess.AttestFlags, Evidence: evidence, SignalKeys: signalKeys}
	if row != nil {
		in.Scored, in.Score, in.Band = true, row.Score, row.Band
		var sigs []Signal
		_ = json.Unmarshal([]byte(row.Signals), &sigs)
		for _, sg := range sigs {
			in.Signals = append(in.Signals, analyst.Signal{Key: sg.Key, Family: sg.Family, Effect: sg.Effect})
		}
	}
	return in
}

// FlaggedByRules reports whether the rules produced something a reviewer would look at.
func FlaggedByRules(evidence []store.Evidence) bool { return flaggedByRules(evidence) }

// flaggedByRules reports whether the rules produced something a reviewer would look at.
func flaggedByRules(evidence []store.Evidence) bool {
	for i := range evidence {
		if !evidence[i].Bot && evidence[i].Severity >= 2 {
			return true
		}
	}
	return false
}

// sweep sends due cases from the store to the analyst and forgets quiet scoring state.
func (e *Engine) sweep(ctx context.Context) {
	now := e.cfg.Now()
	for k, s := range e.sessions {
		if !e.inFlight[k] && now.Sub(s.seenAt) > 2*time.Hour {
			delete(e.sessions, k)
		}
	}
	if e.cfg.Analyst == nil {
		return
	}
	due, err := e.st.DueOracleCases(ctx, now, 64)
	if err != nil {
		e.log.Warn("Carthago Oracle: read case queue", "err", err)
		return
	}
	for i := range due {
		c := due[i]
		k := [2]string{c.TenantID, c.SessionID}
		if e.inFlight[k] {
			continue
		}
		sess, err := e.st.GetSession(ctx, c.SessionID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && (sess == nil || sess.TenantID != c.TenantID)) {
			_ = e.st.DeleteOracleCase(ctx, c.TenantID, c.SessionID)
			delete(e.deferredLive, k)
			continue
		}
		if err != nil {
			e.log.Warn("Carthago Oracle: read session", "session", c.SessionID, "err", err)
			continue
		}
		if !e.cfg.ReviewLive && !e.ended(sess, k, now) {
			next := now.Add(min(e.cfg.EndedAfter/4, 15*time.Second))
			c.DueAt, c.UpdatedAt = next, now
			if err := e.st.SetOracleCase(ctx, &c); err == nil {
				e.deferredLive[k] = next
			}
			continue
		}
		delete(e.deferredLive, k)
		job, plan, reason, deferUntil := e.buildCase(ctx, *sess, c, now)
		switch plan {
		case planSkip:
			continue
		case planDone:
			c.State, c.Reason, c.UpdatedAt = store.OracleCaseDone, reason, now
			_ = e.st.SetOracleCase(ctx, &c)
			continue
		case planDefer:
			c.DueAt, c.UpdatedAt = deferUntil, now
			_ = e.st.SetOracleCase(ctx, &c)
			continue
		}
		job.key = k
		select {
		case e.cases <- job:
			e.inFlight[k] = true
		default:
			// The analyst is busy; the case stays waiting in the store for a later sweep.
			return
		}
	}
}

// ProcessCase executes one Oracle case review for a River worker. A positive snooze asks
// River to re-run the job after that delay (live-session wait or exponential retry
// backoff); snooze == 0 with requeue == true signals an interrupted shutdown so River
// makes the job immediately available on next start; snooze == 0 with requeue == false
// completes the job.
func (e *Engine) ProcessCase(ctx context.Context, tenant, sessionID string) (snooze time.Duration, requeue bool, err error) {
	if e.cfg.Analyst == nil {
		return 0, false, nil
	}
	c, err := e.st.GetOracleCase(ctx, tenant, sessionID)
	if errors.Is(err, store.ErrNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if c.State != store.OracleCaseWaiting {
		return 0, false, nil
	}
	sess, err := e.st.GetSession(ctx, sessionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (sess == nil || sess.TenantID != tenant)) {
		_ = e.st.DeleteOracleCase(ctx, tenant, sessionID)
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	now := e.cfg.Now()
	k := [2]string{tenant, sessionID}
	if !e.cfg.ReviewLive && !e.endedLocked(sess, k, now) {
		delay := max(min(e.cfg.EndedAfter/4, 15*time.Second), time.Millisecond)
		c.DueAt, c.UpdatedAt = now.Add(delay), now
		if err := e.st.SetOracleCase(ctx, c); err != nil {
			return 0, false, err
		}
		return delay, false, nil
	}
	job, plan, reason, deferUntil := e.buildCase(ctx, *sess, *c, now)
	switch plan {
	case planSkip:
		return max(e.cfg.RetryAfter, time.Millisecond), false, nil
	case planDone:
		c.State, c.Reason, c.UpdatedAt = store.OracleCaseDone, reason, now
		_ = e.st.SetOracleCase(ctx, c)
		return 0, false, nil
	case planDefer:
		delay := max(deferUntil.Sub(now), time.Millisecond)
		c.DueAt, c.UpdatedAt = deferUntil, now
		_ = e.st.SetOracleCase(ctx, c)
		return delay, false, nil
	}
	job.key = k
	delay, interrupted := e.review(ctx, job)
	if interrupted {
		return 0, true, nil
	}
	return delay, false, nil
}

// ended reports whether a session is over: the gateway closed or kicked it, or it has
// been silent for EndedAfter.
func (e *Engine) ended(sess *store.Session, k [2]string, now time.Time) bool {
	if sess.State != store.SessionActive {
		return true
	}
	last := sess.LastHeartbeat
	if s := e.sessions[k]; s != nil && s.seenAt.After(last) {
		last = s.seenAt
	}
	if last.IsZero() {
		last = sess.CreatedAt
	}
	return now.Sub(last) >= e.cfg.EndedAfter
}

func (e *Engine) endedLocked(sess *store.Session, k [2]string, now time.Time) bool {
	if sess.State != store.SessionActive {
		return true
	}
	last := sess.LastHeartbeat
	e.seenMu.RLock()
	seen := e.lastSeen[k]
	e.seenMu.RUnlock()
	if seen.After(last) {
		last = seen
	}
	if last.IsZero() {
		last = sess.CreatedAt
	}
	return now.Sub(last) >= e.cfg.EndedAfter
}

type casePlan int

const (
	planSkip casePlan = iota
	planDone
	planDefer
	planReview
)

// buildCase assembles a session's case and decides whether it needs a (new) verdict.
func (e *Engine) buildCase(ctx context.Context, sess store.Session, queued store.OracleCase, now time.Time) (caseJob, casePlan, string, time.Time) {
	a := e.cfg.Analyst
	evidence, err := LoadSessionEvidence(ctx, e.st, sess.TenantID, sess.SessionID, DefaultEvidenceLimit)
	if err != nil {
		return caseJob{}, planSkip, "", time.Time{}
	}
	row, err := e.st.GetOracleScore(ctx, sess.TenantID, sess.SessionID)
	if err != nil {
		row = nil
	}
	in := CaseInput(sess, evidence, row)
	c := analyst.Build(e.pseudo, in)
	hash := a.CaseHash(c)
	if prev, err := e.st.GetOracleVerdict(ctx, sess.TenantID, sess.SessionID); err == nil && prev != nil && prev.CaseHash == hash {
		switch {
		case prev.Status == store.OracleVerdictOK:
			return caseJob{}, planDone, "", time.Time{}
		case prev.Reason == analyst.ReasonNotOptedIn && !a.Allowed(sess.TenantID):
			return caseJob{}, planDone, analyst.ReasonNotOptedIn, time.Time{}
		case prev.Reason == analyst.ReasonCase:
			return caseJob{}, planDone, analyst.ReasonCase, time.Time{}
		case queued.Attempts == 0 && now.Sub(prev.CreatedAt) < e.cfg.RetryAfter:
			return caseJob{}, planDefer, "", prev.CreatedAt.Add(e.cfg.RetryAfter)
		}
	}
	return caseJob{sess: sess, queued: queued, c: c, hash: hash}, planReview, "", time.Time{}
}

var signalKeys = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range Features {
		m[f.Key] = true
	}
	return m
}()

// CitedEvidence is one cited item of a stored verdict: the case's id for it, the rule,
// and the stored evidence rows it stands for.
type CitedEvidence struct {
	ID       string  `json:"id"`
	Rule     string  `json:"rule"`
	Evidence []int64 `json:"evidence"`
}

func (e *Engine) reviewLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-e.cases:
			_, _ = e.review(ctx, job)
			select {
			case e.done <- job.key:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (e *Engine) review(ctx context.Context, job caseJob) (nextDelay time.Duration, interrupted bool) {
	res := e.cfg.Analyst.Review(ctx, job.sess.TenantID, job.c)
	if ctx.Err() != nil && res.Verdict == nil {
		return 0, true
	}
	now := e.cfg.Now()
	row := VerdictRow(job.sess, job.c, job.hash, res, now)
	stored := true
	if err := e.st.PutOracleVerdict(ctx, row); err != nil {
		stored = false
		e.log.Warn("Carthago Oracle: store verdict", "session", job.sess.SessionID, "err", err)
	}
	c := job.queued
	c.UpdatedAt = now
	if stored && res.Verdict != nil {
		c.State, c.Reason = store.OracleCaseDone, ""
		if err := e.st.SetOracleCase(ctx, &c); err != nil {
			e.log.Warn("Carthago Oracle: update case", "session", job.sess.SessionID, "err", err)
		}
		e.log.Debug("Carthago Oracle analyst reviewed a case", "session", job.sess.SessionID, "latency", res.Latency)
		return 0, false
	}
	if stored && (res.Reason == analyst.ReasonNotOptedIn || res.Reason == analyst.ReasonCase) {
		c.State, c.Reason = store.OracleCaseDone, res.Reason
		if err := e.st.SetOracleCase(ctx, &c); err != nil {
			e.log.Warn("Carthago Oracle: update case", "session", job.sess.SessionID, "err", err)
		}
		e.log.Warn("Carthago Oracle analyst unavailable for a case", "session", job.sess.SessionID, "reason", res.Reason)
		e.log.Debug("Carthago Oracle analyst error", "session", job.sess.SessionID, "err", res.Err)
		return 0, false
	}
	// Retryable failure (timeout, provider error, invalid output, rate limit, daily budget,
	// or storing the verdict failed): back off in the database and try again via River or timer.
	c.Attempts++
	if stored {
		c.Reason = res.Reason
	} else {
		c.Reason = "store_error"
	}
	if e.cfg.CaseMaxAge > 0 && now.Sub(c.CreatedAt) >= e.cfg.CaseMaxAge {
		c.State = store.OracleCaseGaveUp
		if err := e.st.SetOracleCase(ctx, &c); err != nil {
			e.log.Warn("Carthago Oracle: update case", "session", job.sess.SessionID, "err", err)
		}
		e.log.Warn("Carthago Oracle gave up on a case", "session", job.sess.SessionID, "reason", c.Reason, "attempts", c.Attempts)
		return 0, false
	}
	delay := retryDelay(e.cfg.RetryAfter, e.cfg.RetryMax, c.Attempts)
	c.State, c.DueAt = store.OracleCaseWaiting, now.Add(delay)
	if err := e.st.SetOracleCase(ctx, &c); err != nil {
		e.log.Warn("Carthago Oracle: update case", "session", job.sess.SessionID, "err", err)
	}
	// The reason is a fixed word; the provider's own error goes to the debug log.
	e.log.Warn("Carthago Oracle analyst unavailable for a case", "session", job.sess.SessionID, "reason", c.Reason, "attempts", c.Attempts, "next_try_in", delay)
	e.log.Debug("Carthago Oracle analyst error", "session", job.sess.SessionID, "err", res.Err)
	return delay, false
}

func retryDelay(base, capDelay time.Duration, attempts int) time.Duration {
	d := base
	for i := 1; i < attempts && d < capDelay; i++ {
		if d > capDelay/2 {
			return capDelay
		}
		d *= 2
	}
	if d > capDelay {
		return capDelay
	}
	return d
}

// VerdictRow turns a review's result into the row that is stored.
func VerdictRow(sess store.Session, c *analyst.Case, hash string, res analyst.Result, at time.Time) *store.OracleVerdict {
	row := &store.OracleVerdict{TenantID: sess.TenantID, SessionID: sess.SessionID, PlayerHash: sess.PlayerHash, CaseHash: hash,
		Status: store.OracleVerdictUnavailable, Reason: res.Reason, Provider: res.Provider, AnalystModel: res.Model,
		PromptVersion: res.PromptVersion, CaseFile: string(c.JSON()), LatencyMs: res.Latency.Milliseconds(),
		TokensIn: int64(res.TokensIn), TokensOut: int64(res.TokensOut), CreatedAt: at}
	if v := res.Verdict; v != nil {
		cited := make([]CitedEvidence, 0, len(v.CitedEvidence))
		for _, id := range v.CitedEvidence {
			for _, ce := range c.Evidence {
				if ce.ID == id {
					cited = append(cited, CitedEvidence{ID: id, Rule: ce.Rule, Evidence: c.Refs[id]})
				}
			}
		}
		b, _ := json.Marshal(cited)
		row.Status, row.Reason = store.OracleVerdictOK, ""
		row.CheatType, row.Confidence, row.Action, row.Summary, row.Cited = v.CheatType, v.Confidence, v.RecommendedAction, v.Summary, string(b)
	}
	return row
}
