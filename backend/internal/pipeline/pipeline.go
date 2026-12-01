// Package pipeline connects the gateway to the analyzer and the evidence store. Heartbeats and
// gameplay batches are queued to one worker goroutine, which owns all per-session and per-match
// analyzer state (so it needs no locks) and writes evidence, telemetry and match progress.
//
// The queues are bounded. Ordinary heartbeats (no findings) share the main queue with gameplay
// batches: when full, an ordinary heartbeat's analysis is dropped (counted and logged once a
// minute) and a gameplay batch is answered "busy" so the game server retries the same batch_seq
// later. Heartbeats carrying findings (or failed re-attestation / scan-challenge mismatches)
// use a separate priority queue drained ahead of the main queue, and wait briefly for room
// instead of dropping behind ordinary traffic.
// Heartbeat analysis never waits on the database here; the gateway's session manager does
// write the session row once per heartbeat on the connection's own goroutine.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/byovd"
	"carthago/backend/internal/knowledge"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
	"carthago/backend/internal/toxicity"
)

// Kicker is satisfied by gateway.Manager.
type Kicker interface {
	Kick(sessionID, reason string)
}

// SessionLookup resolves a session id named by a game server to its tenant and player, so a
// game server cannot attach evidence to another tenant's session.
type SessionLookup interface {
	GetSession(ctx context.Context, sessionID string) (*store.Session, error)
}

type Config struct {
	Rules     analyzer.Config
	QueueSize int
	// FindingsQueueSize bounds the priority queue used for heartbeats that carry findings
	// (0 = QueueSize). FindingsWait bounds how long a findings-bearing heartbeat waits for
	// room if that priority queue is also full before dropping (0 = 2s; negative = no wait).
	FindingsQueueSize int
	FindingsWait      time.Duration
	// AutoKick kicks a session on integrity evidence at or above AutoKickSeverity. Off by
	// default: Phase 1 detections feed the dashboard for review; behavioural evidence never
	// kicks regardless of this setting.
	AutoKick         bool
	AutoKickSeverity analyzer.Severity
	// Notices tells a session's client when the session is flagged by evidence that stands
	// on its own (notice.go lists it). Off by default. A notice informs; it never kicks.
	Notices bool
	// NoticesOptIn also sends the notices that a guard holds back by default (notice.go
	// lists them): evidence that a modified but honest game build can produce too.
	NoticesOptIn bool
	// ClientIdle and MatchIdle bound how long analyzer state is kept without traffic.
	ClientIdle time.Duration
	MatchIdle  time.Duration
	// MaxMatchesPerTenant bounds the matches one tenant may have open at once (a match is
	// open until its match_over batch or MatchIdle without traffic).
	MaxMatchesPerTenant int
	// Leak configures the information-leak scorer for telemetry v2 matches. Its evidence is
	// behavioural: it is never integrity evidence and never kicks.
	Leak knowledge.Config
	// MapPins names, per map id, the geometry hash (knowledge.Map.Hash, hex) the operator
	// trusts. A geometry uploaded for a pinned map with another hash is refused and the
	// match is not scored for information leaks. With MapPinsRequired a map without a pin
	// is refused too; otherwise it is used and marked as not pinned in the evidence.
	MapPins         map[string]string
	MapPinsRequired bool
	// LeakAlert turns on the opt-in live rule (knowledge.AlertConfig): a player whose
	// information-leak score is strong in several separate windows of one match gets
	// evidence during the match and, with Notices, a notice of the visibility category
	// when the slot is bound to a verified session. Nil: off, and information_leak stays
	// what it is by default, evidence for review at the end of a match.
	LeakAlert *knowledge.AlertConfig
	// GameplayRetention is how long raw v2 batches are kept for re-scoring and review.
	GameplayRetention time.Duration
	// ReplayRetention is how long a match's top-down recording is kept after its last
	// batch, and ReplayFlush how often the recording of a match in progress is written.
	ReplayRetention time.Duration
	ReplayFlush     time.Duration
	// ToxicityRetention is how long behaviour findings are kept.
	ToxicityRetention time.Duration
	// Observer, when set, is told about finished matches and session heartbeats (see
	// Observer). It is how the Carthago Oracle sees the pipeline's numbers.
	Observer Observer
	Now      func() time.Time
}

func (c *Config) defaults() {
	if c.Rules.OverlayAllow == nil {
		c.Rules = analyzer.Defaults()
	}
	if c.QueueSize == 0 {
		c.QueueSize = 4096
	}
	if c.FindingsQueueSize == 0 {
		c.FindingsQueueSize = c.QueueSize
	}
	if c.FindingsWait == 0 {
		c.FindingsWait = 2 * time.Second
	}
	if c.AutoKickSeverity == 0 {
		c.AutoKickSeverity = analyzer.SeverityCritical
	}
	if c.ClientIdle == 0 {
		c.ClientIdle = 10 * time.Minute
	}
	if c.MatchIdle == 0 {
		c.MatchIdle = 30 * time.Minute
	}
	if c.MaxMatchesPerTenant == 0 {
		c.MaxMatchesPerTenant = 4096
	}
	if c.Leak.Thresholds == nil {
		c.Leak = knowledge.DefaultConfig()
	}
	if c.GameplayRetention == 0 {
		c.GameplayRetention = 72 * time.Hour
	}
	if c.ReplayRetention == 0 {
		c.ReplayRetention = 30 * 24 * time.Hour
	}
	if c.ToxicityRetention == 0 {
		c.ToxicityRetention = 90 * 24 * time.Hour
	}
	if c.ReplayFlush == 0 {
		c.ReplayFlush = 30 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

var ErrBusy = errors.New("busy")

type Pipeline struct {
	cfg      Config
	st       store.EvidenceStore
	sessions SessionLookup
	kick     Kicker
	notify   Notifier
	ban      Banner
	cheats   CheatLookup
	pool     Pool
	log      *slog.Logger

	q    chan func()
	prio chan func()
	stop chan struct{}
	done chan struct{}
	once sync.Once

	dropped         atomic.Uint64
	findingsDropped atomic.Uint64

	// worker-owned
	clients     map[string]*clientState
	matches     map[[2]string]*matchState
	decoys      map[[3]string]*decoyTrackState
	openMatches map[string]int // per tenant
	// baselines are the tenants' cross-match baselines for the gameplay rules
	// (analyzer.Baseline): in memory, bounded, and empty after a restart.
	baselines             map[string]*analyzer.Baseline
	droppedLogged         uint64
	findingsDroppedLogged uint64
	maps                  map[mapKey]*knowledge.Map
	// replays is where match recordings go; nil when the store does not keep them.
	replays store.ReplayStore
	// tox is where behaviour findings go; nil when the store does not keep them.
	tox store.ToxicityStore
}

type clientState struct {
	an            analyzer.ClientState
	seen          map[string]bool
	flooded       bool
	findingsTotal uint64
	mitApplied    uint64
	mitFailed     uint64
	lastSeen      time.Time
	prioSeq       uint64
	// Programs with a handle to the game's memory that the rules single out, and programs
	// that draw a transparent window over the game, by process id.
	holders  map[uint64]analyzer.Holder
	overlays map[uint64]bool
	// What the gateway saw of the connection so far, for the session's page.
	link linkTotals
}

// linkTotals is the JSON kept with a session's telemetry (store.Telemetry.Link): the
// heartbeat numbering, staleness, scan challenges and the client's scanner state, summed
// over the session. It describes how far the telemetry can be relied on and is not
// evidence about the player.
type linkTotals struct {
	Seq      uint64 `json:"seq,omitempty"`
	Missing  uint64 `json:"missing,omitempty"`
	Ignored  uint64 `json:"ignored,omitempty"`
	Repeated uint64 `json:"repeated,omitempty"`
	Stale    uint64 `json:"stale,omitempty"`
	// Scanner is running, unavailable or empty when the client does not say.
	Scanner   string `json:"scanner,omitempty"`
	Ticks     uint64 `json:"ticks,omitempty"`
	Suspended uint32 `json:"suspended,omitempty"`
	// SDK is the build the client names; SDKBuild is registered, unregistered or empty
	// when the studio registered none.
	SDK      string `json:"sdk,omitempty"`
	SDKBuild string `json:"sdk_build,omitempty"`
	Answers  bool   `json:"answers,omitempty"`
	Asked    int    `json:"asked,omitempty"`
	OK       int    `json:"ok,omitempty"`
	Late     int    `json:"late,omitempty"`
	Missed   int    `json:"missed,omitempty"`
	Mismatch int    `json:"mismatch,omitempty"`
	Declined int    `json:"declined,omitempty"`
	// Reattested counts the times the device key answered the gateway again; Unattested
	// the requests it did not answer as expected. AttestExpired is the state as of the
	// last heartbeat.
	Reattested    int  `json:"reattested,omitempty"`
	Unattested    int  `json:"unattested,omitempty"`
	AttestExpired bool `json:"attest_expired,omitempty"`
}

func (t *linkTotals) add(hb *pb.Heartbeat, link analyzer.Link) {
	if hb.Seq > t.Seq {
		t.Seq = hb.Seq
	}
	t.Missing += link.Missing
	t.Ignored += link.Ignored
	if link.Repeated {
		t.Repeated++
	}
	if link.Echo == analyzer.EchoStale || link.Echo == analyzer.EchoUnknown {
		t.Stale++
	}
	switch link.Attest {
	case analyzer.AttestNone:
	case analyzer.AttestRenewed:
		t.Reattested++
		t.AttestExpired = false
	default:
		t.Unattested++
	}
	if link.AttestExpired {
		t.AttestExpired = true
	}
	t.Asked += link.Asked
	for _, o := range link.Challenges {
		switch o.Result {
		case analyzer.ChallengeOK:
			t.OK++
		case analyzer.ChallengeLate:
			t.Late++
		case analyzer.ChallengeMissed:
			t.Missed++
		case analyzer.ChallengeMismatch:
			t.Mismatch++
		case analyzer.ChallengeDeclined:
			t.Declined++
		}
	}
	switch link.SDKBuild {
	case analyzer.SDKBuildKnown:
		t.SDKBuild = "registered"
	case analyzer.SDKBuildUnknown:
		t.SDKBuild = "unregistered"
	}
	if link.Repeated || link.Echo == analyzer.EchoStale || link.Echo == analyzer.EchoUnknown {
		return
	}
	s := hb.Scanner
	switch pb.ScannerState(s.GetState()) { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
	case pb.ScannerState_SCANNER_STATE_RUNNING:
		t.Scanner = "running"
	case pb.ScannerState_SCANNER_STATE_UNAVAILABLE:
		t.Scanner = "unavailable"
	default:
		t.Scanner = ""
	}
	t.Ticks, t.Suspended, t.Answers = s.GetWorkerTicks(), s.GetWorkerSuspended(), s.GetAnswersChallenges()
	if id := s.GetSdkCodeId(); len(id) > 0 {
		t.SDK = hex.EncodeToString(id)
	}
}

type matchState struct {
	m        *analyzer.Match
	reported map[string]bool // slot|rule
	// trialed are the slot|rule pairs recorded flag-only. They are kept apart from
	// reported, which is what a notice may rest on.
	trialed  map[string]bool
	sessions map[uint32]store.Session
	lastSeen time.Time
	v2       *v2State
	replay   *replayState
	tox      *toxicity.Match
	teams    map[uint32]uint32 // slot to team, for the recording
	observed bool              // the observer has been told this match finished
}

// maxSeenPerSession caps the distinct pieces of client evidence recorded per session, whatever
// their severity: a client spraying unique findings can grow neither server memory nor the
// evidence table without bound. The session gets one low-severity note when the cap is hit.
const maxSeenPerSession = 1024

// maxWatchedPids caps the handle holders and overlay owners remembered per session.
const maxWatchedPids = 256

func New(cfg Config, st store.EvidenceStore, sessions SessionLookup, kick Kicker, log *slog.Logger) *Pipeline {
	cfg.defaults()
	p := &Pipeline{
		cfg: cfg, st: st, sessions: sessions, kick: kick, log: log,
		q: make(chan func(), cfg.QueueSize), prio: make(chan func(), cfg.FindingsQueueSize),
		stop: make(chan struct{}), done: make(chan struct{}),
		clients: map[string]*clientState{}, matches: map[[2]string]*matchState{}, openMatches: map[string]int{},
		maps: map[mapKey]*knowledge.Map{},
	}
	p.replays, _ = st.(store.ReplayStore)
	p.tox, _ = st.(store.ToxicityStore)
	go p.run()
	return p
}

// SetNotifier sets who delivers client notices. Call it before the first heartbeat.
func (p *Pipeline) SetNotifier(n Notifier) { p.notify = n }

// Banner is the ban service (bans.Service): Consider puts a player's evidence before the
// operator's ban policy, and Would says whether that would make a ban now.
type Banner interface {
	Consider(ctx context.Context, sess store.Session, extra ...bans.Signal) (bans.Outcome, error)
	Would(sess store.Session) bool
}

// SetBanner makes the pipeline put a player's evidence before the ban policy whenever a
// session produces new strong client evidence (analyzer.Evidence.Strong). What happens
// then is the policy's to say, and by default it is nothing. Evidence below strong, and
// all gameplay evidence, is never put before it. Call it before any traffic.
func (p *Pipeline) SetBanner(b Banner) { p.ban = b }

// Pool says whether a session's player must be told nothing about what was found
// (bans.Service.Silent): the player is in the studio's shadow pool, or a ban is about to
// put the player there.
type Pool interface {
	Silent(sess store.Session, certain bool) bool
}

// SetPool makes the pipeline ask before it raises a notice or ends a session. Call it
// before any traffic.
func (p *Pipeline) SetPool(pool Pool) { p.pool = pool }

// silent: no notice goes to this session and nothing ends it. banning: the ban policy is
// about to ban the session's player on what this heartbeat added.
func (p *Pipeline) silent(sess store.Session, banning bool) bool {
	return p.pool != nil && p.pool.Silent(sess, banning)
}

// CheatLookup finds a file hash on a studio's list of known cheat files
// (store.CheatStore). The list is read on the server only.
type CheatLookup interface {
	KnownCheat(ctx context.Context, tenant, sha256 string) (*store.KnownCheat, error)
}

// SetKnownCheats makes the pipeline compare the file hash of every module a client reports
// with the studio's list. A match is analyzer.KnownCheat evidence. Call it before any
// traffic.
func (p *Pipeline) SetKnownCheats(l CheatLookup) { p.cheats = l }

// knownCheat is the list entry for the file of a module finding, nil for none.
func (p *Pipeline) knownCheat(ctx context.Context, tenant string, f *pb.Finding) (*store.KnownCheat, string) {
	if p.cheats == nil || len(f.FileSha256) != sha256.Size {
		return nil, ""
	}
	switch pb.FindingCode(f.Code) { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
	case pb.FindingCode_FINDING_CODE_MODULE_SIGNATURE, pb.FindingCode_FINDING_CODE_MODULE_FILE:
	default:
		return nil, ""
	}
	sum := hex.EncodeToString(f.FileSha256)
	c, err := p.cheats.KnownCheat(ctx, tenant, sum)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			p.log.Warn("known cheats lookup", "err", err)
		}
		return nil, sum
	}
	return c, sum
}

// Close drains queued work and stops the worker.
func (p *Pipeline) Close() {
	p.once.Do(func() { close(p.stop) })
	<-p.done
}

// Dropped is the number of heartbeats whose analysis was skipped because the queue was full.
func (p *Pipeline) Dropped() uint64 { return p.dropped.Load() }

// FindingsDropped is the subset of Dropped that carried findings (or failed re-attestation /
// scan-challenge mismatches) and timed out waiting for the priority findings queue.
func (p *Pipeline) FindingsDropped() uint64 { return p.findingsDropped.Load() }

func (p *Pipeline) run() {
	defer close(p.done)
	prune := time.NewTicker(time.Minute)
	defer prune.Stop()
	for {
		// Always drain the findings priority queue ahead of ordinary heartbeats and gameplay.
		select {
		case f := <-p.prio:
			f()
			continue
		default:
		}
		select {
		case f := <-p.prio:
			f()
		case f := <-p.q:
			f()
		case <-prune.C:
			p.prune()
		case <-p.stop:
			p.drainAll()
			return
		}
	}
}

func (p *Pipeline) drainAll() {
	for {
		select {
		case f := <-p.prio:
			f()
			continue
		default:
		}
		select {
		case f := <-p.prio:
			f()
		case f := <-p.q:
			f()
		default:
			return
		}
	}
}

func (p *Pipeline) enqueue(f func()) bool {
	select {
	case <-p.stop:
		return false
	default:
	}
	select {
	case p.q <- f:
		return true
	default:
		return false
	}
}

func (p *Pipeline) enqueuePriority(f func()) bool {
	select {
	case <-p.stop:
		return false
	default:
	}
	select {
	case p.prio <- f:
		return true
	default:
	}
	if p.cfg.FindingsWait <= 0 {
		return false
	}
	t := time.NewTimer(p.cfg.FindingsWait)
	defer t.Stop()
	select {
	case p.prio <- f:
		return true
	case <-p.stop:
		return false
	case <-t.C:
		return false
	}
}

// carriesFindings reports whether a heartbeat carries security findings or gateway-observed
// integrity failures that must bypass the droppable ordinary-heartbeat queue.
func carriesFindings(hb *pb.Heartbeat, link analyzer.Link) bool {
	if link.Attest == analyzer.AttestFailed {
		return true
	}
	for _, ch := range link.Challenges {
		if ch.Result == analyzer.ChallengeMismatch {
			return true
		}
	}
	if hb == nil {
		return false
	}
	for _, f := range hb.Findings {
		if pb.FindingCode(f.Code) != pb.FindingCode_FINDING_CODE_MITIGATIONS { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			return true
		}
	}
	return false
}

// Heartbeat queues analysis of one heartbeat. It never blocks for ordinary heartbeats;
// heartbeats carrying findings use the priority queue and wait briefly if it is full.
func (p *Pipeline) Heartbeat(sess store.Session, hb *pb.Heartbeat) {
	p.HeartbeatFrom(sess, hb, analyzer.Link{})
}

// HeartbeatFrom is Heartbeat with what the gateway saw of the connection the heartbeat
// arrived on. Ordinary heartbeats never block and drop when the main queue is full.
// Heartbeats carrying findings (or failed re-attestation / challenge mismatches) use the
// priority queue and wait up to FindingsWait before dropping.
func (p *Pipeline) HeartbeatFrom(sess store.Session, hb *pb.Heartbeat, link analyzer.Link) bool {
	at := p.cfg.Now()
	if carriesFindings(hb, link) {
		// Preserve strict FIFO order with ordinary heartbeats and gameplay batches while
		// the main queue has room and no findings are already spilled to the priority lane.
		if len(p.prio) == 0 && p.enqueue(func() { p.heartbeat(sess, hb, link, at, false) }) {
			return true
		}
		if !p.enqueuePriority(func() { p.heartbeat(sess, hb, link, at, true) }) {
			p.findingsDropped.Add(1)
			p.dropped.Add(1)
			return false
		}
		return true
	}
	if !p.enqueue(func() { p.heartbeat(sess, hb, link, at, false) }) {
		p.dropped.Add(1)
		return false
	}
	return true
}

// Gameplay records and analyses one batch. accepted=false with a nil error means the batch
// was a duplicate (already processed); ErrBusy means retry later. warning is set on an
// accepted batch that could only partly be used, such as refused map geometry.
func (p *Pipeline) Gameplay(ctx context.Context, tenant string, b *pb.GameplayBatch) (accepted bool, warning string, err error) {
	if b.MatchId == "" || len(b.MatchId) > 128 {
		return false, "", errors.New("match_id must be 1-128 bytes")
	}
	type result struct {
		fresh bool
		warn  string
		err   error
	}
	reply := make(chan result, 1)
	at := p.cfg.Now()
	if !p.enqueue(func() {
		fresh, warn, err := p.gameplay(tenant, b, at)
		reply <- result{fresh, warn, err}
	}) {
		return false, "", ErrBusy
	}
	select {
	case r := <-reply:
		return r.fresh, r.warn, r.err
	case <-ctx.Done():
		return false, "", ctx.Err()
	}
}

func (p *Pipeline) heartbeat(sess store.Session, hb *pb.Heartbeat, link analyzer.Link, at time.Time, fromPrio bool) {
	ctx := context.Background()
	cs := p.clients[sess.SessionID]
	if cs == nil {
		cs = &clientState{seen: map[string]bool{}}
		p.clients[sess.SessionID] = cs
	}
	cs.lastSeen = at

	var evs []store.Evidence
	type notice struct {
		cat pb.EnforcementCategory
		sev pb.EnforcementSeverity
		row int // the evidence row that raised it, an index into evs
	}
	var notices []notice
	// quiet: the evidence being added raises no notice of its own.
	quiet := false
	// observer: who saw what is being added. The client says what its scanner found; the
	// gateway itself sees whether heartbeats are missing, stale or wrongly answered.
	observer := store.ObserverClient
	add := func(key string, e analyzer.Evidence, raw string, f *pb.Finding) {
		if cs.seen[key] {
			return
		}
		if len(cs.seen) >= maxSeenPerSession {
			if cs.flooded {
				return
			}
			cs.flooded = true
			e = analyzer.Evidence{Rule: "evidence_flood", Severity: analyzer.SeverityLow, Score: 0.5,
				Summary: fmt.Sprintf("more than %d distinct findings in one session; further ones are not recorded", maxSeenPerSession)}
			raw = ""
		} else {
			cs.seen[key] = true
		}
		e = p.cfg.Rules.Mark(e)
		cat, sev, send, held := clientNotice(e, f, p.cfg.NoticesOptIn)
		switch {
		case e.Trial != "":
			// Flag-only: recorded, and nothing else follows from it.
		case send && quiet:
		case send:
			notices = append(notices, notice{cat, sev, len(evs)})
			p.log.Info("notice raised by", "session", sess.SessionID, "rule", e.Rule, "category", noticeCategoryName(cat), "summary", e.Summary)
		case held != "" && p.cfg.Notices:
			p.log.Info("notice withheld", "session", sess.SessionID, "rule", e.Rule, "category", noticeCategoryName(cat), "why", held, "summary", e.Summary)
		}
		row := store.Evidence{
			TenantID: sess.TenantID, PlayerHash: sess.PlayerHash, SessionID: sess.SessionID, Source: store.SourceClient,
			Rule: e.Rule, Severity: int(e.Severity), Score: e.Score, Integrity: e.Integrity, Summary: e.Summary, Raw: raw, ObservedAt: at,
		}
		// What the finding is about, without the address it was seen at: a module or a
		// program by name and file hash is the same thing in the player's next session.
		about := ""
		if f != nil {
			if f.Target != "" {
				about = f.Detail + "|" + f.Target + "|" + hex.EncodeToString(f.FileSha256)
			} else {
				about = f.Detail + "|" + hex.EncodeToString(f.FileSha256)
			}
		}
		provenance.Stamp(&row, e.Tier(), observer, int(sess.TrustLevel), about, key)
		if e.Trial != "" {
			provenance.Trial(&row, e.Trial)
		}
		evs = append(evs, row)
	}

	for _, f := range hb.Findings {
		cs.findingsTotal++
		if pb.FindingCode(f.Code) == pb.FindingCode_FINDING_CODE_MITIGATIONS { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			cs.mitApplied, cs.mitFailed = f.A, f.B
			continue
		}
		var e analyzer.Evidence
		var ok bool
		switch pb.FindingCode(f.Code) { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		case pb.FindingCode_FINDING_CODE_YARA_MATCH:
			e, ok = p.cfg.Rules.ClassifyYaraFinding(f)
		case pb.FindingCode_FINDING_CODE_VULNERABLE_DRIVER:
			e, ok = p.cfg.Rules.ClassifyVulnerableDriverFinding(f)
		case pb.FindingCode_FINDING_CODE_INPUT_ANOMALY:
			e, ok = p.cfg.Rules.ClassifyInputAnomalyFinding(f)
		default:
			e, ok = p.cfg.Rules.ClassifyFinding(f.Code, f.A, f.B, f.Detail)
		}
		if pb.FindingCode(f.Code) == pb.FindingCode_FINDING_CODE_SELF_CHECK { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			cs.an.SelfChanged()
		}
		cheat, sum := p.knownCheat(ctx, sess.TenantID, f)
		if !ok && cheat == nil {
			continue
		}
		fields := map[string]any{"job": f.Job, "code": pb.FindingCode(f.Code).String(), "a": fmt.Sprintf("%#x", f.A), "b": fmt.Sprintf("%#x", f.B), "detail": f.Detail} // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		if f.Target != "" {
			fields["target"] = f.Target
		}
		if pb.FindingCode(f.Code) == pb.FindingCode_FINDING_CODE_YARA_MATCH { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			if ym, valid := analyzer.ParseYaraFinding(f.A, f.B, f.Detail, f.Target); valid {
				fields["yara_rule"] = ym.Rule
				fields["yara_target_kind"] = analyzer.YaraTargetKindName(ym.TargetKind)
				fields["yara_offset"] = fmt.Sprintf("%#x", ym.Offset)
				if ym.Target != "" {
					fields["yara_target"] = ym.Target
				}
				if ym.Matches > 0 {
					fields["yara_matches"] = ym.Matches
				}
			}
			if len(f.FileSha256) == sha256.Size {
				fields["sha256"] = hex.EncodeToString(f.FileSha256)
			}
		}
		if pb.FindingCode(f.Code) == pb.FindingCode_FINDING_CODE_VULNERABLE_DRIVER { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			base := byovd.SanitizeBaseName(f.Detail)
			fields["detail"] = base
			shaHex := ""
			if len(f.FileSha256) == sha256.Size {
				shaHex = hex.EncodeToString(f.FileSha256)
				fields["sha256"] = shaHex
			}
			matcher := p.cfg.Rules.BYOVD
			if matcher == nil {
				matcher = byovd.Default()
			}
			res := matcher.Match(base, shaHex, "", "")
			if res.Matched {
				fields["match_kind"] = string(res.Kind)
				if res.Family != "" {
					fields["family"] = res.Family
				}
			} else if base != "" {
				fields["match_kind"] = string(byovd.MatchName)
			}
		}
		if pb.FindingCode(f.Code) == pb.FindingCode_FINDING_CODE_INPUT_ANOMALY { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			if parsed, valid := analyzer.ParseInputAnomaly(f.A, f.B, f.Detail); valid {
				fields["detail"] = parsed.Detail
				fields["input_flags"] = parsed.IndicatorNames
				fields["null_device_events"] = parsed.NullDeviceEvents
				fields["injected_events"] = parsed.InjectedEvents
				fields["concurrent_mice"] = parsed.ConcurrentMice
				fields["suspicious_hid_count"] = parsed.SuspiciousHIDCount
				fields["quantization_score_x1000"] = parsed.QuantizationX1000
			}
		}
		if sum != "" {
			fields["sha256"] = sum
		}
		raw, _ := json.Marshal(fields)
		if cheat != nil {
			// After the finding's own evidence, and silent when that raised the alert: one
			// file is one alert.
			raised := len(notices)
			if ok {
				add(fmt.Sprintf("f|%d|%x|%s", f.Code, f.A, f.Detail), e, string(raw), f)
			}
			quiet = len(notices) > raised
			add("k|"+sum, analyzer.KnownCheat(cheat.Name, f.Detail, sum), string(raw), f)
			quiet = false
			continue
		}
		key := fmt.Sprintf("f|%d|%x|%s", f.Code, f.A, f.Detail)
		if f.Target != "" {
			key += "|" + f.Target
		}
		if pb.FindingCode(f.Code) == pb.FindingCode_FINDING_CODE_EXTERNAL_HANDLE { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			// The same program may come back with more access than it had at first.
			key += fmt.Sprintf("|%x", uint32(f.B)) // #nosec G115 -- by the protocol the access mask is the low half of B
		}
		if e.Severity == analyzer.SeverityInfo {
			// One informational row per rule and module, not one per address.
			key = fmt.Sprintf("i|%d|%s", f.Code, f.Detail)
		}
		add(key, e, string(raw), f)
		// One program that reads the game's memory and also draws over the game.
		switch pb.FindingCode(f.Code) { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		case pb.FindingCode_FINDING_CODE_EXTERNAL_HANDLE:
			if h, ok := analyzer.HolderOf(f); ok && h.Suspect && len(cs.holders) < maxWatchedPids {
				if cs.holders == nil {
					cs.holders = map[uint64]analyzer.Holder{}
				}
				cs.holders[h.Pid] = h
			}
		case pb.FindingCode_FINDING_CODE_OVERLAY_WINDOW:
			if len(cs.overlays) < maxWatchedPids {
				if cs.overlays == nil {
					cs.overlays = map[uint64]bool{}
				}
				cs.overlays[f.A] = true
			}
		default:
			continue
		}
		if h, ok := cs.holders[f.A]; ok && cs.overlays[f.A] {
			add(fmt.Sprintf("o|%x", f.A), analyzer.OverlayReader(h), string(raw), nil)
		}
	}
	// A heartbeat that repeats an earlier one, was made from an old state of the session,
	// or sat in the main queue while a newer finding-bearing heartbeat from the same session
	// was processed ahead of it on the priority lane is not a sample of the present: the
	// rules that compare one heartbeat with the next leave it out. Its findings above are
	// still observations and are kept.
	if fromPrio && hb.Seq > cs.prioSeq {
		cs.prioSeq = hb.Seq
	}
	overtaken := !fromPrio && !link.Repeated && link.Echo != analyzer.EchoStale && link.Echo != analyzer.EchoUnknown && hb.Seq != 0 && hb.Seq < cs.prioSeq
	current := !overtaken && !link.Repeated && link.Echo != analyzer.EchoStale && link.Echo != analyzer.EchoUnknown
	if current {
		for _, e := range p.cfg.Rules.Heartbeat(&cs.an, hb, at) {
			add("h|"+e.Rule, e, "", nil)
		}
	}
	var coverage analyzer.Coverage
	if !overtaken {
		var health []analyzer.Evidence
		health, coverage = p.cfg.Rules.Health(&cs.an, hb, link, at)
		for _, e := range health {
			observer = store.ObserverClient
			switch e.Rule {
			case "telemetry_gap", "telemetry_dropped", "telemetry_replay", "telemetry_stale",
				"scan_challenge_late", "scan_challenge_missed", "scan_challenge_mismatch", "scan_challenge_declined", "sdk_unknown_build",
				"attestation_expired", "reattest_failed":
				observer = store.ObserverGateway
			}
			add("h|"+e.Rule+"|"+e.Subject, e, "", nil)
		}
		observer = store.ObserverClient
		cs.link.add(hb, link)
	} else {
		// Preserve link totals from an overtaken heartbeat without rewinding seq or scanner state.
		cs.link.Missing += link.Missing
		cs.link.Ignored += link.Ignored
	}

	// strong: this heartbeat added strong evidence that is on record now. Only then is
	// the player's evidence put before the ban policy.
	strong := false
	if len(evs) > 0 {
		if err := p.st.AddEvidence(ctx, evs); err != nil {
			p.log.Warn("persist evidence", "session", sess.SessionID, "err", err)
			evs = nil
		}
		// A finding the store already holds for this session (the gateway was restarted, or
		// this session's state was dropped while it was idle) is the same finding: its row
		// counts one more occurrence and nothing else follows from it again.
		said := notices[:0]
		for _, n := range notices {
			if n.row >= len(evs) || evs[n.row].Occurrences <= 1 {
				said = append(said, n)
			}
		}
		notices = said
		fresh := evs[:0]
		for _, e := range evs {
			if e.Occurrences > 1 {
				continue
			}
			fresh = append(fresh, e)
			if e.Class == store.ClassTrial {
				p.log.Info("flag-only detection", "session", sess.SessionID, "player", sess.PlayerHash, "rule", e.Rule, "summary", e.Summary)
				continue
			}
			strong = strong || e.Tier >= int(analyzer.TierStrong)
			p.log.Info("detection", "session", sess.SessionID, "player", sess.PlayerHash, "rule", e.Rule, "severity", analyzer.Severity(e.Severity).String(),
				"tier", analyzer.Tier(e.Tier).String(), "summary", e.Summary)
		}
		evs = fresh
	}
	banning := strong && p.ban != nil && p.ban.Would(sess)
	// A player in the shadow pool, or on the way into it, is sent what a player with
	// nothing found is sent.
	silent := (len(evs) > 0 || len(notices) > 0) && p.silent(sess, banning)
	if len(evs) > 0 && !silent {
		p.maybeKick(sess.SessionID, evs)
	}
	if p.cfg.Notices && p.notify != nil && !silent {
		for _, n := range notices {
			p.notify.Notice(sess.SessionID, n.cat, n.sev)
		}
	}
	// After the notice, so the player's screen says what happened before the session ends.
	if strong && p.ban != nil {
		if _, err := p.ban.Consider(ctx, sess); err != nil {
			p.log.Warn("ban policy", "session", sess.SessionID, "err", err)
		}
	}
	if !overtaken {
		t := telemetry(sess.SessionID, hb, cs, at)
		t.CoverageLevel, t.CoverageNote = string(coverage.Level), coverage.Note
		if b, err := json.Marshal(cs.link); err == nil {
			t.Link = string(b)
		}
		if !current {
			// The counters of such a heartbeat do not replace the ones on record.
			if old, err := p.st.GetTelemetry(ctx, sess.TenantID, sess.SessionID); err == nil {
				old.CoverageLevel, old.CoverageNote, old.Link, old.UpdatedAt = t.CoverageLevel, t.CoverageNote, t.Link, at
				t = old
			}
		}
		if err := p.st.PutTelemetry(ctx, t); err != nil {
			p.log.Warn("persist telemetry", "session", sess.SessionID, "err", err)
		}
	}
	if p.cfg.Observer != nil {
		p.cfg.Observer.SessionActivity(sess, len(evs) > 0, at)
	}
}

// sessionOf is the verified session of a match with an id, if a slot is bound to it.
func (p *Pipeline) sessionOf(ms *matchState, id string) (store.Session, bool) {
	if id == "" {
		return store.Session{}, false
	}
	for _, s := range ms.sessions {
		if s.SessionID == id {
			return s, true
		}
	}
	return store.Session{}, false
}

func (p *Pipeline) maybeKick(sessionID string, evs []store.Evidence) {
	if !p.cfg.AutoKick || p.kick == nil {
		return
	}
	for _, e := range evs {
		if e.Class == store.ClassTrial {
			continue
		}
		if e.Integrity && analyzer.Severity(e.Severity) >= p.cfg.AutoKickSeverity {
			p.kick.Kick(sessionID, "integrity_violation: "+e.Rule)
			return
		}
	}
}

func telemetry(id string, hb *pb.Heartbeat, cs *clientState, at time.Time) *store.Telemetry {
	t := &store.Telemetry{SessionID: id, UpdatedAt: at, Activity: hb.Activity, FindingsTotal: cs.findingsTotal, MitigationsApplied: cs.mitApplied, MitigationsFailed: cs.mitFailed}
	if s := hb.Sched; s != nil {
		t.WorkerCPUNs, t.Slices, t.SliceCPUMaxNs, t.SliceOverruns, t.Frames = s.WorkerCpuNs, s.Slices, s.SliceCpuMaxNs, s.SliceOverruns, s.Frames
		t.JobsQuarantined, t.FindingsDropped, t.InputThreadCPUNs = s.JobsQuarantined, s.FindingsDropped, s.InputThreadCpuNs
	}
	if in := hb.Input; in != nil {
		t.MouseEvents, t.InjectedEvents = in.MouseEvents, in.Injected
	}
	if len(hb.Coverage) > 0 {
		type cov struct {
			Job         string `json:"job"`
			Runs        uint64 `json:"runs"`
			Overruns    uint64 `json:"overruns"`
			Quarantined bool   `json:"quarantined,omitempty"`
			Failed      uint64 `json:"failed,omitempty"`
			LastFail    uint32 `json:"last_fail,omitempty"`
			Unavailable bool   `json:"unavailable,omitempty"`
			Aborted     uint64 `json:"aborted,omitempty"`
			Panics      uint64 `json:"panics,omitempty"`
		}
		c := make([]cov, 0, len(hb.Coverage))
		for _, j := range hb.Coverage {
			c = append(c, cov{j.Job, j.RunsCompleted, j.Overruns, j.Quarantined, j.RunsFailed, j.LastFail, j.Unavailable, j.RunsAborted, j.Panics})
		}
		b, _ := json.Marshal(c)
		t.Coverage = string(b)
	}
	return t
}

func (p *Pipeline) gameplay(tenant string, b *pb.GameplayBatch, at time.Time) (bool, string, error) {
	ctx := context.Background()
	key := [2]string{tenant, b.MatchId}
	ms := p.matches[key]
	// Refused before the batch advances the match, so it can be sent again later.
	if ms == nil && p.openMatches[tenant] >= p.cfg.MaxMatchesPerTenant {
		return false, "", fmt.Errorf("tenant has %d matches open (limit %d); end matches with match_over", p.openMatches[tenant], p.cfg.MaxMatchesPerTenant)
	}
	fresh, err := p.st.AdvanceMatch(ctx, tenant, b.MatchId, b.BatchSeq, at, b.MatchOver)
	if err != nil || !fresh {
		return false, "", err
	}
	if ms == nil {
		ms = &matchState{m: analyzer.NewMatch(p.cfg.Rules), reported: map[string]bool{}, trialed: map[string]bool{}, sessions: map[uint32]store.Session{}}
		ms.m.Baseline = p.baseline(tenant)
		p.matches[key] = ms
		p.openMatches[tenant]++
	}
	ms.lastSeen = at
	for _, mp := range b.Players {
		if mp.SessionId == "" {
			continue
		}
		s, err := p.sessions.GetSession(ctx, mp.SessionId)
		if err != nil || s.TenantID != tenant {
			p.log.Warn("gameplay names a session outside the tenant; ignoring the link", "tenant", tenant, "match", b.MatchId, "slot", mp.Slot)
			delete(ms.sessions, mp.Slot)
			continue
		}
		ms.sessions[mp.Slot] = *s
	}
	ms.m.Add(b)
	p.record(tenant, ms, b, at)
	p.behaviour(tenant, b.MatchId, ms, b, b.MatchOver, at)

	var evs []store.Evidence
	// why[i] is set for a row that is flag-only.
	var why []string
	for slot, list := range ms.m.Evaluate() {
		for _, e := range list {
			e = p.cfg.Rules.Mark(e)
			k := fmt.Sprintf("%d|%s", slot, e.Rule)
			if ms.reported[k] || ms.trialed[k] {
				continue
			}
			if e.Trial != "" {
				ms.trialed[k] = true
			} else {
				ms.reported[k] = true
			}
			why = append(why, e.Trial)
			player := ms.m.Players[slot]
			ev := store.Evidence{
				TenantID: tenant, PlayerHash: player.PlayerHash, MatchID: b.MatchId, Source: store.SourceGameplay,
				Rule: e.Rule, Severity: int(e.Severity), Score: e.Score, Summary: e.Summary, ObservedAt: at,
				Raw: fmt.Sprintf(`{"slot":%d,"batch_seq":%d}`, slot, b.BatchSeq),
			}
			// The verified session wins over whatever player hash the game server sent, and a
			// slot with a verified session is a person whatever the game server calls it.
			if s, ok := ms.sessions[slot]; ok {
				ev.SessionID, ev.PlayerHash = s.SessionID, s.PlayerHash
			} else {
				ev.Bot = player.Bot
			}
			if ev.PlayerHash == "" {
				ev.PlayerHash = fmt.Sprintf("slot-%d", slot)
			}
			evs = append(evs, ev)
		}
	}
	warning, leak := p.v2(ctx, tenant, ms, b, at)
	for _, e := range leak {
		evs, why = append(evs, e), append(why, p.cfg.Rules.Mark(analyzer.Evidence{Rule: e.Rule}).Trial)
	}
	counted := 0
	for i := range evs {
		// One observation per rule and match: the next match is a new one. What a game
		// server reports about play is never above suspicious.
		e := &evs[i]
		trust := provenance.NoSession
		if s, ok := p.sessionOf(ms, e.SessionID); ok {
			trust = int(s.TrustLevel)
		}
		provenance.Stamp(e, analyzer.TierSuspicious, store.ObserverGameServer, trust, b.MatchId, "")
		if why[i] != "" {
			provenance.Trial(e, why[i])
		} else {
			counted++
		}
	}
	if len(evs) > 0 {
		if err := p.st.AddEvidence(ctx, evs); err != nil {
			return true, warning, err
		}
		for _, e := range evs {
			word := "detection"
			if e.Class == store.ClassTrial {
				word = "flag-only detection"
			}
			p.log.Info(word, "match", b.MatchId, "player", e.PlayerHash, "rule", e.Rule, "severity", analyzer.Severity(e.Severity).String(), "summary", e.Summary)
		}
		if counted > 0 {
			p.notifyGameplay(ms)
		}
	}
	if b.MatchOver {
		// The match's people go into the tenant's baseline, except those this match has
		// evidence about: what is suspect must not become what is ordinary.
		ms.m.Contribute(func(slot uint32) bool {
			prefix := fmt.Sprintf("%d|", slot)
			for _, set := range []map[string]bool{ms.reported, ms.trialed} {
				for k := range set {
					if strings.HasPrefix(k, prefix) {
						return true
					}
				}
			}
			return false
		})
		p.saveReplay(tenant, b.MatchId, ms, at)
		p.matchFinished(key, ms, at)
		p.closeMatch(key)
	}
	return true, warning, nil
}

// baseline is the tenant's cross-match baseline, made on first use. The number of tenants
// with one is bounded by the tenants allowed to send gameplay.
func (p *Pipeline) baseline(tenant string) *analyzer.Baseline {
	if p.baselines == nil {
		p.baselines = map[string]*analyzer.Baseline{}
	}
	b := p.baselines[tenant]
	if b == nil {
		b = analyzer.NewBaseline()
		p.baselines[tenant] = b
	}
	return b
}

func (p *Pipeline) closeMatch(key [2]string) {
	if _, open := p.matches[key]; !open {
		return
	}
	delete(p.matches, key)
	if p.openMatches[key[0]]--; p.openMatches[key[0]] <= 0 {
		delete(p.openMatches, key[0])
	}
}

func (p *Pipeline) prune() {
	now := p.cfg.Now()
	for id, c := range p.clients {
		if now.Sub(c.lastSeen) > p.cfg.ClientIdle {
			delete(p.clients, id)
		}
	}
	for k, m := range p.matches {
		if now.Sub(m.lastSeen) > p.cfg.MatchIdle {
			p.saveReplay(k[0], k[1], m, now)
			p.behaviour(k[0], k[1], m, nil, true, now)
			p.matchFinished(k, m, now)
			p.closeMatch(k)
		}
	}
	for k, d := range p.decoys {
		if now.Sub(d.lastSeen) > p.cfg.MatchIdle {
			delete(p.decoys, k)
		}
	}
	if d := p.dropped.Load(); d != p.droppedLogged {
		p.log.Warn("heartbeat analyses dropped: the analysis queue was full", "since_last_report", d-p.droppedLogged, "total", d, "queue_size", p.cfg.QueueSize)
		p.droppedLogged = d
	}
	if fd := p.findingsDropped.Load(); fd != p.findingsDroppedLogged {
		p.log.Error("heartbeats carrying findings dropped: the priority findings queue was full past its wait limit",
			"since_last_report", fd-p.findingsDroppedLogged, "total", fd, "findings_queue_size", p.cfg.FindingsQueueSize, "wait", p.cfg.FindingsWait.String())
		p.findingsDroppedLogged = fd
	}
	if n, err := p.st.PruneGameplayBatches(context.Background(), now.Add(-p.cfg.GameplayRetention)); err != nil {
		p.log.Warn("prune gameplay batches", "err", err)
	} else if n > 0 {
		p.log.Info("pruned gameplay batches", "rows", n)
	}
	if p.tox != nil {
		if n, err := p.tox.PruneToxicityFindings(context.Background(), now.Add(-p.cfg.ToxicityRetention)); err != nil {
			p.log.Warn("prune behaviour findings", "err", err)
		} else if n > 0 {
			p.log.Info("pruned behaviour findings", "rows", n)
		}
	}
	if p.replays != nil {
		if n, err := p.replays.PruneMatchReplays(context.Background(), now.Add(-p.cfg.ReplayRetention)); err != nil {
			p.log.Warn("prune match replays", "err", err)
		} else if n > 0 {
			p.log.Info("pruned match replays", "rows", n)
		}
	}
}
