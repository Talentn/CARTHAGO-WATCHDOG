// Package bans decides who is banned and applies it: the dashboard's "Ban player", what
// the gateway does by itself under the operator's ban policy (policy.go), the refusal at
// the handshake and the end of a banned player's live sessions all go through one
// Service. So does the shadow pool (shadow.go): a studio's choice to let an automatic ban
// wait while the player plays on.
//
// The rules that hold whatever the policy: the gateway does nothing by itself unless the
// operator named a policy; what it does by itself is a proposal or a ban with an end,
// never a ban without one; only strong evidence of an enforceable class counts, so
// statistical, behavioural, advisory, health and environment evidence cannot reach a
// ban; and a person's ban without an end needs strong evidence on record or an admin's
// override that says why.
package bans

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

// Store is what the service needs from the gateway's store.
type Store interface {
	store.BanStore
	GetDevice(ctx context.Context, id string) (*store.Device, error)
	GetSession(ctx context.Context, id string) (*store.Session, error)
	ListEvidence(ctx context.Context, tenant string, f store.EvidenceFilter) ([]store.Evidence, error)
}

// Ender ends the live sessions of an account or a device key (gateway.Manager). It
// returns how many it ended.
type Ender interface {
	EndSessions(tenant, playerHash, deviceID, reason string) int
}

type auditor interface {
	AppendAudit(ctx context.Context, e *store.AuditEntry) error
}

// KickReason is what a session ended by a ban is told. Like the refusal, it says nothing
// about what was detected.
const KickReason = "banned"

// JobEnqueuer persists a ban and schedules its durable background jobs (delayed or shadow
// enforcement and optional lifecycle notifications) atomically inside one transaction.
type JobEnqueuer interface {
	AddBanAndEnqueue(ctx context.Context, b *store.Ban) error
	EnqueueBanEnforce(ctx context.Context, b *store.Ban) error
	EnqueueBanLifecycle(ctx context.Context, event string, b *store.Ban) error
}

type Service struct {
	st  Store
	log *slog.Logger
	// Now is the clock; tests replace it.
	Now func() time.Time

	mu     sync.Mutex
	end    Ender
	hooks  []Hook
	policy Policy
	caps   HourlyCapCounter
	lookup StandingBanLookup
	enq    JobEnqueuer
	// pool is held while an account joins the shadow pool through a device key, so two
	// handshakes of one account make one entry.
	pool sync.Mutex
	// stopped is set by Stop; timers counts the timer callbacks that are running.
	stopped bool
	timers  sync.WaitGroup

	// What the hourly cap held back, and when each studio's alert was last logged.
	cappedBans, cappedProposals atomic.Uint64
	capAlert                    map[string]time.Time
}

// Capped is how many automatic bans the hourly cap turned into proposals, and how many
// proposals it kept from being written, since the process started.
func (s *Service) Capped() (bans, proposals uint64) {
	return s.cappedBans.Load(), s.cappedProposals.Load()
}

// Stop is for the gateway's shutdown: the timers of bans that have not come due do
// nothing from here on, and Stop returns once a callback that was already running is
// done, so none of them touches a store that is about to close. Nothing is lost: a ban
// that comes due while the gateway is down is applied by the handshake check and by
// Sweep after the next start.
func (s *Service) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.timers.Wait()
}

// later runs f after d unless the service was stopped by then.
func (s *Service) later(d time.Duration, f func()) {
	time.AfterFunc(d, func() {
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			return
		}
		s.timers.Add(1)
		s.mu.Unlock()
		defer s.timers.Done()
		f()
	})
}

// Hook is told about every ban made and every ban lifted: the economy ledger marks and
// unmarks the money a banned player passed on, and the session labels of a ban follow it.
type Hook interface {
	Banned(b *store.Ban)
	Lifted(b *store.Ban)
}

// AddHook adds one more to those told about bans and lifts, in the order added.
func (s *Service) AddHook(h Hook) {
	s.mu.Lock()
	s.hooks = append(s.hooks, h)
	s.mu.Unlock()
}

func (s *Service) hooked() []Hook {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hooks[:len(s.hooks):len(s.hooks)]
}

func New(st Store, log *slog.Logger) *Service {
	return &Service{
		st:     st,
		log:    log,
		Now:    time.Now,
		policy: DefaultPolicy(),
		caps:   storeHourlyCapCounter{st: st},
		lookup: storeStandingBanLookup{st: st},
	}
}

// SetHourlyCapCounter replaces the hourly automatic-ban/proposal counter (for example
// with a shared Valkey counter across gateway nodes). Nil resets to the store-backed default.
func (s *Service) SetHourlyCapCounter(c HourlyCapCounter) {
	s.mu.Lock()
	if c == nil {
		s.caps = storeHourlyCapCounter{st: s.st}
	} else {
		s.caps = c
	}
	s.mu.Unlock()
}

// SetStandingBanLookup replaces the active/standing ban lookup and invalidation hook (for
// example with a Valkey cache in front of PostgreSQL). Nil resets to direct store lookups.
func (s *Service) SetStandingBanLookup(l StandingBanLookup) {
	s.mu.Lock()
	if l == nil {
		s.lookup = storeStandingBanLookup{st: s.st}
	} else {
		s.lookup = l
	}
	s.mu.Unlock()
}

// SetJobEnqueuer attaches a transactional background-job enqueuer (River) so delayed and
// shadow bans are persisted and scheduled atomically instead of relying on in-process timers.
func (s *Service) SetJobEnqueuer(e JobEnqueuer) {
	s.mu.Lock()
	s.enq = e
	s.mu.Unlock()
}

func (s *Service) capCounter() HourlyCapCounter {
	s.mu.Lock()
	c := s.caps
	s.mu.Unlock()
	return c
}

func (s *Service) banLookup() StandingBanLookup {
	s.mu.Lock()
	l := s.lookup
	s.mu.Unlock()
	return l
}

func (s *Service) jobEnqueuer() JobEnqueuer {
	s.mu.Lock()
	e := s.enq
	s.mu.Unlock()
	return e
}

// SetEnder names what ends live sessions. Without one a ban still refuses the next
// handshake.
func (s *Service) SetEnder(e Ender) {
	s.mu.Lock()
	s.end = e
	s.mu.Unlock()
}

// Request is a person's ban of the account and device key of a session.
type Request struct {
	Session store.Session
	// By is the dashboard account that bans. It is required: the gateway's own bans come
	// from Consider, and only from there.
	By string
	// Admin: By holds the admin role.
	Admin  bool
	Reason string
	Rule   string
	// Duration is how long the ban lasts; zero is DefaultDuration. Permanent asks for a
	// ban without an end instead, which needs strong evidence on record for the player,
	// or an admin's Override: the reason for banning without it, kept with the ban.
	Duration  time.Duration
	Permanent bool
	Override  string
}

// What a person's ban can be refused for.
var (
	// ErrNeedsEvidence: a ban without an end was asked for a player who has no strong
	// evidence on record, and no admin's override came with it.
	ErrNeedsEvidence = errors.New("bans: a ban without an end needs strong evidence on record for the player, or an admin's override with a reason")
	// ErrNoReviewer: a ban was asked for without the name of the person who asks.
	ErrNoReviewer = errors.New("bans: a ban by a person needs that person's name")
	// ErrNoteRequired: a decision that has to say why did not.
	ErrNoteRequired = errors.New("bans: a note saying why is required")
	// ErrSameReviewer: the person who made or confirmed a ban decides an appeal against it.
	// ErrAppealTooSoon: the ban's last appeal was upheld less than AppealCooldown ago.
	ErrAppealTooSoon = errors.New("bans: the last appeal against this ban was decided too recently")
	ErrSameReviewer  = errors.New("bans: an appeal is decided by somebody other than the person who made or confirmed the ban, or by an admin")
)

// order is one ban to make, a person's or the gateway's own.
type order struct {
	sess      store.Session
	by        string // empty for an automatic ban
	reason    string
	rule      string
	expiresIn time.Duration // from the moment the ban takes effect; zero: no end
	tier      analyzer.Tier
	decision  string
	override  string
}

// Ban is a person's ban of the session's account and the device key the session used. It
// takes effect at once. created is false when a ban already stands for either: a ban the
// gateway made by itself is then confirmed by this person and given the end asked for
// here, and any other is returned unchanged. A ban without an end is refused with
// ErrNeedsEvidence unless the player's evidence carries it or an admin overrides.
func (s *Service) Ban(ctx context.Context, r Request) (b *store.Ban, created bool, err error) {
	if r.By == "" || r.By == store.BanAutomatic {
		return nil, false, ErrNoReviewer
	}
	sess := r.Session
	if sess.TenantID == "" || sess.PlayerHash == "" {
		return nil, false, errors.New("bans: a session without a tenant or a player")
	}
	now := s.Now()
	a, err := s.Assess(ctx, sess.TenantID, sess.PlayerHash, now)
	if err != nil {
		return nil, false, err
	}
	o := order{sess: sess, by: r.By, reason: r.Reason, rule: r.Rule, tier: a.Tier, expiresIn: r.Duration}
	switch {
	case !r.Permanent:
		if o.expiresIn <= 0 {
			o.expiresIn = DefaultDuration
		}
	case a.Tier >= analyzer.TierStrong:
		o.expiresIn = 0
	case r.Admin && r.Override != "":
		o.expiresIn, o.override = 0, r.Override
	default:
		return nil, false, ErrNeedsEvidence
	}
	record := personDecision(now, a, r, o.override)
	o.decision = record.JSON()
	return s.make(ctx, o)
}

// personDecision is the record kept with a person's ban: what the evidence amounted to
// when the person decided.
func personDecision(now time.Time, a Assessment, r Request, override string) Decision {
	d := Decision{At: now.UTC(), Mode: "person", MinTier: analyzer.TierStrong.String(), Duration: r.Duration.String(), Tier: a.Tier.String(), Action: "ban_by_person",
		Mechanisms: a.Mechanisms, Counted: a.Counted, Why: "banned by " + r.By}
	if r.Permanent {
		d.Duration = "no end"
	}
	if override != "" {
		d.Why += "; admin override: " + override
	}
	return d
}

// Assess reads what the evidence on record for a player amounts to now.
func (s *Service) Assess(ctx context.Context, tenant, playerHash string, now time.Time) (Assessment, error) {
	signals, err := s.signals(ctx, tenant, playerHash, now)
	if err != nil {
		return Assessment{}, err
	}
	return Assess(signals, now), nil
}

// maxSignals bounds the rows one decision reads.
const maxSignals = 1000

func (s *Service) signals(ctx context.Context, tenant, playerHash string, now time.Time) ([]Signal, error) {
	rows, err := s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{PlayerHash: playerHash, MinTier: int(analyzer.TierStrong), ActiveAt: now, Limit: maxSignals})
	if err != nil {
		return nil, err
	}
	out := make([]Signal, 0, len(rows))
	vouched := map[string]bool{}
	for i := range rows {
		if rows[i].Bot {
			continue
		}
		// What a session reported is evidence about an account only when the studio
		// vouched for the account of that session. A row from a session that was not
		// bound (one from before player tickets, where the player id was the client's
		// claim) is on record and is not read here. A row without a session is the
		// studio's own server speaking.
		if id := rows[i].SessionID; id != "" {
			ok, seen := vouched[id]
			if !seen {
				sess, err := s.st.GetSession(ctx, id)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
				ok = err == nil && sess.Bound && sess.TenantID == tenant && sess.PlayerHash == playerHash
				vouched[id] = ok
			}
			if !ok {
				continue
			}
		}
		out = append(out, SignalOf(&rows[i]))
	}
	return out, nil
}

// SetPolicy names what the gateway may do by itself. Without a call the policy is
// DefaultPolicy: nothing.
func (s *Service) SetPolicy(p Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	s.policy = p
	s.mu.Unlock()
	return nil
}

// Policy is the policy in force.
func (s *Service) Policy() Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

// Outcome is what Consider did.
type Outcome struct {
	Decision Decision
	// Ban is the ban that stands for the player after the decision, made now when Created
	// is set; nil when there is none.
	Ban     *store.Ban
	Created bool
	// Proposal is the open proposal for the player under the review policy.
	Proposal *store.BanProposal
}

// Consider puts a player's evidence before the policy: everything on record for the
// account that has not expired, with extra, the signals that are not kept as evidence
// rows (the economy ledger's). It is the only way the gateway bans or proposes a ban by
// itself, and whatever the policy and the evidence, the ban it makes has an end.
func (s *Service) Consider(ctx context.Context, sess store.Session, extra ...Signal) (Outcome, error) {
	p := s.Policy()
	now := s.Now()
	if p.Mode == ModeOff || !sess.Bound {
		// An unbound session belongs to no account (store.Session.Bound): the policy
		// does not act for it.
		return Outcome{Decision: Decide(p, nil, now)}, nil
	}
	if sess.TenantID == "" || sess.PlayerHash == "" {
		return Outcome{}, errors.New("bans: a session without a tenant or a player")
	}
	signals, err := s.signals(ctx, sess.TenantID, sess.PlayerHash, now)
	if err != nil {
		return Outcome{}, err
	}
	out := Outcome{Decision: Decide(p, append(signals, extra...), now)}
	d := out.Decision
	lead := d.lead()
	reason := lead.Summary
	if len(reason) > 280 {
		reason = reason[:280]
	}
	if d.Action == ActionNone {
		return out, nil
	}
	if b, err := s.banLookup().StandingBan(ctx, sess.TenantID, sess.PlayerHash, "", now); err == nil {
		if d.Action == ActionPropose {
			out.Ban = b
			return out, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return out, err
	} else if d.Action == ActionBan {
		// A new ban of this account would be made. The cap is on what the gateway does
		// by itself in an hour for one studio: past it, a person decides.
		n, err := s.capCounter().AutomaticBansSince(ctx, sess.TenantID, now.Add(-time.Hour))
		if err != nil {
			return out, err
		}
		if n >= p.perHour() {
			s.cappedBans.Add(1)
			s.alert(sess.TenantID, now, "ban cap reached: further automatic bans are proposed to reviewers", "bans_this_hour", n, "cap", p.perHour(), "player", sess.PlayerHash)
			d = d.capped(fmt.Sprintf("the gateway made %d bans by itself for this studio in the last hour, the cap is %d: this one is proposed to reviewers", n, p.perHour()))
			out.Decision = d
		}
	}
	switch d.Action {
	case ActionPropose:
		prop, created, err := s.propose(ctx, p, sess, lead, reason, d, now)
		if err != nil {
			return out, err
		}
		out.Proposal = prop
		if created {
			s.log.Info("ban proposed", "tenant", sess.TenantID, "player", sess.PlayerHash, "rule", lead.Rule, "tier", d.Tier, "session", sess.SessionID, "capped", d.Capped != "")
			detail := fmt.Sprintf("proposal %d on %s evidence, rule %s; waiting for a reviewer", prop.ID, d.Tier, lead.Rule)
			if d.Capped != "" {
				detail += " (" + d.Capped + ")"
			}
			s.record(ctx, &store.AuditEntry{TenantID: sess.TenantID, At: now, Actor: store.BanAutomatic, Action: "ban.propose", Target: "player " + sess.PlayerHash, Detail: detail})
		}
	case ActionBan:
		out.Ban, out.Created, err = s.make(ctx, order{sess: sess, reason: reason, rule: lead.Rule, expiresIn: d.duration, tier: d.tier, decision: d.JSON()})
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

const capScan = 4 * maxPerHourLimit

func (s *Service) propose(ctx context.Context, p Policy, sess store.Session, lead Signal, reason string, d Decision, now time.Time) (*store.BanProposal, bool, error) {
	open, err := s.st.ListBanProposals(ctx, sess.TenantID, store.ProposalOpen, capScan)
	if err != nil {
		return nil, false, err
	}
	for i := range open {
		if open[i].PlayerHash == sess.PlayerHash {
			return &open[i], false, nil
		}
	}
	n, err := s.capCounter().ProposalsSince(ctx, sess.TenantID, now.Add(-time.Hour))
	if err != nil {
		return nil, false, err
	}
	if n >= p.perHour() {
		s.cappedProposals.Add(1)
		s.alert(sess.TenantID, now, "proposal cap reached: further proposals are not written, the evidence stays on record", "proposals_this_hour", n, "cap", p.perHour(), "player", sess.PlayerHash)
		return nil, false, nil
	}
	prop := &store.BanProposal{TenantID: sess.TenantID, PlayerHash: sess.PlayerHash, DeviceID: sess.DeviceID, SessionID: sess.SessionID, Rule: lead.Rule, Reason: reason,
		Tier: int(d.tier), Decision: d.JSON(), CreatedAt: now}
	created, err := s.st.AddBanProposal(ctx, prop)
	if err == nil && created {
		s.capCounter().RecordProposal(ctx, sess.TenantID, now)
	}
	return prop, created, err
}

func (s *Service) alert(tenant string, now time.Time, msg string, args ...any) {
	s.mu.Lock()
	last, seen := s.capAlert[tenant]
	if seen && now.Sub(last) < time.Minute && !now.Before(last) {
		s.mu.Unlock()
		return
	}
	if s.capAlert == nil {
		s.capAlert = map[string]time.Time{}
	}
	s.capAlert[tenant] = now
	s.mu.Unlock()
	s.log.Error(msg, append([]any{"tenant", tenant, "alert", "ban_cap"}, args...)...)
}

// Would reports whether Consider would make a ban for this session's player now: the
// policy enforces, the evidence carries it and no ban stands yet. The detection pipeline
// asks before it decides what the player is told.
func (s *Service) Would(sess store.Session) bool {
	p := s.Policy()
	if p.Mode != ModeEnforce || !sess.Bound {
		return false
	}
	ctx, now := context.Background(), s.Now()
	if _, err := s.banLookup().StandingBan(ctx, sess.TenantID, sess.PlayerHash, sess.DeviceID, now); !errors.Is(err, store.ErrNotFound) {
		return false
	}
	signals, err := s.signals(ctx, sess.TenantID, sess.PlayerHash, now)
	if err != nil || Decide(p, signals, now).Action != ActionBan {
		return false
	}
	n, err := s.capCounter().AutomaticBansSince(ctx, sess.TenantID, now.Add(-time.Hour))
	return err == nil && n < p.perHour()
}

// make stores one ban and applies it. A person's takes effect at once. The gateway's own
// takes effect after the tenant's delay, or, when the tenant's shadow period is on, at
// the end of that period: until then the player is in the shadow pool.
func (s *Service) make(ctx context.Context, o order) (b *store.Ban, created bool, err error) {
	sess := o.sess
	automatic := o.by == ""
	if automatic && o.expiresIn <= 0 {
		return nil, false, store.ErrAutomaticWithoutEnd
	}
	now := s.Now()
	// until is when a ban that takes effect at a time ends.
	until := func(effective time.Time) time.Time {
		if o.expiresIn <= 0 {
			return time.Time{}
		}
		return effective.Add(o.expiresIn)
	}
	review := func(standing *store.Ban) (*store.Ban, bool, error) {
		end := until(now)
		got, err := s.st.ReviewBan(ctx, sess.TenantID, standing.ID, o.by, now, &end, o.override)
		if err != nil {
			return nil, false, err
		}
		s.banLookup().Invalidate(ctx, got.TenantID, got.PlayerHash, got.DeviceID)
		s.confirmed(got)
		return got, false, nil
	}
	if !automatic {
		// A person's ban of a player in the shadow pool is that player's ban, now.
		if own, err := s.banLookup().StandingBan(ctx, sess.TenantID, sess.PlayerHash, "", now); err == nil && own.InPool(now) {
			if _, _, err := s.BanNow(ctx, sess.TenantID, own.ID); err != nil {
				return nil, false, err
			}
			b, _, err := review(own)
			return b, err == nil, err
		}
	}
	standing, err := s.banLookup().StandingBan(ctx, sess.TenantID, sess.PlayerHash, sess.DeviceID, now)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
	}
	// A person's ban is still made when the one that stands is only pending.
	if err == nil && (automatic || standing.Active(now)) {
		if automatic && standing.InPool(now) && standing.PlayerHash != sess.PlayerHash {
			// Evidence on an account that plays on the device key of a player in the
			// shadow pool and is not in it, because a reviewer released it: it is now.
			if own, err := s.join(ctx, sess, standing, now, &o); err != nil {
				return nil, false, err
			} else if own != nil {
				return own, true, nil
			}
		}
		if !automatic && standing.Automatic() && standing.PlayerHash == sess.PlayerHash {
			// The gateway's own ban of this account: the person confirms it and sets its end.
			return review(standing)
		}
		return standing, false, nil
	}
	b = &store.Ban{TenantID: sess.TenantID, Ref: newRef(), PlayerHash: sess.PlayerHash, DeviceID: sess.DeviceID,
		Reason: o.reason, Rule: o.rule, SessionID: sess.SessionID, BannedBy: o.by, BannedAt: now, EffectiveAt: now,
		Tier: int(o.tier), Decision: o.decision, OverrideReason: o.override}
	if sess.DeviceID != "" {
		if d, err := s.st.GetDevice(ctx, sess.DeviceID); err == nil {
			b.DeviceTPM = d.KeyAlg == int32(pb.DeviceKeyAlg_DEVICE_KEY_ALG_ECDSA_P256_TPM)
		}
	}
	if automatic {
		b.BannedBy = store.BanAutomatic
		period, err := s.st.ShadowPeriod(ctx, sess.TenantID)
		if err != nil {
			return nil, false, err
		}
		if period > 0 {
			b.Shadow, b.EffectiveAt = true, now.Add(period)
		} else {
			delay, err := s.st.BanDelay(ctx, sess.TenantID)
			if err != nil {
				return nil, false, err
			}
			b.EffectiveAt = now.Add(delay)
		}
	}
	b.ExpiresAt = until(b.EffectiveAt)
	enq := s.jobEnqueuer()
	if enq != nil {
		err = enq.AddBanAndEnqueue(ctx, b)
	} else {
		err = s.st.AddBan(ctx, b)
	}
	if err != nil {
		return nil, false, err
	}
	s.banLookup().Invalidate(ctx, b.TenantID, b.PlayerHash, b.DeviceID)
	if automatic {
		s.capCounter().RecordAutomaticBan(ctx, b.TenantID, now)
	}
	pending := b.EffectiveAt.Sub(now)
	s.log.Info("ban", "ref", b.Ref, "tenant", b.TenantID, "player", b.PlayerHash, "device", b.DeviceID, "device_tpm", b.DeviceTPM,
		"by", b.BannedBy, "rule", b.Rule, "session", b.SessionID, "effective_in", pending.String(), "tier", analyzer.Tier(b.Tier).String(), "ends", endText(b), "shadow_pool", b.Shadow)
	if automatic {
		s.audit(ctx, b)
	}
	s.made(b, pending, enq != nil)
	return b, true, nil
}

func endText(b *store.Ban) string {
	if !b.Temporary() {
		return "never"
	}
	return b.ExpiresAt.UTC().Format(time.RFC3339)
}

// ConfirmHook is a Hook that is also told when a reviewer confirms a ban the gateway made
// by itself.
type ConfirmHook interface {
	Confirmed(b *store.Ban)
}

func (s *Service) confirmed(b *store.Ban) {
	s.log.Info("ban confirmed", "ref", b.Ref, "tenant", b.TenantID, "player", b.PlayerHash, "by", b.ConfirmedBy, "ends", endText(b))
	for _, h := range s.hooked() {
		if ch, ok := h.(ConfirmHook); ok {
			ch.Confirmed(b)
		}
	}
}

// Confirm records that a reviewer looked at a standing ban and lets it stand. With a
// duration the ban ends that long from now; with permanent it has no end, on the same
// terms as Ban: strong evidence on record, or an admin's override.
func (s *Service) Confirm(ctx context.Context, tenant string, id int64, r Request) (*store.Ban, error) {
	if r.By == "" || r.By == store.BanAutomatic {
		return nil, ErrNoReviewer
	}
	b, err := s.st.GetBan(ctx, tenant, id)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	var end *time.Time
	override := ""
	switch {
	case r.Permanent:
		a, err := s.Assess(ctx, tenant, b.PlayerHash, now)
		if err != nil {
			return nil, err
		}
		// The evidence the ban was made on carries it too, when that was strong.
		if a.Tier < analyzer.TierStrong && analyzer.Tier(b.Tier) < analyzer.TierStrong {
			if !r.Admin || r.Override == "" {
				return nil, ErrNeedsEvidence
			}
			override = r.Override
		}
		end = &time.Time{}
	case r.Duration > 0:
		t := now.Add(r.Duration)
		end = &t
	}
	got, err := s.st.ReviewBan(ctx, tenant, id, r.By, now, end, override)
	if err != nil {
		return nil, err
	}
	s.banLookup().Invalidate(ctx, got.TenantID, got.PlayerHash, got.DeviceID)
	s.confirmed(got)
	// The accounts that are in the shadow pool only through this ban's device key stand
	// and fall with it: confirming it confirms them, with the same end.
	if got.Shadow && got.ShadowOf == "" {
		members, err := s.st.ListShadowMembers(ctx, tenant, got.Ref)
		if err != nil {
			return got, err
		}
		for _, m := range members {
			if m.Lifted() || m.Expired(now) {
				continue
			}
			if with, err := s.st.ReviewBan(ctx, tenant, m.ID, r.By, now, end, ""); err == nil {
				s.banLookup().Invalidate(ctx, with.TenantID, with.PlayerHash, with.DeviceID)
				s.confirmed(with)
			} else if !errors.Is(err, store.ErrNotFound) {
				return got, err
			}
		}
	}
	return got, nil
}

// Approve makes the ban a proposal asks for, as the reviewer's own, and closes the
// proposal. r names the reviewer, the end of the ban and, if needed, the override; its
// Session is taken from the proposal.
func (s *Service) Approve(ctx context.Context, tenant string, id int64, r Request) (*store.Ban, *store.BanProposal, error) {
	open, err := s.st.ListBanProposals(ctx, tenant, store.ProposalOpen, maxSignals)
	if err != nil {
		return nil, nil, err
	}
	var p *store.BanProposal
	for i := range open {
		if open[i].ID == id {
			p = &open[i]
		}
	}
	if p == nil {
		return nil, nil, store.ErrNotFound
	}
	r.Session = store.Session{TenantID: tenant, PlayerHash: p.PlayerHash, DeviceID: p.DeviceID, SessionID: p.SessionID}
	if r.Rule == "" {
		r.Rule = p.Rule
	}
	if r.Reason == "" {
		r.Reason = p.Reason
	}
	b, _, err := s.Ban(ctx, r)
	if err != nil {
		return nil, p, err
	}
	done, err := s.st.DecideBanProposal(ctx, tenant, id, store.ProposalApproved, r.By, "", b.Ref, s.Now())
	if err != nil {
		return b, p, err
	}
	return b, done, nil
}

// Reject closes a proposal without a ban. It has to say why.
func (s *Service) Reject(ctx context.Context, tenant string, id int64, by, note string) (*store.BanProposal, error) {
	if by == "" {
		return nil, ErrNoReviewer
	}
	if note == "" {
		return nil, ErrNoteRequired
	}
	return s.st.DecideBanProposal(ctx, tenant, id, store.ProposalRejected, by, note, "", s.Now())
}

// Appeal records what a banned player has to say about a ban, named by the reference the
// player was shown. ErrNotFound when the tenant has no ban with that reference for that
// player, or the ban was lifted already. created is false when the ban has an open appeal.
func (s *Service) Appeal(ctx context.Context, tenant, ref, playerHash, statement string) (a *store.BanAppeal, created bool, err error) {
	b, err := s.st.GetBanByRef(ctx, tenant, ref)
	if err != nil {
		return nil, false, err
	}
	now := s.Now()
	if b.PlayerHash != playerHash || b.Lifted() || b.Expired(now) {
		return nil, false, store.ErrNotFound
	}
	// An appeal that was heard and turned down is not filed again the next minute.
	if last, err := s.st.ListBanAppeals(ctx, tenant, "", b.ID, 1); err != nil {
		return nil, false, err
	} else if len(last) > 0 && last[0].State == store.AppealUpheld && now.Sub(last[0].DecidedAt) < AppealCooldown {
		return &last[0], false, ErrAppealTooSoon
	}
	a = &store.BanAppeal{TenantID: tenant, BanID: b.ID, BanRef: b.Ref, PlayerHash: b.PlayerHash, Statement: statement, CreatedAt: now}
	if created, err = s.st.AddBanAppeal(ctx, a); err != nil {
		return nil, false, err
	}
	if created {
		s.log.Info("ban appealed", "tenant", tenant, "ref", ref, "player", playerHash, "appeal", a.ID)
		s.record(ctx, &store.AuditEntry{TenantID: tenant, At: now, Actor: "game server", Action: "appeal.add", Target: "ban " + b.Ref, Detail: fmt.Sprintf("appeal %d by player %s", a.ID, playerHash)})
	}
	return a, created, nil
}

// AppealCooldown is how long after an appeal against a ban was upheld the next one
// against the same ban is taken.
const AppealCooldown = 7 * 24 * time.Hour

// AppealOf is the latest appeal against a player's ban, store.ErrNotFound when the ban
// is not that player's or was never appealed.
func (s *Service) AppealOf(ctx context.Context, tenant, ref, playerHash string) (*store.BanAppeal, error) {
	b, err := s.st.GetBanByRef(ctx, tenant, ref)
	if err != nil {
		return nil, err
	}
	if b.PlayerHash != playerHash {
		return nil, store.ErrNotFound
	}
	last, err := s.st.ListBanAppeals(ctx, tenant, "", b.ID, 1)
	if err != nil {
		return nil, err
	}
	if len(last) == 0 {
		return nil, store.ErrNotFound
	}
	return &last[0], nil
}

// DecideAppeal closes an open appeal: the ban is upheld, or overturned, which lifts it
// with everything a lift undoes. The decision has to say why, and it is made by somebody
// other than the person who made or confirmed the ban, unless that person is an admin.
func (s *Service) DecideAppeal(ctx context.Context, tenant string, id int64, by string, admin, overturn bool, note string) (*store.BanAppeal, *store.Ban, error) {
	if by == "" {
		return nil, nil, ErrNoReviewer
	}
	if note == "" {
		return nil, nil, ErrNoteRequired
	}
	open, err := s.st.ListBanAppeals(ctx, tenant, store.AppealOpen, 0, maxSignals)
	if err != nil {
		return nil, nil, err
	}
	var a *store.BanAppeal
	for i := range open {
		if open[i].ID == id {
			a = &open[i]
		}
	}
	if a == nil {
		return nil, nil, store.ErrNotFound
	}
	b, err := s.st.GetBan(ctx, tenant, a.BanID)
	if err != nil {
		return nil, nil, err
	}
	if (b.BannedBy == by || b.ConfirmedBy == by) && !admin {
		return nil, b, ErrSameReviewer
	}
	state := store.AppealUpheld
	if overturn {
		state = store.AppealOverturned
		if !b.Lifted() {
			if b, _, err = s.Lift(ctx, tenant, b.ID, by, fmt.Sprintf("appeal %d: %s", a.ID, note)); err != nil && b == nil {
				return nil, nil, err
			}
		}
	}
	done, err := s.st.DecideBanAppeal(ctx, tenant, id, state, by, note, s.Now())
	return done, b, err
}

// made tells the hooks about a new ban and applies it, now or when it comes due. When
// durable is true, a River job was already enqueued transactionally for delayed/shadow
// enforcement, so no in-process timer is armed.
func (s *Service) made(b *store.Ban, pending time.Duration, durable bool) {
	// What follows from the ban is on record before the banned player's sessions end.
	for _, h := range s.hooked() {
		h.Banned(b)
	}
	switch {
	case b.Shadow:
		if !durable {
			s.later(pending, func() { s.landDue(b.TenantID, b.ID) })
		}
	case pending > 0:
		if !durable {
			s.later(pending, func() { s.applyDue(b.TenantID, b.ID, b.PlayerHash, b.DeviceID) })
		}
	default:
		s.endSessions(b)
	}
}

func (s *Service) audit(ctx context.Context, b *store.Ban) {
	action := "ban.add"
	detail := fmt.Sprintf("ban %s, rule %s, %s evidence, device key %s, ends %s", b.Ref, b.Rule, analyzer.Tier(b.Tier), orNone(b.DeviceID), endText(b))
	switch {
	case b.Shadow && b.ShadowOf != "":
		action = "shadow.join"
		detail = fmt.Sprintf("ban %s: an account that connected from the device key of %s is in the shadow pool with it; the ban takes effect %s",
			b.Ref, b.ShadowOf, b.EffectiveAt.UTC().Format(time.RFC3339))
	case b.Shadow:
		action = "shadow.enter"
		detail += ", in the shadow pool; the ban takes effect " + b.EffectiveAt.UTC().Format(time.RFC3339)
	case b.EffectiveAt.After(b.BannedAt):
		detail += ", pending until " + b.EffectiveAt.UTC().Format(time.RFC3339)
	}
	target := "session " + b.SessionID
	if b.SessionID == "" {
		// A ban from the economy ledger is about an account, not a session.
		target = "player " + b.PlayerHash
	}
	s.record(ctx, &store.AuditEntry{TenantID: b.TenantID, At: b.BannedAt, Actor: store.BanAutomatic, Action: action, Target: target, Detail: detail})
}

// record writes what the gateway did by itself to the audit log.
func (s *Service) record(ctx context.Context, e *store.AuditEntry) {
	au, ok := s.st.(auditor)
	if !ok {
		return
	}
	if err := au.AppendAudit(ctx, e); err != nil {
		s.log.Warn("audit", "action", e.Action, "target", e.Target, "err", err)
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// ApplyDue ends the live sessions of a pending ban that has come due, unless it was
// lifted in the meantime. Called by the River BanEnforceWorker or the in-process timer.
func (s *Service) ApplyDue(ctx context.Context, tenant string, id int64, playerHash, deviceID string) {
	s.banLookup().Invalidate(ctx, tenant, playerHash, deviceID)
	b, err := s.banLookup().StandingBan(ctx, tenant, playerHash, deviceID, s.Now())
	if err != nil || !b.Active(s.Now()) {
		return
	}
	s.log.Info("pending ban applied", "ref", b.Ref, "tenant", tenant, "player", playerHash, "ban", id)
	s.endSessions(b)
}

func (s *Service) applyDue(tenant string, id int64, playerHash, deviceID string) {
	s.ApplyDue(context.Background(), tenant, id, playerHash, deviceID)
}

func (s *Service) endSessions(b *store.Ban) {
	s.mu.Lock()
	end := s.end
	s.mu.Unlock()
	if end == nil {
		return
	}
	if n := end.EndSessions(b.TenantID, b.PlayerHash, b.DeviceID, KickReason); n > 0 {
		s.log.Info("sessions ended by ban", "ref", b.Ref, "sessions", n)
	}
}

// Lift ends a standing ban, pending or active. The accounts that are in the shadow pool,
// or were banned from it, only because they connected from this ban's device key go with
// it: their bans are lifted too and returned in with.
func (s *Service) Lift(ctx context.Context, tenant string, id int64, by, note string) (b *store.Ban, with []store.Ban, err error) {
	b, err = s.st.LiftBan(ctx, tenant, id, by, note, s.Now())
	if err != nil {
		return nil, nil, err
	}
	s.banLookup().Invalidate(ctx, b.TenantID, b.PlayerHash, b.DeviceID)
	s.lifted(ctx, b, by)
	if b.Shadow && b.ShadowOf == "" {
		members, err := s.st.ListShadowMembers(ctx, tenant, b.Ref)
		if err != nil {
			return b, nil, err
		}
		for _, m := range members {
			if m.Lifted() {
				continue
			}
			gone, err := s.st.LiftBan(ctx, tenant, m.ID, by, "with "+b.Ref, s.Now())
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return b, with, err
			}
			s.banLookup().Invalidate(ctx, gone.TenantID, gone.PlayerHash, gone.DeviceID)
			s.lifted(ctx, gone, by)
			with = append(with, *gone)
		}
	}
	return b, with, nil
}

func (s *Service) lifted(ctx context.Context, b *store.Ban, by string) {
	s.log.Info("ban lifted", "ref", b.Ref, "tenant", b.TenantID, "player", b.PlayerHash, "by", by)
	for _, h := range s.hooked() {
		h.Lifted(b)
	}
	if enq := s.jobEnqueuer(); enq != nil {
		if err := enq.EnqueueBanLifecycle(ctx, "ban.lifted", b); err != nil {
			s.log.Warn("enqueue ban.lifted job", "ref", b.Ref, "err", err)
		}
	}
}

// Refused returns the ban that refuses this account or device key now, nil when there is
// none. A pending ban refuses nobody.
func (s *Service) Refused(ctx context.Context, tenant, playerHash, deviceID string) (*store.Ban, error) {
	b, err := s.banLookup().StandingBan(ctx, tenant, playerHash, deviceID, s.Now())
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil || !b.Active(s.Now()) {
		return nil, err
	}
	return b, nil
}

// refAlphabet leaves out the characters that are mistaken for each other when read aloud
// or typed from a screenshot.
const refAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// newRef is the reference a banned player sees: random, so it tells nothing about how
// many bans there are or when this one was made.
func newRef() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err)
	}
	out := []byte("CW-0000-0000")
	for i, r := range raw {
		pos := 3 + i
		if i >= 4 {
			pos++
		}
		out[pos] = refAlphabet[int(r)%len(refAlphabet)]
	}
	return string(out)
}
