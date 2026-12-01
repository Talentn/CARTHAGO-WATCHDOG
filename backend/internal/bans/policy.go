package bans

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

// Mode is what the gateway does by itself when a player's evidence reaches the policy's
// tier.
type Mode int

const (
	// ModeOff: nothing. Evidence is recorded for reviewers and that is all. The default.
	ModeOff Mode = iota
	// ModeReview: a ban is proposed to the studio's reviewers. It refuses nobody until a
	// reviewer approves it.
	ModeReview
	// ModeEnforce: a temporary ban is made, which a reviewer confirms, extends or lifts.
	ModeEnforce
)

func (m Mode) String() string {
	switch m {
	case ModeReview:
		return "review"
	case ModeEnforce:
		return "enforce"
	}
	return "off"
}

// ParseMode reads a mode's name.
func ParseMode(s string) (Mode, bool) {
	for _, m := range []Mode{ModeOff, ModeReview, ModeEnforce} {
		if m.String() == s {
			return m, true
		}
	}
	return ModeOff, false
}

// Policy is the operator's explicit choice of what the gateway may do by itself. There is
// no policy under which it bans without an end, and none under which statistical,
// behavioural, advisory, health or environment evidence counts.
type Policy struct {
	Mode Mode
	// MinTier is the tier a player's evidence must reach: corroborated by default, strong
	// (one hard observation) when the operator says so, never lower.
	MinTier analyzer.Tier
	// Duration is how long a ban of ModeEnforce lasts from the moment it takes effect.
	Duration time.Duration
	// MaxPerHour is how many bans the gateway makes by itself for one studio in an
	// hour, and how many proposals it writes; 0 is DefaultMaxPerHour. Past it, a ban
	// becomes a proposal for a reviewer, and a proposal is not written (Service.Consider).
	MaxPerHour int
}

// DefaultMaxPerHour is the hourly cap on a studio's automatic bans, and on its proposals,
// when the operator names none. Past the cap a person decides.
const DefaultMaxPerHour = 20

// DefaultDuration is how long an automatic ban lasts when the policy names no duration,
// and how long a person's ban lasts when the person names none.
const DefaultDuration = 7 * 24 * time.Hour

// DefaultPolicy is what a gateway runs under when its operator said nothing: no automatic
// enforcement.
func DefaultPolicy() Policy {
	return Policy{Mode: ModeOff, MinTier: analyzer.TierCorroborated, Duration: DefaultDuration}
}

// Validate refuses a policy that would count less than strong evidence or ban for longer
// than store.MaxAutomaticBan.
func (p Policy) Validate() error {
	if p.Mode < ModeOff || p.Mode > ModeEnforce {
		return errors.New("ban policy: the mode is off, review or enforce")
	}
	if p.MinTier < analyzer.TierStrong || p.MinTier > analyzer.TierConclusive {
		return errors.New("ban policy: the tier is strong, corroborated or conclusive")
	}
	if p.Duration <= 0 || p.Duration > store.MaxAutomaticBan {
		return fmt.Errorf("ban policy: an automatic ban lasts between a moment and %s", store.MaxAutomaticBan)
	}
	if p.MaxPerHour < 0 || p.MaxPerHour > maxPerHourLimit {
		return fmt.Errorf("ban policy: the hourly cap is between 1 and %d", maxPerHourLimit)
	}
	return nil
}

const maxPerHourLimit = 1000

func (p Policy) perHour() int {
	if p.MaxPerHour <= 0 {
		return DefaultMaxPerHour
	}
	return p.MaxPerHour
}

func (p Policy) String() string {
	switch p.Mode {
	case ModeReview:
		return fmt.Sprintf("review: a ban is proposed to reviewers when evidence is %s or better, at most %d proposals an hour for a studio", p.MinTier, p.perHour())
	case ModeEnforce:
		return fmt.Sprintf("enforce: a temporary ban of %s when evidence is %s or better, at most %d an hour for a studio (further ones are proposed to reviewers)", p.Duration, p.MinTier, p.perHour())
	}
	return "off: nothing is banned or proposed automatically"
}

// Signal is one piece of evidence as a decision saw it.
type Signal struct {
	EvidenceID  int64     `json:"evidence_id,omitempty"`
	Rule        string    `json:"rule"`
	Tier        int       `json:"tier"`
	Class       string    `json:"class"`
	Mechanism   string    `json:"mechanism"`
	Observer    string    `json:"observer,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	SessionID   string    `json:"session_id,omitempty"`
	TrustLevel  int       `json:"trust_level"`
	ObservedAt  time.Time `json:"observed_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Summary     string    `json:"summary,omitempty"`
}

// SignalOf is a stored row as a signal.
func SignalOf(e *store.Evidence) Signal {
	return Signal{EvidenceID: e.ID, Rule: e.Rule, Tier: e.Tier, Class: e.Class, Mechanism: e.Mechanism, Observer: e.Observer, Fingerprint: e.Fingerprint,
		SessionID: e.SessionID, TrustLevel: e.TrustLevel, ObservedAt: e.ObservedAt, ExpiresAt: e.ExpiresAt, Summary: e.Summary}
}

// counts reports whether a signal counts toward enforcement at now. What is written on
// the row is not enough: the rule must be one the table knows as strong and of an
// enforceable class, so a row that claims more than its rule allows counts for nothing.
func (s Signal) counts(now time.Time) bool {
	info := analyzer.InfoOf(s.Rule)
	return s.Tier >= int(analyzer.TierStrong) && info.Tier >= analyzer.TierStrong &&
		analyzer.Class(s.Class).Enforceable() && info.Class.Enforceable() &&
		!s.ObservedAt.After(now) && (s.ExpiresAt.IsZero() || s.ExpiresAt.After(now))
}

// Assessment is what a player's evidence amounts to.
type Assessment struct {
	Tier analyzer.Tier
	// Counted are the signals the tier rests on, each observation once, oldest first.
	Counted []Signal
	// Mechanisms are the independent mechanisms among them.
	Mechanisms []string
}

// Assess reads a player's evidence at now. Evidence that is expired, below strong, or of
// a class that enforcement does not read counts for nothing. One counted signal is
// strong; signals from two mechanisms that do not share a cause are corroborated; and
// corroborated evidence that includes a file on the studio's list of known cheats is
// conclusive. The same observation in several sessions is one signal.
func Assess(signals []Signal, now time.Time) Assessment {
	a := Assessment{Tier: analyzer.TierAdvisory}
	seen := map[string]bool{}
	mech := map[string]bool{}
	known := false
	sorted := append([]Signal(nil), signals...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ObservedAt.Before(sorted[j].ObservedAt) })
	for _, s := range sorted {
		if !s.counts(now) {
			if t := min(analyzer.Tier(s.Tier), analyzer.TierSuspicious); t > a.Tier && (s.ExpiresAt.IsZero() || s.ExpiresAt.After(now)) {
				a.Tier = t
			}
			continue
		}
		key := s.Fingerprint
		if key == "" {
			key = fmt.Sprintf("%s row %d", s.Rule, s.EvidenceID)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		// The table's word on the mechanism, not the row's.
		s.Mechanism = analyzer.InfoOf(s.Rule).Mechanism
		a.Counted = append(a.Counted, s)
		if s.Mechanism != "" && !mech[s.Mechanism] {
			mech[s.Mechanism] = true
			a.Mechanisms = append(a.Mechanisms, s.Mechanism)
		}
		known = known || s.Rule == analyzer.RuleKnownCheat
	}
	sort.Strings(a.Mechanisms)
	switch {
	case len(a.Counted) == 0:
	case len(a.Mechanisms) < 2:
		a.Tier = analyzer.TierStrong
	case known:
		a.Tier = analyzer.TierConclusive
	default:
		a.Tier = analyzer.TierCorroborated
	}
	return a
}

// Action is what a decision does.
type Action string

const (
	ActionNone    Action = "none"
	ActionPropose Action = "propose"
	// ActionBan is always a ban with an end. There is no action for one without.
	ActionBan Action = "ban_temporary"
)

// Decision is the record of one run of the policy over a player's evidence. It is kept
// with the ban or proposal it led to, so that the decision can be read, and run again
// with Replay, after the evidence rows are gone.
type Decision struct {
	At         time.Time `json:"at"`
	Mode       string    `json:"policy_mode"`
	MinTier    string    `json:"policy_min_tier"`
	Duration   string    `json:"policy_duration"`
	Tier       string    `json:"tier"`
	Action     Action    `json:"action"`
	Mechanisms []string  `json:"mechanisms,omitempty"`
	Counted    []Signal  `json:"counted,omitempty"`
	Why        string    `json:"why"`
	// Capped is set when the policy said ban and the studio's hourly cap on automatic
	// bans was reached: the action is then a proposal, and this says so.
	Capped string `json:"capped,omitempty"`

	tier     analyzer.Tier
	duration time.Duration
}

// Decide runs the policy over a player's evidence. It is a pure function of its
// arguments.
func Decide(p Policy, signals []Signal, now time.Time) Decision {
	a := Assess(signals, now)
	need := max(p.MinTier, analyzer.TierStrong)
	d := Decision{At: now.UTC(), Mode: p.Mode.String(), MinTier: need.String(), Duration: p.Duration.String(), Tier: a.Tier.String(), Action: ActionNone,
		Mechanisms: a.Mechanisms, Counted: a.Counted, tier: a.Tier}
	switch {
	case p.Mode == ModeOff:
		d.Why = "the ban policy is off"
	case len(a.Counted) == 0:
		d.Why = "no evidence that enforcement counts: statistical, behavioural, advisory, health and environment evidence never does, and neither does anything below strong or expired"
	case a.Tier < need:
		d.Why = fmt.Sprintf("the evidence is %s and the policy asks for %s: %d signal(s) from %d independent mechanism(s)", a.Tier, need, len(a.Counted), len(a.Mechanisms))
	case p.Mode == ModeReview:
		d.Action = ActionPropose
		d.Why = fmt.Sprintf("the evidence is %s: %d signal(s) from %d independent mechanism(s); proposed to reviewers", a.Tier, len(a.Counted), len(a.Mechanisms))
	default:
		d.Action = ActionBan
		d.duration = min(max(p.Duration, time.Minute), store.MaxAutomaticBan)
		d.Why = fmt.Sprintf("the evidence is %s: %d signal(s) from %d independent mechanism(s); banned for %s, for a reviewer to confirm or lift", a.Tier, len(a.Counted), len(a.Mechanisms), d.duration)
	}
	return d
}

func (d Decision) capped(why string) Decision {
	if d.Action == ActionBan {
		d.Action, d.Capped = ActionPropose, why
	}
	return d
}

// JSON is the decision as it is stored.
func (d Decision) JSON() string {
	b, err := json.Marshal(d)
	if err != nil {
		return ""
	}
	return string(b)
}

// lead is the signal a decision names as its rule: a known cheat file when there is one,
// because it names the cheat, otherwise the newest.
func (d Decision) lead() Signal {
	if len(d.Counted) == 0 {
		return Signal{}
	}
	for _, s := range d.Counted {
		if s.Rule == analyzer.RuleKnownCheat {
			return s
		}
	}
	return d.Counted[len(d.Counted)-1]
}

// Replay runs a stored decision again from its own record: the policy it names over the
// evidence it counted, at the time it was made. The result equals the stored decision
// unless the record was changed or the rules' table has changed since, which is what a
// reviewer of an old ban needs to know.
func Replay(stored string) (was, again Decision, err error) {
	if err = json.Unmarshal([]byte(stored), &was); err != nil {
		return was, again, fmt.Errorf("decision record: %w", err)
	}
	mode, ok := ParseMode(was.Mode)
	tier, ok2 := analyzer.ParseTier(was.MinTier)
	dur, err := time.ParseDuration(was.Duration)
	if !ok || !ok2 || err != nil {
		return was, again, errors.New("decision record: the policy in it cannot be read")
	}
	again = Decide(Policy{Mode: mode, MinTier: tier, Duration: dur}, was.Counted, was.At)
	if was.Capped != "" {
		again = again.capped(was.Capped)
	}
	return was, again, nil
}

// Same reports whether two decisions came out the same way.
func (d Decision) Same(o Decision) bool {
	return d.Action == o.Action && d.Tier == o.Tier && len(d.Counted) == len(o.Counted)
}
