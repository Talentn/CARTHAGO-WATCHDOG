package bans

import (
	"fmt"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

var t0 = time.UnixMilli(1_700_000_000_000).UTC()

// sig is a signal of a rule as the pipeline would store it, observed just before t0.
func sig(rule, about string) Signal {
	info := analyzer.InfoOf(rule)
	return Signal{Rule: rule, Tier: int(info.Tier), Class: string(info.Class), Mechanism: info.Mechanism, Fingerprint: rule + "|" + about,
		Observer: store.ObserverClient, ObservedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(info.Class.Lifetime())}
}

func policies() []Policy {
	var out []Policy
	for _, m := range []Mode{ModeOff, ModeReview, ModeEnforce} {
		for _, tier := range []analyzer.Tier{analyzer.TierStrong, analyzer.TierCorroborated, analyzer.TierConclusive} {
			for _, d := range []time.Duration{time.Hour, DefaultDuration, store.MaxAutomaticBan} {
				out = append(out, Policy{Mode: m, MinTier: tier, Duration: d})
			}
		}
	}
	return out
}

// The default policy does nothing, whatever the evidence.
func TestDefaultPolicyBansAndProposesNothing(t *testing.T) {
	p := DefaultPolicy()
	if p.Mode != ModeOff || p.MinTier != analyzer.TierCorroborated || p.Validate() != nil {
		t.Fatalf("default policy: %+v %v", p, p.Validate())
	}
	var all []Signal
	for _, rule := range analyzer.Rules() {
		all = append(all, sig(rule, "x"))
	}
	if d := Decide(p, all, t0); d.Action != ActionNone {
		t.Fatalf("the default policy decided %q on every rule at once: %s", d.Action, d.Why)
	}
}

// No policy an operator can set, and no evidence, makes a ban without an end or one
// longer than the limit: the only action that bans is the temporary one.
func TestNoPolicyBansWithoutAnEnd(t *testing.T) {
	var all []Signal
	for _, rule := range analyzer.Rules() {
		all = append(all, sig(rule, "x"))
	}
	for _, p := range policies() {
		if err := p.Validate(); err != nil {
			t.Fatalf("%+v: %v", p, err)
		}
		d := Decide(p, all, t0)
		switch d.Action {
		case ActionNone, ActionPropose:
			if d.duration != 0 {
				t.Errorf("%s: %q carries a duration", p, d.Action)
			}
		case ActionBan:
			if p.Mode != ModeEnforce || d.duration <= 0 || d.duration > store.MaxAutomaticBan {
				t.Errorf("%s: a ban of %v", p, d.duration)
			}
		default:
			t.Errorf("%s: unknown action %q", p, d.Action)
		}
	}
	// A policy outside what Validate takes is still bounded where it is applied.
	for _, p := range []Policy{{Mode: ModeEnforce, MinTier: analyzer.TierAdvisory, Duration: 0}, {Mode: ModeEnforce, MinTier: analyzer.TierStrong, Duration: 10 * 365 * 24 * time.Hour}} {
		if p.Validate() == nil {
			t.Errorf("%+v passed Validate", p)
		}
		if d := Decide(p, []Signal{sig("mapped_image", "x")}, t0); d.Action != ActionBan || d.duration <= 0 || d.duration > store.MaxAutomaticBan {
			t.Errorf("%+v: %q for %v", p, d.Action, d.duration)
		}
		if d := Decide(p, []Signal{sig("angle_snap", "x")}, t0); d.Action != ActionNone {
			t.Errorf("%+v: a policy with a tier below strong acted on suspicious evidence", p)
		}
	}
}

// Statistical, behavioural, advisory, health and environment evidence never counts, in any
// amount, under any policy, and neither does a rule the table does not know. That holds
// when the stored row claims a tier and a class its rule does not have.
func TestUncertainEvidenceNeverCounts(t *testing.T) {
	uncertain := append([]string{"a_rule_nobody_listed"}, analyzer.StatisticalRules...)
	for _, rule := range analyzer.Rules() {
		if info := analyzer.InfoOf(rule); info.Tier < analyzer.TierStrong || !info.Class.Enforceable() {
			uncertain = append(uncertain, rule)
		}
	}
	for _, class := range []analyzer.Class{analyzer.ClassStatistical, analyzer.ClassBehavioural, analyzer.ClassAdvisory, analyzer.ClassHealth, analyzer.ClassEnvironment, ""} {
		if class.Enforceable() {
			t.Errorf("class %q is enforceable", class)
		}
	}
	var forged []Signal
	for _, rule := range uncertain {
		// As stored, a hundred times over, from different sessions.
		var honest []Signal
		for i := range 100 {
			honest = append(honest, sig(rule, fmt.Sprint(i)))
		}
		// And with a row that lies about itself.
		lie := sig(rule, "forged")
		lie.Tier, lie.Class, lie.Mechanism = int(analyzer.TierConclusive), string(analyzer.ClassIntegrity), "made_up_"+rule
		forged = append(forged, lie)
		for _, p := range policies() {
			for name, signals := range map[string][]Signal{"honest": honest, "forged": {lie}} {
				d := Decide(p, signals, t0)
				if d.Action != ActionNone || len(d.Counted) != 0 || d.tier >= analyzer.TierStrong {
					t.Errorf("%s, %s rows of %s: action %q, tier %s, %d counted", p, name, rule, d.Action, d.Tier, len(d.Counted))
				}
			}
		}
	}
	// All of them together are still nothing, and they add nothing to real evidence.
	strict := Policy{Mode: ModeEnforce, MinTier: analyzer.TierStrong, Duration: DefaultDuration}
	if d := Decide(strict, forged, t0); d.Action != ActionNone {
		t.Fatalf("every uncertain rule at once, forged: %q", d.Action)
	}
	one := append([]Signal{sig("mapped_image", "x")}, forged...)
	if a := Assess(one, t0); a.Tier != analyzer.TierStrong || len(a.Counted) != 1 || len(a.Mechanisms) != 1 {
		t.Fatalf("uncertain evidence corroborated a strong signal: %+v", a)
	}
}

// What the tiers mean: one strong observation is strong; two from the same mechanism are
// still strong; two mechanisms corroborate; a known cheat file makes it conclusive only
// with a second mechanism.
func TestTiersNeedIndependentMechanisms(t *testing.T) {
	for _, c := range []struct {
		name    string
		signals []Signal
		want    analyzer.Tier
		mechs   int
	}{
		{"nothing", nil, analyzer.TierAdvisory, 0},
		{"suspicious only", []Signal{sig("debugger", "x"), sig("angle_snap", "y")}, analyzer.TierSuspicious, 0},
		{"advisory only", []Signal{sig("scanner_stalled", "x")}, analyzer.TierAdvisory, 0},
		{"one strong", []Signal{sig("renderer_replaced", "x")}, analyzer.TierStrong, 1},
		{"two rules of the module scan", []Signal{sig("renderer_replaced", "x"), sig("foreign_module", "y")}, analyzer.TierStrong, 1},
		{"a known cheat file alone", []Signal{sig("known_cheat", "x")}, analyzer.TierStrong, 1},
		{"a known cheat file and the module that carries it", []Signal{sig("known_cheat", "x"), sig("foreign_module", "x")}, analyzer.TierStrong, 1},
		{"modules and code", []Signal{sig("foreign_module", "x"), sig("code_changed", "y")}, analyzer.TierCorroborated, 2},
		{"modules and the ledger", []Signal{sig("foreign_module", "x"), sig("economy_no_source", "y")}, analyzer.TierCorroborated, 2},
		{"three ledger findings", []Signal{sig("economy_no_source", "a"), sig("economy_balance_mismatch", "b"), sig("economy_unknown_source", "c")}, analyzer.TierStrong, 1},
		{"a known cheat file and rewritten code", []Signal{sig("known_cheat", "x"), sig("code_changed", "y")}, analyzer.TierConclusive, 2},
	} {
		a := Assess(c.signals, t0)
		if a.Tier != c.want || len(a.Mechanisms) != c.mechs {
			t.Errorf("%s: tier %s from %d mechanisms %v, want %s from %d", c.name, a.Tier, len(a.Mechanisms), a.Mechanisms, c.want, c.mechs)
		}
	}
	// Under the recommended tier one strong observation does nothing, in either mode.
	for _, m := range []Mode{ModeReview, ModeEnforce} {
		p := Policy{Mode: m, MinTier: analyzer.TierCorroborated, Duration: DefaultDuration}
		if d := Decide(p, []Signal{sig("renderer_replaced", "x")}, t0); d.Action != ActionNone {
			t.Errorf("%s: one strong observation: %q", p, d.Action)
		}
		if d := Decide(p, []Signal{sig("renderer_replaced", "x"), sig("mapped_image", "y")}, t0); d.Action == ActionNone {
			t.Errorf("%s: corroborated evidence: nothing", p)
		}
	}
	// A row may name another mechanism than its rule's: the table's word counts.
	lie := sig("foreign_module", "y")
	lie.Mechanism = analyzer.MechCode
	if a := Assess([]Signal{sig("renderer_replaced", "x"), lie}, t0); a.Tier != analyzer.TierStrong {
		t.Errorf("a row that names another mechanism corroborated: %s", a.Tier)
	}
}

// The same observation seen in many sessions is one signal, and evidence that has
// expired, or claims to be from the future, is none.
func TestDuplicatesAndExpiryCountForNothing(t *testing.T) {
	var same []Signal
	for i := range 50 {
		s := sig("foreign_module", "wall.dll|abc")
		s.SessionID, s.EvidenceID = fmt.Sprint("s", i), int64(i+1)
		same = append(same, s)
	}
	if a := Assess(same, t0); len(a.Counted) != 1 || a.Tier != analyzer.TierStrong {
		t.Fatalf("one observation in 50 sessions: %d counted, tier %s", len(a.Counted), a.Tier)
	}
	old, future := sig("code_changed", "old"), sig("mapped_image", "future")
	old.ObservedAt, old.ExpiresAt = t0.Add(-91*24*time.Hour), t0.Add(-24*time.Hour)
	future.ObservedAt = t0.Add(time.Hour)
	a := Assess(append(same, old, future), t0)
	if len(a.Counted) != 1 || a.Tier != analyzer.TierStrong {
		t.Fatalf("expired and future evidence counted: %+v", a)
	}
	// Before it expired the old row counted.
	if a := Assess([]Signal{old}, old.ExpiresAt.Add(-time.Hour)); a.Tier != analyzer.TierStrong || len(a.Counted) != 1 {
		t.Fatalf("before the expiry: %+v", a)
	}
	if a := Assess([]Signal{old}, t0); a.Tier != analyzer.TierAdvisory || len(a.Counted) != 0 {
		t.Fatalf("expired evidence alone: %+v", a)
	}
}

// A stored decision can be run again from its own record and gives the same answer; a
// record that was changed does not.
func TestDecisionReplays(t *testing.T) {
	p := Policy{Mode: ModeEnforce, MinTier: analyzer.TierCorroborated, Duration: 48 * time.Hour}
	d := Decide(p, []Signal{sig("known_cheat", "x"), sig("code_changed", "y"), sig("angle_snap", "z")}, t0)
	if d.Action != ActionBan || d.Tier != "conclusive" || len(d.Counted) != 2 {
		t.Fatalf("decision: %+v", d)
	}
	was, again, err := Replay(d.JSON())
	if err != nil || !was.Same(again) || again.Action != ActionBan || again.duration != 48*time.Hour {
		t.Fatalf("replay: %v\nwas   %+v\nagain %+v", err, was, again)
	}
	forged := d
	forged.Action, forged.Counted = ActionBan, d.Counted[:1]
	forged.Tier = "conclusive"
	was, again, err = Replay(forged.JSON())
	if err != nil || was.Same(again) || again.Action != ActionNone {
		t.Fatalf("a record with evidence removed replays as it was written: %v %+v", err, again)
	}
	if _, _, err := Replay("not a record"); err == nil {
		t.Fatal("Replay took something that is not a record")
	}
}

func TestPolicyParsing(t *testing.T) {
	for s, want := range map[string]Mode{"off": ModeOff, "review": ModeReview, "enforce": ModeEnforce} {
		if got, ok := ParseMode(s); !ok || got != want || got.String() != s {
			t.Errorf("ParseMode(%q) = %v %v", s, got, ok)
		}
	}
	if _, ok := ParseMode("permanent"); ok {
		t.Error("a mode nobody defined was taken")
	}
	for _, bad := range []Policy{
		{Mode: ModeEnforce, MinTier: analyzer.TierSuspicious, Duration: time.Hour},
		{Mode: ModeEnforce, MinTier: analyzer.TierStrong, Duration: 0},
		{Mode: ModeEnforce, MinTier: analyzer.TierStrong, Duration: store.MaxAutomaticBan + time.Second},
		{Mode: Mode(7), MinTier: analyzer.TierStrong, Duration: time.Hour},
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v passed Validate", bad)
		}
	}
}
