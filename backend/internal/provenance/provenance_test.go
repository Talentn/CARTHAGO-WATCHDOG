package provenance

import (
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

// A row is never stamped above what its rule's line in the table allows, whatever its
// writer asks for; its class and mechanism are the table's; and it ends when its class
// says. A rule the table does not know gets no class, so it can never count.
func TestStampFollowsTheTable(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_000).UTC()
	for _, rule := range append(analyzer.Rules(), "a_rule_nobody_listed") {
		info := analyzer.InfoOf(rule)
		e := store.Evidence{Rule: rule, ObservedAt: at}
		Stamp(&e, analyzer.TierConclusive, store.ObserverGameServer, NoSession, "about", "within")
		if e.Tier != int(info.Tier) || e.Tier > int(analyzer.TierStrong) || e.Class != string(info.Class) || e.Mechanism != info.Mechanism {
			t.Errorf("%s: stamped tier %d class %q mechanism %q, the table says %+v", rule, e.Tier, e.Class, e.Mechanism, info)
		}
		if e.Observer != store.ObserverGameServer || e.TrustLevel != NoSession || e.Fingerprint == "" || e.Dedup == "" || !e.ExpiresAt.Equal(at.Add(info.Class.Lifetime())) {
			t.Errorf("%s: %+v", rule, e)
		}
		low := store.Evidence{Rule: rule, ObservedAt: at}
		Stamp(&low, analyzer.TierAdvisory, store.ObserverClient, 2, "about", "")
		if low.Tier != int(analyzer.TierAdvisory) || low.Dedup != "" || low.Fingerprint != e.Fingerprint {
			t.Errorf("%s stamped low: %+v", rule, low)
		}
	}
	if e := (store.Evidence{Rule: "a_rule_nobody_listed", ObservedAt: at}); true {
		Stamp(&e, analyzer.TierStrong, store.ObserverClient, 3, "x", "y")
		if e.Tier >= int(analyzer.TierStrong) || analyzer.Class(e.Class).Enforceable() {
			t.Fatalf("an unlisted rule was stamped strong or enforceable: %+v", e)
		}
	}
	// The fingerprint is about the rule and the thing, not the session or the moment.
	a, b, c := store.Evidence{Rule: "foreign_module", SessionID: "s1", ObservedAt: at}, store.Evidence{Rule: "foreign_module", SessionID: "s2", ObservedAt: at.Add(time.Hour)},
		store.Evidence{Rule: "foreign_module", SessionID: "s1", ObservedAt: at}
	Stamp(&a, analyzer.TierStrong, store.ObserverClient, 1, "wall.dll|abc", "k")
	Stamp(&b, analyzer.TierStrong, store.ObserverClient, 1, "wall.dll|abc", "k")
	Stamp(&c, analyzer.TierStrong, store.ObserverClient, 1, "other.dll|def", "k")
	if a.Fingerprint != b.Fingerprint || a.Fingerprint == c.Fingerprint {
		t.Fatalf("fingerprints: %q %q %q", a.Fingerprint, b.Fingerprint, c.Fingerprint)
	}
}

// A flag-only row keeps what its rule found and loses everything that acts on a row.
func TestTrialRow(t *testing.T) {
	at := time.UnixMilli(1_800_000_000_000).UTC()
	for _, raw := range []string{"", `{"slot":3,"batch_seq":9}`, "not json"} {
		e := store.Evidence{Rule: "foreign_module", Severity: int(analyzer.SeverityHigh), Score: 0.9, Integrity: true, Summary: "an unsigned DLL", Raw: raw, ObservedAt: at}
		Stamp(&e, analyzer.TierStrong, store.ObserverClient, 2, "wall.dll|ab12", "k")
		fingerprint, mechanism := e.Fingerprint, e.Mechanism
		Trial(&e, "the rule is on trial")
		why, sev, ok := TrialOf(&e)
		if !ok || why != "the rule is on trial" || sev != "high" {
			t.Errorf("raw %q: read back %q %q %v", raw, why, sev, ok)
		}
		if e.Tier != int(analyzer.TierAdvisory) || e.Class != string(analyzer.ClassTrial) || e.Severity != 0 || e.Integrity || e.CountsTowardRisk() ||
			e.Fingerprint != fingerprint || e.Mechanism != mechanism || e.Score != 0.9 || !e.ExpiresAt.Equal(at.Add(30*24*time.Hour)) {
			t.Errorf("raw %q: %+v", raw, e)
		}
	}
	plain := store.Evidence{Rule: "foreign_module", ObservedAt: at}
	Stamp(&plain, analyzer.TierStrong, store.ObserverClient, 2, "x", "k")
	if _, _, ok := TrialOf(&plain); ok {
		t.Error("a row that counts reads as flag-only")
	}
}
