// Package provenance writes down, with every piece of evidence, where it came from and
// how much it can carry: its tier, class and mechanism from the rules' table, who
// observed it, the trust level of the session it was observed in, what it is about (so
// the same observation is counted once) and when it stops counting.
package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

// NoSession is the trust level of evidence that was not observed in a session.
const NoSession = -1

// Stamp fills in the provenance of a row whose Rule, TenantID, SessionID and ObservedAt
// are set. tier is the tier of this piece of evidence and is never kept above what the
// rule's row in the table allows. about names what was observed in a way that is the same
// in every session (a module's name and file hash, a match): the row's fingerprint is
// made of the rule and it. within names the finding inside its session, for the store's
// de-duplication; empty for none.
func Stamp(e *store.Evidence, tier analyzer.Tier, observer string, trust int, about, within string) {
	info := analyzer.InfoOf(e.Rule)
	e.Tier = int(min(tier, info.Tier))
	e.Class, e.Mechanism = string(info.Class), info.Mechanism
	e.Observer, e.TrustLevel = observer, trust
	e.Fingerprint = digest(e.Rule, about)
	if within != "" {
		e.Dedup = digest(e.Rule, within)
	}
	e.ExpiresAt = e.ObservedAt.Add(info.Class.Lifetime())
}

// Trial turns a stamped row into a flag-only one (analyzer.ClassTrial): why says what
// keeps it from counting. The row keeps its rule, mechanism, fingerprint and what the
// rule found, and loses everything that acts on a row: it is advisory, of the trial
// class, of severity info (so it is in no count of flags and adds no risk) and not
// integrity evidence (so it can never kick). The severity the rule gave is written into
// the summary and into Raw, which is how a trial is compared with the rules that count.
func Trial(e *store.Evidence, why string) {
	was := analyzer.Severity(e.Severity)
	raw := map[string]any{}
	if e.Raw != "" {
		if err := json.Unmarshal([]byte(e.Raw), &raw); err != nil {
			raw = map[string]any{"raw": e.Raw}
		}
	}
	raw["trial"] = map[string]any{"why": why, "severity": was.String(), "integrity": e.Integrity}
	if b, err := json.Marshal(raw); err == nil {
		e.Raw = string(b)
	}
	e.Summary = fmt.Sprintf("Flag-only, counts for nothing (%s; would be %s): %s", why, was, e.Summary)
	e.Tier, e.Class = int(analyzer.TierAdvisory), string(analyzer.ClassTrial)
	e.Severity, e.Integrity = int(analyzer.SeverityInfo), false
	e.ExpiresAt = e.ObservedAt.Add(analyzer.ClassTrial.Lifetime())
}

// TrialOf reads back what Trial wrote: why the row is flag-only and the severity its rule
// gave it. ok is false for a row that is not flag-only.
func TrialOf(e *store.Evidence) (why, severity string, ok bool) {
	if e.Class != string(analyzer.ClassTrial) {
		return "", "", false
	}
	var raw struct {
		Trial struct {
			Why      string `json:"why"`
			Severity string `json:"severity"`
		} `json:"trial"`
	}
	_ = json.Unmarshal([]byte(e.Raw), &raw)
	return raw.Trial.Why, raw.Trial.Severity, true
}

func digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}
