// Package provenance writes down, with every piece of evidence, where it came from and
// how much it can carry: its tier, class and mechanism from the rules' table, who
// observed it, the trust level of the session it was observed in, what it is about (so
// the same observation is counted once) and when it stops counting.
package provenance

import (
	"crypto/sha256"
	"encoding/hex"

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

func digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}
