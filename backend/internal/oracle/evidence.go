package oracle

import (
	"context"

	"carthago/backend/internal/store"
)

// EvidenceReader is the slice of the store LoadSessionEvidence needs.
type EvidenceReader interface {
	ListEvidence(ctx context.Context, tenant string, f store.EvidenceFilter) ([]store.Evidence, error)
}

// DefaultEvidenceLimit is the most evidence rows the Oracle reads for one session.
const DefaultEvidenceLimit = 500

// LoadSessionEvidence reads up to limit evidence rows for a session, preferring higher
// severity before recency so a flood of low-severity findings cannot crowd out earlier
// medium, high or critical ones.
//
// In the common case (fewer than limit findings on the session) this does one query. Only
// when the session hits the cap does it pull the higher severity tiers first and fill any
// remaining slots with the newest rows.
func LoadSessionEvidence(ctx context.Context, st EvidenceReader, tenant, sessionID string, limit int) ([]store.Evidence, error) {
	if limit <= 0 {
		limit = DefaultEvidenceLimit
	}
	recent, err := st.ListEvidence(ctx, tenant, store.EvidenceFilter{SessionID: sessionID, Limit: limit})
	if err != nil || len(recent) < limit {
		return recent, err
	}
	seen := make(map[int64]bool, limit)
	out := make([]store.Evidence, 0, limit)
	add := func(rows []store.Evidence) {
		for i := range rows {
			if len(out) >= limit {
				return
			}
			if !seen[rows[i].ID] {
				seen[rows[i].ID] = true
				out = append(out, rows[i])
			}
		}
	}
	for _, sev := range []int{4, 3, 2} {
		if len(out) >= limit {
			break
		}
		tier, err := st.ListEvidence(ctx, tenant, store.EvidenceFilter{SessionID: sessionID, MinSeverity: sev, Limit: limit})
		if err != nil {
			return nil, err
		}
		add(tier)
	}
	add(recent)
	return out, nil
}
