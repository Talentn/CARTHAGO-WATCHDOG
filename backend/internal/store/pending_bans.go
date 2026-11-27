package store

import (
	"context"
	"sort"
	"time"
)

// PendingBans returns the bans of every tenant that stand and take effect after now,
// soonest first, the shadow pool's aside (ListShadowBans has those). A gateway reads
// them at its start: the timers that would have ended the players' sessions when the
// bans take effect went with the process that made them.
func (s *SQLite) PendingBans(ctx context.Context, now time.Time) ([]Ban, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id, `+banCols+` FROM bans
		WHERE NOT shadow AND lifted_ms = 0 AND effective_ms > ?1 AND (expires_ms = 0 OR expires_ms > ?1) ORDER BY effective_ms, id`, ms(now)) // #nosec G202 -- banCols is a constant of this package; the value is bound
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		b, err := scanBan("", rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, rows.Err()
}

func (m *Memory) PendingBans(_ context.Context, now time.Time) ([]Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Ban
	for _, b := range m.bn().bans {
		if !b.Shadow && b.Pending(now) {
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EffectiveAt.Before(out[j].EffectiveAt) })
	return out, nil
}
