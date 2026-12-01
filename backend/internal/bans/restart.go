package bans

import (
	"context"
	"time"

	"carthago/backend/internal/store"
)

type pendingBans interface {
	PendingBans(ctx context.Context, now time.Time) ([]store.Ban, error)
}

// Rearm arms the timers of the bans that were waiting to take effect when the last
// gateway process stopped, and returns how many. A pending ban refuses nobody yet, so its
// player can sign in after the restart; without the timer that session would go on past
// the moment the ban takes effect, until the player's next sign-in. The shadow pool does
// not need this: Sweep lands its bans.
func (s *Service) Rearm(ctx context.Context) (int, error) {
	src, ok := s.st.(pendingBans)
	if !ok {
		return 0, nil
	}
	now := s.Now()
	list, err := src.PendingBans(ctx, now)
	if err != nil {
		return 0, err
	}
	enq := s.jobEnqueuer()
	for i := range list {
		b := list[i]
		if enq != nil {
			if err := enq.EnqueueBanEnforce(ctx, &b); err != nil {
				return i, err
			}
			continue
		}
		s.later(b.EffectiveAt.Sub(now), func() { s.applyDue(b.TenantID, b.ID, b.PlayerHash, b.DeviceID) })
	}
	return len(list), nil
}
