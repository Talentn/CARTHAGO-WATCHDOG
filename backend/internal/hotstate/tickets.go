package hotstate

import (
	"context"
	"time"

	"github.com/valkey-io/valkey-go"

	"carthago/backend/internal/store"
)

var _ store.TicketStore = (*Client)(nil)

// SpendTicket atomically marks a studio-vouched handshake ticket nonce as spent using
// SET <key> 1 NX PX <ttl>. Returns (true, nil) if the ticket was unused, (false, nil)
// if it was already redeemed on this or any peer gateway node, or an error on Valkey
// failure (failing closed so a ticket cannot be replayed during an outage).
func (c *Client) SpendTicket(ctx context.Context, tenant, nonce string, expires, now time.Time) (bool, error) {
	ttl := expires.Sub(now)
	if ttl < time.Second {
		ttl = time.Second
	}
	key := c.key("ticket", hashKey(tenant, nonce))
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()

	err := c.vk.Do(pctx, c.vk.B().Set().Key(key).Value("1").Nx().Px(ttl).Build()).Error()
	if err == nil {
		c.met.ops.With("ticket", "ok").Inc()
		return true, nil
	}
	if valkey.IsValkeyNil(err) {
		c.met.ops.With("ticket", "denied").Inc()
		return false, nil
	}
	c.met.ops.With("ticket", "error").Inc()
	c.met.errors.With("ticket").Inc()
	return false, err
}
