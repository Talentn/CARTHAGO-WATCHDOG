package hotstate

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"

	"carthago/backend/internal/gateway"
)

var _ gateway.KickDispatcher = (*Client)(nil)

type kickEnvelope struct {
	OriginNode string `json:"origin"`
	SessionID  string `json:"session_id,omitempty"`
	TenantID   string `json:"tenant_id,omitempty"`
	PlayerHash string `json:"player_hash,omitempty"`
	DeviceID   string `json:"device_id,omitempty"`
	Reason     string `json:"reason"`
}

func (c *Client) kickChannel() string { return c.key("kicks") }

// DispatchSessionKick publishes a single-session kick event to peer gateway nodes.
func (c *Client) DispatchSessionKick(ctx context.Context, sessionID, reason string) error {
	return c.publishKick(ctx, kickEnvelope{
		OriginNode: c.nodeID,
		SessionID:  sessionID,
		Reason:     reason,
	})
}

// DispatchPlayerKick publishes an account/device kick event to peer gateway nodes.
func (c *Client) DispatchPlayerKick(ctx context.Context, tenant, playerHash, deviceID, reason string) error {
	return c.publishKick(ctx, kickEnvelope{
		OriginNode: c.nodeID,
		TenantID:   tenant,
		PlayerHash: playerHash,
		DeviceID:   deviceID,
		Reason:     reason,
	})
}

func (c *Client) publishKick(ctx context.Context, env kickEnvelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()
	err = c.vk.Do(pctx, c.vk.B().Publish().Channel(c.kickChannel()).Message(string(raw)).Build()).Error()
	if err != nil {
		c.met.ops.With("kick", "error").Inc()
		c.met.errors.With("kick").Inc()
		c.met.remoteKicks.With("error").Inc()
		return err
	}
	c.met.ops.With("kick", "ok").Inc()
	c.met.remoteKicks.With("published").Inc()
	return nil
}

// Subscribe listens for cross-node kick events over Valkey Pub/Sub until ctx is cancelled
// or the client is closed. Events published by this node (matching NodeID) are ignored to
// prevent kick broadcast loops. Disconnections are retried with exponential backoff.
func (c *Client) Subscribe(ctx context.Context, fn func(gateway.KickEvent)) error {
	return c.SubscribeWithReady(ctx, nil, fn)
}

// SubscribeWithReady behaves like Subscribe and calls onReady (if non-nil) once Valkey
// confirms the initial channel subscription.
func (c *Client) SubscribeWithReady(ctx context.Context, onReady func(), fn func(gateway.KickEvent)) error {
	channel := c.kickChannel()
	backoff := 100 * time.Millisecond
	const maxBackoff = 5 * time.Second
	var readyOnce sync.Once

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		connected, err := c.subscribeOnce(ctx, channel, func() {
			backoff = 100 * time.Millisecond
			if onReady != nil {
				readyOnce.Do(onReady)
			}
		}, fn)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, valkey.ErrClosing) {
			return err
		}
		c.met.ops.With("kick", "error").Inc()
		c.met.errors.With("kick").Inc()
		c.met.remoteKicks.With("error").Inc()
		c.log.Warn("valkey kick subscriber disconnected; reconnecting", "channel", channel, "connected_before", connected, "backoff", backoff.String(), "err", err)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (c *Client) subscribeOnce(ctx context.Context, channel string, onSub func(), fn func(gateway.KickEvent)) (connected bool, err error) {
	dc, cancel := c.vk.Dedicate()
	defer cancel()

	var connectedMu sync.Mutex
	setConnected := func() {
		connectedMu.Lock()
		connected = true
		connectedMu.Unlock()
	}
	getConnected := func() bool {
		connectedMu.Lock()
		defer connectedMu.Unlock()
		return connected
	}

	waitCh := dc.SetPubSubHooks(valkey.PubSubHooks{
		OnSubscription: func(s valkey.PubSubSubscription) {
			if s.Kind == "subscribe" && s.Channel == channel {
				setConnected()
				if onSub != nil {
					onSub()
				}
			}
		},
		OnMessage: func(m valkey.PubSubMessage) {
			var env kickEnvelope
			if err := json.Unmarshal([]byte(m.Message), &env); err != nil {
				c.met.remoteKicks.With("error").Inc()
				c.log.Warn("valkey kick event malformed", "err", err)
				return
			}
			if env.OriginNode == c.nodeID {
				c.met.remoteKicks.With("ignored_self").Inc()
				return
			}
			c.met.remoteKicks.With("received").Inc()
			if fn != nil {
				fn(gateway.KickEvent{
					SessionID:  env.SessionID,
					TenantID:   env.TenantID,
					PlayerHash: env.PlayerHash,
					DeviceID:   env.DeviceID,
					Reason:     env.Reason,
				})
			}
		},
	})

	subCtx, subCancel := c.withTimeout(ctx)
	subErr := dc.Do(subCtx, dc.B().Subscribe().Channel(channel).Build()).Error()
	subCancel()
	if subErr != nil {
		dc.SetPubSubHooks(valkey.PubSubHooks{})
		<-waitCh
		return getConnected(), subErr
	}

	select {
	case <-ctx.Done():
		// Cleanly tear down the dedicated Pub/Sub connection and drain waitCh so no
		// callback runs after Subscribe returns and no goroutine leaks.
		unsubCtx, unsubCancel := context.WithTimeout(context.Background(), time.Second)
		_ = dc.Do(unsubCtx, dc.B().Unsubscribe().Channel(channel).Build()).Error()
		unsubCancel()
		dc.SetPubSubHooks(valkey.PubSubHooks{})
		<-waitCh
		return getConnected(), ctx.Err()
	case err = <-waitCh:
		return getConnected(), err
	}
}
