package hotstate

import (
	"context"
	"encoding/json"
	"time"

	"github.com/valkey-io/valkey-go"

	"carthago/backend/internal/store"
)

var _ store.LoginLimitStore = (*Client)(nil)

type loginLimitDoc struct {
	Kind      string `json:"kind"`
	Key       string `json:"key"`
	N         int    `json:"n"`
	Locks     int    `json:"locks"`
	FirstNS   int64  `json:"first_ns,omitempty"`
	LastNS    int64  `json:"last_ns,omitempty"`
	UntilNS   int64  `json:"until_ns,omitempty"`
	ExpiresNS int64  `json:"expires_ns"`
}

func encodeLoginLimit(l store.LoginLimit) ([]byte, error) {
	doc := loginLimitDoc{
		Kind:      l.Kind,
		Key:       l.Key,
		N:         l.N,
		Locks:     l.Locks,
		ExpiresNS: l.Expires.UnixNano(),
	}
	if !l.First.IsZero() {
		doc.FirstNS = l.First.UnixNano()
	}
	if !l.Last.IsZero() {
		doc.LastNS = l.Last.UnixNano()
	}
	if !l.Until.IsZero() {
		doc.UntilNS = l.Until.UnixNano()
	}
	return json.Marshal(doc)
}

func decodeLoginLimit(raw []byte) (store.LoginLimit, error) {
	var doc loginLimitDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return store.LoginLimit{}, err
	}
	l := store.LoginLimit{
		Kind:    doc.Kind,
		Key:     doc.Key,
		N:       doc.N,
		Locks:   doc.Locks,
		Expires: time.Unix(0, doc.ExpiresNS).UTC(),
	}
	if doc.FirstNS != 0 {
		l.First = time.Unix(0, doc.FirstNS).UTC()
	}
	if doc.LastNS != 0 {
		l.Last = time.Unix(0, doc.LastNS).UTC()
	}
	if doc.UntilNS != 0 {
		l.Until = time.Unix(0, doc.UntilNS).UTC()
	}
	return l, nil
}

func (c *Client) loginLimitKey(kind, key string) string {
	return c.key("login_limit", hashKey(kind, key))
}

// PutLoginLimit stores or replaces a dashboard sign-in rate limit entry in Valkey with a
// TTL derived from l.Expires so expired entries are removed automatically across nodes.
func (c *Client) PutLoginLimit(ctx context.Context, l store.LoginLimit) error {
	now := c.now()
	ttl := l.Expires.Sub(now)
	if !l.Expires.IsZero() && ttl <= 0 {
		return c.DeleteLoginLimit(ctx, l.Kind, l.Key)
	}
	if ttl < time.Second {
		ttl = time.Second
	}
	raw, err := encodeLoginLimit(l)
	if err != nil {
		return err
	}
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()
	err = c.vk.Do(pctx, c.vk.B().Set().Key(c.loginLimitKey(l.Kind, l.Key)).Value(string(raw)).Px(ttl).Build()).Error()
	if err != nil {
		c.met.ops.With("login_limit", "error").Inc()
		c.met.errors.With("login_limit").Inc()
		return err
	}
	c.met.ops.With("login_limit", "ok").Inc()
	return nil
}

// DeleteLoginLimit removes a single dashboard sign-in rate limit entry from Valkey.
func (c *Client) DeleteLoginLimit(ctx context.Context, kind, key string) error {
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()
	err := c.vk.Do(pctx, c.vk.B().Del().Key(c.loginLimitKey(kind, key)).Build()).Error()
	if err != nil {
		c.met.ops.With("login_limit", "error").Inc()
		c.met.errors.With("login_limit").Inc()
		return err
	}
	c.met.ops.With("login_limit", "ok").Inc()
	return nil
}

// GetLoginLimit fetches one sign-in rate limit entry directly from Valkey so sibling
// dashboard nodes observe lockouts and known-address records in real time.
func (c *Client) GetLoginLimit(ctx context.Context, kind, key string, now time.Time) (store.LoginLimit, bool, error) {
	k := c.loginLimitKey(kind, key)
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()
	raw, err := c.vk.Do(pctx, c.vk.B().Get().Key(k).Build()).AsBytes()
	if valkey.IsValkeyNil(err) {
		c.met.ops.With("login_limit", "miss").Inc()
		return store.LoginLimit{}, false, nil
	}
	if err != nil {
		c.met.ops.With("login_limit", "error").Inc()
		c.met.errors.With("login_limit").Inc()
		return store.LoginLimit{}, false, err
	}
	l, err := decodeLoginLimit(raw)
	if err != nil {
		c.met.ops.With("login_limit", "error").Inc()
		c.met.errors.With("login_limit").Inc()
		return store.LoginLimit{}, false, err
	}
	if !l.Expires.After(now) {
		_ = c.DeleteLoginLimit(ctx, kind, key)
		c.met.ops.With("login_limit", "miss").Inc()
		return store.LoginLimit{}, false, nil
	}
	c.met.ops.With("login_limit", "hit").Inc()
	return l, true, nil
}

// LoginLimits returns all non-expired sign-in limit entries stored under this client's
// prefix, pruning any entries whose Expires timestamp has passed at now.
func (c *Client) LoginLimits(ctx context.Context, now time.Time) ([]store.LoginLimit, error) {
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()

	pattern := c.key("login_limit", "*")
	var keys []string
	var cursor uint64
	for {
		se, err := c.vk.Do(pctx, c.vk.B().Scan().Cursor(cursor).Match(pattern).Count(500).Build()).AsScanEntry()
		if err != nil {
			c.met.ops.With("login_limit", "error").Inc()
			c.met.errors.With("login_limit").Inc()
			return nil, err
		}
		keys = append(keys, se.Elements...)
		cursor = se.Cursor
		if cursor == 0 {
			break
		}
	}
	if len(keys) == 0 {
		c.met.ops.With("login_limit", "ok").Inc()
		return nil, nil
	}
	vals, err := c.vk.Do(pctx, c.vk.B().Mget().Key(keys...).Build()).AsStrSlice()
	if err != nil {
		c.met.ops.With("login_limit", "error").Inc()
		c.met.errors.With("login_limit").Inc()
		return nil, err
	}
	var out []store.LoginLimit
	var expired []string
	for i, raw := range vals {
		if raw == "" {
			continue
		}
		l, err := decodeLoginLimit([]byte(raw))
		if err != nil {
			expired = append(expired, keys[i])
			continue
		}
		if !l.Expires.After(now) {
			expired = append(expired, keys[i])
			continue
		}
		out = append(out, l)
	}
	if len(expired) > 0 {
		_ = c.vk.Do(pctx, c.vk.B().Del().Key(expired...).Build()).Error()
	}
	c.met.ops.With("login_limit", "ok").Inc()
	return out, nil
}
