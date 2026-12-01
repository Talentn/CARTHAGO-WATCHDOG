package hotstate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/valkey-io/valkey-go"

	"carthago/backend/internal/bans"
	"carthago/backend/internal/store"
)

const (
	capRetentionWindow = 2 * time.Hour
	capScanFallback    = 400
)

var capRecordLua = valkey.NewLuaScript(`
local score = tonumber(ARGV[1])
local member = ARGV[2]
local pruneBefore = tonumber(ARGV[3])
local ttlMS = tonumber(ARGV[4])

redis.call('ZADD', KEYS[1], score, member)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', pruneBefore)
redis.call('PEXPIRE', KEYS[1], ttlMS)
redis.call('SET', KEYS[2], '1', 'PX', ttlMS)
return 1
`)

// HourlyCapCounter backs per-studio trailing-hour automatic-ban and proposal caps in
// Valkey sorted sets across gateway nodes, seeding from PostgreSQL on cold start and
// falling back safely to PostgreSQL on Valkey errors.
type HourlyCapCounter struct {
	c  *Client
	st store.BanStore
}

var _ bans.HourlyCapCounter = (*HourlyCapCounter)(nil)

// HourlyCaps returns a Valkey-backed bans.HourlyCapCounter with st as the cold-start
// hydrator and fail-safe fallback.
func (c *Client) HourlyCaps(st store.BanStore) *HourlyCapCounter {
	return &HourlyCapCounter{c: c, st: st}
}

func (h *HourlyCapCounter) banKey(tenant string) string {
	return h.c.key("{cap}", "bans", hashKey(tenant))
}

func (h *HourlyCapCounter) banInitKey(tenant string) string {
	return h.c.key("{cap}", "bans_init", hashKey(tenant))
}

func (h *HourlyCapCounter) propKey(tenant string) string {
	return h.c.key("{cap}", "props", hashKey(tenant))
}

func (h *HourlyCapCounter) propInitKey(tenant string) string {
	return h.c.key("{cap}", "props_init", hashKey(tenant))
}

func (h *HourlyCapCounter) AutomaticBansSince(ctx context.Context, tenant string, since time.Time) (int, error) {
	key := h.banKey(tenant)
	initKey := h.banInitKey(tenant)
	if err := h.ensureBansSeeded(ctx, tenant, since, key, initKey); err != nil {
		return h.fallbackAutomaticBansSince(ctx, tenant, since)
	}
	pctx, cancel := h.c.withTimeout(ctx)
	defer cancel()
	n, err := h.c.vk.Do(pctx, h.c.vk.B().Zcount().Key(key).Min("("+strconv.FormatInt(since.UnixMilli(), 10)).Max("+inf").Build()).AsInt64()
	if err != nil {
		h.c.met.ops.With("cap", "error").Inc()
		h.c.met.errors.With("cap").Inc()
		h.c.log.Warn("valkey hourly ban cap read failed; falling back to store", "tenant", tenant, "err", err)
		return h.fallbackAutomaticBansSince(ctx, tenant, since)
	}
	h.c.met.ops.With("cap", "ok").Inc()
	return int(n), nil
}

func (h *HourlyCapCounter) RecordAutomaticBan(ctx context.Context, tenant string, at time.Time) {
	h.recordEvent(ctx, h.banKey(tenant), h.banInitKey(tenant), at)
}

func (h *HourlyCapCounter) ProposalsSince(ctx context.Context, tenant string, since time.Time) (int, error) {
	key := h.propKey(tenant)
	initKey := h.propInitKey(tenant)
	if err := h.ensureProposalsSeeded(ctx, tenant, since, key, initKey); err != nil {
		return h.fallbackProposalsSince(ctx, tenant, since)
	}
	pctx, cancel := h.c.withTimeout(ctx)
	defer cancel()
	n, err := h.c.vk.Do(pctx, h.c.vk.B().Zcount().Key(key).Min("("+strconv.FormatInt(since.UnixMilli(), 10)).Max("+inf").Build()).AsInt64()
	if err != nil {
		h.c.met.ops.With("cap", "error").Inc()
		h.c.met.errors.With("cap").Inc()
		h.c.log.Warn("valkey hourly proposal cap read failed; falling back to store", "tenant", tenant, "err", err)
		return h.fallbackProposalsSince(ctx, tenant, since)
	}
	h.c.met.ops.With("cap", "ok").Inc()
	return int(n), nil
}

func (h *HourlyCapCounter) RecordProposal(ctx context.Context, tenant string, at time.Time) {
	h.recordEvent(ctx, h.propKey(tenant), h.propInitKey(tenant), at)
}

func (h *HourlyCapCounter) recordEvent(ctx context.Context, key, initKey string, at time.Time) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	member := fmt.Sprintf("%d:%s", at.UnixMilli(), hex.EncodeToString(rnd[:]))
	pruneBefore := at.Add(-capRetentionWindow).UnixMilli()
	pctx, cancel := h.c.withTimeout(ctx)
	defer cancel()
	err := capRecordLua.Exec(pctx, h.c.vk,
		[]string{key, initKey},
		[]string{
			strconv.FormatInt(at.UnixMilli(), 10),
			member,
			strconv.FormatInt(pruneBefore, 10),
			strconv.FormatInt(capRetentionWindow.Milliseconds(), 10),
		},
	).Error()
	if err != nil {
		h.c.met.ops.With("cap", "error").Inc()
		h.c.met.errors.With("cap").Inc()
		h.c.log.Warn("valkey hourly cap record failed", "err", err)
		return
	}
	h.c.met.ops.With("cap", "ok").Inc()
}

func (h *HourlyCapCounter) ensureBansSeeded(ctx context.Context, tenant string, since time.Time, key, initKey string) error {
	pctx, cancel := h.c.withTimeout(ctx)
	defer cancel()
	err := h.c.vk.Do(pctx, h.c.vk.B().Set().Key(initKey).Value("1").Nx().Px(capRetentionWindow).Build()).Error()
	if valkey.IsValkeyNil(err) {
		return nil // already seeded
	}
	if err != nil {
		h.c.met.ops.With("cap", "error").Inc()
		h.c.met.errors.With("cap").Inc()
		return err
	}
	if h.st == nil {
		return nil
	}
	rows, err := h.st.ListBans(ctx, tenant, capScanFallback)
	if err != nil {
		return nil
	}
	var cmds []valkey.Completed
	for i := range rows {
		if rows[i].Automatic() && rows[i].BannedAt.After(since) {
			cmds = append(cmds, h.c.vk.B().Zadd().Key(key).ScoreMember().ScoreMember(float64(rows[i].BannedAt.UnixMilli()), fmt.Sprintf("pg:%d", rows[i].ID)).Build())
		}
	}
	if len(cmds) > 0 {
		cmds = append(cmds, h.c.vk.B().Pexpire().Key(key).Milliseconds(capRetentionWindow.Milliseconds()).Build())
		_ = h.c.vk.DoMulti(pctx, cmds...)
	}
	return nil
}

func (h *HourlyCapCounter) ensureProposalsSeeded(ctx context.Context, tenant string, since time.Time, key, initKey string) error {
	pctx, cancel := h.c.withTimeout(ctx)
	defer cancel()
	err := h.c.vk.Do(pctx, h.c.vk.B().Set().Key(initKey).Value("1").Nx().Px(capRetentionWindow).Build()).Error()
	if valkey.IsValkeyNil(err) {
		return nil
	}
	if err != nil {
		h.c.met.ops.With("cap", "error").Inc()
		h.c.met.errors.With("cap").Inc()
		return err
	}
	if h.st == nil {
		return nil
	}
	rows, err := h.st.ListBanProposals(ctx, tenant, "", capScanFallback)
	if err != nil {
		return nil
	}
	var cmds []valkey.Completed
	for i := range rows {
		if rows[i].CreatedAt.After(since) {
			cmds = append(cmds, h.c.vk.B().Zadd().Key(key).ScoreMember().ScoreMember(float64(rows[i].CreatedAt.UnixMilli()), fmt.Sprintf("pg:%d", rows[i].ID)).Build())
		}
	}
	if len(cmds) > 0 {
		cmds = append(cmds, h.c.vk.B().Pexpire().Key(key).Milliseconds(capRetentionWindow.Milliseconds()).Build())
		_ = h.c.vk.DoMulti(pctx, cmds...)
	}
	return nil
}

func (h *HourlyCapCounter) fallbackAutomaticBansSince(ctx context.Context, tenant string, since time.Time) (int, error) {
	if h.st == nil {
		return 0, errors.New("hotstate: valkey unavailable and no fallback store")
	}
	rows, err := h.st.ListBans(ctx, tenant, capScanFallback)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range rows {
		if rows[i].Automatic() && rows[i].BannedAt.After(since) {
			n++
		}
	}
	return n, nil
}

func (h *HourlyCapCounter) fallbackProposalsSince(ctx context.Context, tenant string, since time.Time) (int, error) {
	if h.st == nil {
		return 0, errors.New("hotstate: valkey unavailable and no fallback store")
	}
	rows, err := h.st.ListBanProposals(ctx, tenant, "", capScanFallback)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range rows {
		if rows[i].CreatedAt.After(since) {
			n++
		}
	}
	return n, nil
}

// StandingBanLookup is a Valkey read-through cache in front of PostgreSQL's BanStore.
// Player and device lookups are cached under independent keys so invalidating a device
// ban immediately invalidates any account connecting on that device without needing to
// know which accounts previously checked it. Any Valkey error falls back directly to st.
type StandingBanLookup struct {
	c  *Client
	st store.BanStore
}

var _ bans.StandingBanLookup = (*StandingBanLookup)(nil)

// StandingBans returns a Valkey read-through bans.StandingBanLookup backed by st.
func (c *Client) StandingBans(st store.BanStore) *StandingBanLookup {
	return &StandingBanLookup{c: c, st: st}
}

type banCacheEntry struct {
	Found bool       `json:"found"`
	Ban   *store.Ban `json:"ban,omitempty"`
}

func (l *StandingBanLookup) playerKey(tenant, playerHash string) string {
	return l.c.key("ban", "p", hashKey(tenant, playerHash))
}

func (l *StandingBanLookup) deviceKey(tenant, deviceID string) string {
	return l.c.key("ban", "d", hashKey(tenant, deviceID))
}

func (l *StandingBanLookup) StandingBan(ctx context.Context, tenant, playerHash, deviceID string, now time.Time) (*store.Ban, error) {
	type dim struct {
		key    string
		player string
		device string
	}
	var dims []dim
	if playerHash != "" {
		dims = append(dims, dim{key: l.playerKey(tenant, playerHash), player: playerHash})
	}
	if deviceID != "" {
		dims = append(dims, dim{key: l.deviceKey(tenant, deviceID), device: deviceID})
	}
	if len(dims) == 0 {
		return nil, store.ErrNotFound
	}

	keys := make([]string, len(dims))
	for i, d := range dims {
		keys[i] = d.key
	}

	pctx, cancel := l.c.withTimeout(ctx)
	vals, err := l.c.vk.Do(pctx, l.c.vk.B().Mget().Key(keys...).Build()).AsStrSlice()
	cancel()
	if err != nil {
		l.c.met.ops.With("ban_cache", "error").Inc()
		l.c.met.errors.With("ban_cache").Inc()
		l.c.met.banCache.With("fallback").Inc()
		l.c.log.Warn("valkey standing-ban lookup failed; falling back to store", "tenant", tenant, "err", err)
		return l.st.StandingBan(ctx, tenant, playerHash, deviceID, now)
	}

	var best *store.Ban
	pick := func(b *store.Ban) {
		if b == nil {
			return
		}
		if best == nil || b.EffectiveAt.Before(best.EffectiveAt) || (b.EffectiveAt.Equal(best.EffectiveAt) && b.ID < best.ID) {
			best = b
		}
	}

	for i, d := range dims {
		var raw string
		if i < len(vals) {
			raw = vals[i]
		}
		if raw != "" {
			var entry banCacheEntry
			if err := json.Unmarshal([]byte(raw), &entry); err == nil {
				if !entry.Found {
					l.c.met.ops.With("ban_cache", "hit").Inc()
					l.c.met.banCache.With("hit").Inc()
					continue
				}
				if entry.Ban != nil && !entry.Ban.Lifted() && !entry.Ban.Expired(now) {
					l.c.met.ops.With("ban_cache", "hit").Inc()
					l.c.met.banCache.With("hit").Inc()
					pick(entry.Ban)
					continue
				}
				// Cached ban has expired at `now`; remove stale entry and re-query store.
				dctx, dcancel := l.c.withTimeout(ctx)
				_ = l.c.vk.Do(dctx, l.c.vk.B().Del().Key(d.key).Build()).Error()
				dcancel()
			}
		}

		l.c.met.ops.With("ban_cache", "miss").Inc()
		l.c.met.banCache.With("miss").Inc()
		b, err := l.st.StandingBan(ctx, tenant, d.player, d.device, now)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		var entry banCacheEntry
		ttl := l.c.banCacheTTL
		if err == nil && b != nil {
			entry = banCacheEntry{Found: true, Ban: b}
			if b.Temporary() {
				rem := b.ExpiresAt.Sub(now)
				if rem <= 0 {
					ttl = 0
				} else if rem < ttl {
					ttl = rem
				}
			}
			pick(b)
		}
		if ttl > 0 {
			if ttl < time.Second {
				ttl = time.Second
			}
			if encoded, merr := json.Marshal(entry); merr == nil {
				wctx, wcancel := l.c.withTimeout(ctx)
				if werr := l.c.vk.Do(wctx, l.c.vk.B().Set().Key(d.key).Value(string(encoded)).Px(ttl).Build()).Error(); werr != nil {
					l.c.met.errors.With("ban_cache").Inc()
				}
				wcancel()
			}
		}
	}

	if best == nil {
		return nil, store.ErrNotFound
	}
	return best, nil
}

// Invalidate immediately removes cached player and device standing-ban entries from
// Valkey so all gateway nodes observe ban creation, confirmation, landing, and lift.
func (l *StandingBanLookup) Invalidate(ctx context.Context, tenant, playerHash, deviceID string) {
	var keys []string
	if playerHash != "" {
		keys = append(keys, l.playerKey(tenant, playerHash))
	}
	if deviceID != "" {
		keys = append(keys, l.deviceKey(tenant, deviceID))
	}
	if len(keys) == 0 {
		return
	}
	pctx, cancel := l.c.withTimeout(ctx)
	defer cancel()
	if err := l.c.vk.Do(pctx, l.c.vk.B().Del().Key(keys...).Build()).Error(); err != nil {
		l.c.met.ops.With("ban_cache", "error").Inc()
		l.c.met.errors.With("ban_cache").Inc()
		l.c.log.Warn("valkey standing-ban cache invalidation failed", "tenant", tenant, "err", err)
		return
	}
	l.c.met.ops.With("ban_cache", "ok").Inc()
	l.c.met.banCache.With("invalidate").Inc()
}
