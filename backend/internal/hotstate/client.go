// Package hotstate implements shared multi-node gateway hot state on Valkey:
// single-use handshake player tickets, dashboard login rate limits, handshake
// concurrency/rate gates, cross-node kick Pub/Sub fan-out, per-studio hourly
// ban caps, and cached standing-ban lookups.
//
// Valkey instances backing Carthago MUST be configured with maxmemory-policy
// noeviction so spent handshake tickets cannot be evicted before expiry and
// replayed on another node. Open checks CONFIG GET maxmemory-policy at startup
// and refuses non-noeviction policies unless Config.AllowEviction is set.
package hotstate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"

	"carthago/backend/internal/metrics"
)

// ErrEvictionPolicy is returned by Open when Valkey reports a maxmemory-policy
// other than "noeviction" and Config.AllowEviction is false.
var ErrEvictionPolicy = errors.New("hotstate: valkey maxmemory-policy must be noeviction")

const (
	defaultKeyPrefix   = "carthago:"
	defaultOpTimeout   = 2 * time.Second
	defaultBanCacheTTL = 30 * time.Second
)

// Config configures a Valkey-backed hot-state Client.
type Config struct {
	// URL is the Valkey connection string (valkey://, valkeys://, redis://, rediss://, unix://).
	URL string
	// AllowEviction permits starting even when CONFIG GET maxmemory-policy is not
	// "noeviction". Keep false in production so spent handshake tickets cannot be
	// silently evicted before expiry and replayed.
	AllowEviction bool
	// KeyPrefix isolates all keys written by this deployment (default "carthago:").
	KeyPrefix string
	// NodeID identifies this gateway node for Pub/Sub loop prevention. Random if empty.
	NodeID string
	// BanCacheTTL bounds how long standing-ban lookup results stay cached in Valkey
	// (default 30s). Mutations still invalidate immediately.
	BanCacheTTL time.Duration
	// OpTimeout bounds single Valkey operations when callers pass a context without a
	// deadline (default 2s).
	OpTimeout time.Duration
	// Logger receives warnings and lifecycle logs. Discard logger if nil.
	Logger *slog.Logger
	// Metrics registers Prometheus counters for Valkey operations, errors, ban cache
	// hits/misses, and cross-node kicks. Nil uses a private registry.
	Metrics *metrics.Registry
	// Now overrides time.Now in tests.
	Now func() time.Time
}

type valkeyMetrics struct {
	ops         metrics.CounterVec
	errors      metrics.CounterVec
	banCache    metrics.CounterVec
	remoteKicks metrics.CounterVec
}

func newValkeyMetrics(r *metrics.Registry) valkeyMetrics {
	if r == nil {
		r = metrics.New()
	}
	return valkeyMetrics{
		ops:         r.Counter("carthago_valkey_ops_total", "Valkey hot-state operations by subsystem and outcome.", "op", "result"),
		errors:      r.Counter("carthago_valkey_errors_total", "Valkey hot-state operation errors by subsystem.", "op"),
		banCache:    r.Counter("carthago_valkey_ban_cache_total", "Standing-ban Valkey cache outcomes: hit, miss, invalidate, fallback.", "result"),
		remoteKicks: r.Counter("carthago_valkey_remote_kicks_total", "Cross-node Valkey Pub/Sub kick events: published, received, ignored_self, error.", "direction"),
	}
}

// Client owns a Valkey connection pool and implements the gateway's shared hot-state seams.
type Client struct {
	vk          valkey.Client
	prefix      string
	nodeID      string
	policy      string
	banCacheTTL time.Duration
	opTimeout   time.Duration
	log         *slog.Logger
	met         valkeyMetrics
	nowFn       func() time.Time

	closeOnce sync.Once
}

// Open connects to Valkey, verifies reachability with PING, and checks
// maxmemory-policy=noeviction. Call Close during shutdown.
func Open(ctx context.Context, cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("hotstate: valkey URL is required")
	}
	opt, err := valkey.ParseURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("hotstate: parse valkey url: %w", err)
	}
	opt.DisableCache = true
	if opt.ClientName == "" {
		opt.ClientName = "carthago-gateway"
	}

	prefix := cfg.KeyPrefix
	if prefix == "" {
		prefix = defaultKeyPrefix
	}
	nodeID := cfg.NodeID
	if nodeID == "" {
		var rnd [16]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, fmt.Errorf("hotstate: generate node id: %w", err)
		}
		nodeID = hex.EncodeToString(rnd[:])
	}
	opTimeout := cfg.OpTimeout
	if opTimeout <= 0 {
		opTimeout = defaultOpTimeout
	}
	banCacheTTL := cfg.BanCacheTTL
	if banCacheTTL <= 0 {
		banCacheTTL = defaultBanCacheTTL
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	vk, err := valkey.NewClient(opt)
	if err != nil {
		return nil, fmt.Errorf("hotstate: connect valkey %s: %w", RedactURL(cfg.URL), err)
	}
	c := &Client{
		vk:          vk,
		prefix:      prefix,
		nodeID:      nodeID,
		banCacheTTL: banCacheTTL,
		opTimeout:   opTimeout,
		log:         log,
		met:         newValkeyMetrics(cfg.Metrics),
		nowFn:       nowFn,
	}
	if err := c.Ping(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("hotstate: ping valkey %s: %w", RedactURL(cfg.URL), err)
	}
	policy, err := c.checkNoEviction(ctx, cfg.AllowEviction, RedactURL(cfg.URL))
	if err != nil {
		c.Close()
		return nil, err
	}
	c.policy = policy
	return c, nil
}

// Close closes the underlying Valkey client cleanly. Safe to call multiple times.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.vk.Close()
	})
}

// NodeID returns the unique node identifier attached to outbound Pub/Sub kick events.
func (c *Client) NodeID() string { return c.nodeID }

// Policy returns the observed Valkey maxmemory-policy ("noeviction", another policy if
// AllowEviction was enabled, or "unknown" when CONFIG is disabled on a managed instance).
func (c *Client) Policy() string { return c.policy }

// Ping verifies Valkey connectivity. Used at startup and by /readyz.
func (c *Client) Ping(ctx context.Context) error {
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()
	err := c.vk.Do(pctx, c.vk.B().Ping().Build()).Error()
	if err != nil {
		c.met.ops.With("ping", "error").Inc()
		c.met.errors.With("ping").Inc()
		return err
	}
	c.met.ops.With("ping", "ok").Inc()
	return nil
}

func (c *Client) checkNoEviction(ctx context.Context, allowEviction bool, redactedURL string) (string, error) {
	pctx, cancel := c.withTimeout(ctx)
	defer cancel()
	res := c.vk.Do(pctx, c.vk.B().ConfigGet().Parameter("maxmemory-policy").Build())
	m, err := res.AsStrMap()
	if err != nil {
		if isConfigUnavailableErr(err) {
			c.log.Warn("valkey CONFIG GET maxmemory-policy is disabled or not permitted on this server; operators must verify maxmemory-policy=noeviction in the managed Valkey configuration so spent handshake tickets cannot be evicted before expiry",
				"url", redactedURL, "err", err)
			return "unknown", nil
		}
		return "", fmt.Errorf("hotstate: check maxmemory-policy on %s: %w", redactedURL, err)
	}
	policy := strings.ToLower(strings.TrimSpace(m["maxmemory-policy"]))
	if policy == "" {
		c.log.Warn("valkey CONFIG GET maxmemory-policy returned no value; verify maxmemory-policy=noeviction manually", "url", redactedURL)
		return "unknown", nil
	}
	if policy != "noeviction" {
		if !allowEviction {
			return policy, fmt.Errorf("%w: got %q on %s (spent handshake tickets could be evicted before expiry and replayed; set maxmemory-policy noeviction or pass -valkey-allow-eviction to override)", ErrEvictionPolicy, policy, redactedURL)
		}
		c.log.Warn("valkey maxmemory-policy is not noeviction; allowing startup because -valkey-allow-eviction is set, but spent handshake tickets may be evicted before expiry",
			"url", redactedURL, "maxmemory_policy", policy)
		return policy, nil
	}
	c.log.Info("valkey hot state connected", "url", redactedURL, "maxmemory_policy", policy, "node_id", c.nodeID)
	return policy, nil
}

func isConfigUnavailableErr(err error) bool {
	if err == nil {
		return false
	}
	ve, ok := valkey.IsValkeyErr(err)
	if !ok {
		return false
	}
	msg := strings.ToLower(ve.Error())
	return strings.Contains(msg, "noperm") ||
		strings.Contains(msg, "unknown command") ||
		strings.Contains(msg, "unknown subcommand") ||
		strings.Contains(msg, "not allowed") ||
		strings.Contains(msg, "disabled") ||
		strings.Contains(msg, "restricted")
}

func (c *Client) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.opTimeout)
}

func (c *Client) now() time.Time { return c.nowFn() }

func (c *Client) key(parts ...string) string {
	return c.prefix + strings.Join(parts, ":")
}

// hashKey produces a fixed-length SHA-256 hex digest over length/null-separated inputs so
// arbitrary tenant ids, nonces, or player hashes cannot collide or inject key delimiters.
func hashKey(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}
