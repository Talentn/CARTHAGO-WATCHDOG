package hotstate

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valkey-io/valkey-go"

	"carthago/backend/internal/gateway"
)

const (
	defaultMaxHandshakes      = 1024
	defaultMaxHandshakesPerIP = 32
	defaultHandshakeLeaseTTL  = 90 * time.Second
)

// HandshakeConfig configures the shared Valkey-backed handshake rate and concurrency gate.
type HandshakeConfig struct {
	// Max bounds cluster-wide concurrent handshakes in progress (default 1024).
	Max int
	// MaxPerIP bounds cluster-wide concurrent handshakes per IP/64 (default 32).
	MaxPerIP int
	// LeaseTTL automatically reclaims a handshake slot if a gateway node crashes before
	// calling Release (default 90s, above the 60s Prove timeout).
	LeaseTTL time.Duration
	// StudioBurst and StudioPerSecond bound handshake starts per studio across nodes.
	// Zero uses generous defaults (max(2*Max, 2048) burst, max(Max, 1024)/s) so normal
	// traffic and load tests pass while runaway floods are still bounded.
	StudioBurst     float64
	StudioPerSecond float64
}

var (
	handshakeAcquireLua = valkey.NewLuaScript(`
local now = tonumber(ARGV[1])
local exp = tonumber(ARGV[2])
local member = ARGV[3]
local maxTotal = tonumber(ARGV[4])
local maxIP = tonumber(ARGV[5])
local burst = tonumber(ARGV[6])
local rate = tonumber(ARGV[7])
local leaseTTL = tonumber(ARGV[8])
local rateTTL = tonumber(ARGV[9])

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)

if redis.call('ZCARD', KEYS[1]) >= maxTotal then
  return 0
end
if redis.call('ZCARD', KEYS[2]) >= maxIP then
  return 0
end

local tokens = tonumber(redis.call('HGET', KEYS[3], 'tokens'))
local last = tonumber(redis.call('HGET', KEYS[3], 'last'))
if tokens == nil or last == nil then
  tokens = burst
  last = now
else
  local dt = (now - last) / 1000.0
  if dt > 0 then
    tokens = math.min(burst, tokens + dt * rate)
  end
end

if tokens < 1.0 then
  redis.call('HSET', KEYS[3], 'tokens', tostring(tokens), 'last', tostring(now))
  redis.call('PEXPIRE', KEYS[3], rateTTL)
  return 0
end

tokens = tokens - 1.0
redis.call('HSET', KEYS[3], 'tokens', tostring(tokens), 'last', tostring(now))
redis.call('PEXPIRE', KEYS[3], rateTTL)

redis.call('ZADD', KEYS[1], exp, member)
redis.call('PEXPIRE', KEYS[1], leaseTTL + 60000)
redis.call('ZADD', KEYS[2], exp, member)
redis.call('PEXPIRE', KEYS[2], leaseTTL + 60000)
return 1
`)

	tokenBucketLua = valkey.NewLuaScript(`
local now = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local rate = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])

local tokens = tonumber(redis.call('HGET', KEYS[1], 'tokens'))
local last = tonumber(redis.call('HGET', KEYS[1], 'last'))
if tokens == nil or last == nil then
  tokens = burst
  last = now
else
  local dt = (now - last) / 1000.0
  if dt > 0 then
    tokens = math.min(burst, tokens + dt * rate)
  end
end

if tokens < 1.0 then
  redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'last', tostring(now))
  redis.call('PEXPIRE', KEYS[1], ttl)
  return 0
end

tokens = tokens - 1.0
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'last', tostring(now))
redis.call('PEXPIRE', KEYS[1], ttl)
return 1
`)
)

// HandshakeLimiter enforces shared cluster-wide handshake concurrency and per-IP /
// per-studio start-rate limits in Valkey with automatic lease expiry and a local
// fail-safe limiter fallback if Valkey is briefly unreachable.
type HandshakeLimiter struct {
	c               *Client
	max             int
	maxPerIP        int
	burst           float64
	perSecond       float64
	leaseTTL        time.Duration
	rateTTL         time.Duration
	studioBurst     float64
	studioPerSecond float64
	studioTTL       time.Duration

	seq        atomic.Uint64
	inProgress atomic.Int64

	mu       sync.Mutex
	leases   map[string][]string // ip -> stack of lease members ("" means local fallback)
	fallback *localGate
}

var _ gateway.HandshakeLimiter = (*HandshakeLimiter)(nil)

// HandshakeLimiter returns a shared Valkey-backed gateway.HandshakeLimiter.
func (c *Client) HandshakeLimiter(cfg HandshakeConfig) *HandshakeLimiter {
	if cfg.Max <= 0 {
		cfg.Max = defaultMaxHandshakes
	}
	if cfg.MaxPerIP <= 0 {
		cfg.MaxPerIP = defaultMaxHandshakesPerIP
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = defaultHandshakeLeaseTTL
	}
	burst := float64(2 * cfg.MaxPerIP)
	perSec := float64(cfg.MaxPerIP) / 16.0
	if perSec <= 0 {
		perSec = 1
	}
	rateTTL := time.Duration((burst/perSec)*float64(time.Second)) + time.Minute

	studioBurst := cfg.StudioBurst
	studioPerSec := cfg.StudioPerSecond
	if studioBurst <= 0 {
		studioBurst = float64(max(2*cfg.Max, 2048))
	}
	if studioPerSec <= 0 {
		studioPerSec = float64(max(cfg.Max, 1024))
	}
	studioTTL := time.Duration((studioBurst/studioPerSec)*float64(time.Second)) + time.Minute

	return &HandshakeLimiter{
		c:               c,
		max:             cfg.Max,
		maxPerIP:        cfg.MaxPerIP,
		burst:           burst,
		perSecond:       perSec,
		leaseTTL:        cfg.LeaseTTL,
		rateTTL:         rateTTL,
		studioBurst:     studioBurst,
		studioPerSecond: studioPerSec,
		studioTTL:       studioTTL,
		leases:          map[string][]string{},
		fallback:        newLocalGate(cfg.Max, cfg.MaxPerIP, burst, perSec, c.nowFn),
	}
}

func (h *HandshakeLimiter) globalKey() string { return h.c.key("{hs}", "global") }
func (h *HandshakeLimiter) ipKey(ip string) string {
	return h.c.key("{hs}", "ip", hashKey(ip))
}
func (h *HandshakeLimiter) rateKey(ip string) string {
	return h.c.key("{hs}", "rate", hashKey(ip))
}
func (h *HandshakeLimiter) studioKey(tenant string) string {
	return h.c.key("{hs}", "studio", hashKey(tenant))
}

// Acquire checks global concurrency, per-IP concurrency, and the per-IP start-rate token
// bucket atomically in Valkey. On Valkey error it degrades to an in-process rate limiter.
func (h *HandshakeLimiter) Acquire(ip string) bool {
	now := h.c.now()
	nowMS := now.UnixMilli()
	expMS := now.Add(h.leaseTTL).UnixMilli()
	member := fmt.Sprintf("%s:%d", h.c.nodeID, h.seq.Add(1))

	ctx, cancel := h.c.withTimeout(context.Background())
	defer cancel()

	n, err := handshakeAcquireLua.Exec(ctx, h.c.vk,
		[]string{h.globalKey(), h.ipKey(ip), h.rateKey(ip)},
		[]string{
			strconv.FormatInt(nowMS, 10),
			strconv.FormatInt(expMS, 10),
			member,
			strconv.Itoa(h.max),
			strconv.Itoa(h.maxPerIP),
			strconv.FormatFloat(h.burst, 'f', 6, 64),
			strconv.FormatFloat(h.perSecond, 'f', 6, 64),
			strconv.FormatInt(h.leaseTTL.Milliseconds(), 10),
			strconv.FormatInt(h.rateTTL.Milliseconds(), 10),
		},
	).AsInt64()
	if err != nil {
		h.c.met.ops.With("handshake", "error").Inc()
		h.c.met.errors.With("handshake").Inc()
		h.c.log.Warn("valkey handshake acquire failed; using local fallback limiter", "err", err)
		if !h.fallback.acquire(ip) {
			return false
		}
		h.mu.Lock()
		h.leases[ip] = append(h.leases[ip], "")
		h.mu.Unlock()
		h.inProgress.Add(1)
		return true
	}
	if n != 1 {
		h.c.met.ops.With("handshake", "denied").Inc()
		return false
	}
	h.c.met.ops.With("handshake", "ok").Inc()
	h.mu.Lock()
	h.leases[ip] = append(h.leases[ip], member)
	h.mu.Unlock()
	h.inProgress.Add(1)
	return true
}

// Release frees one handshake lease previously acquired for ip.
func (h *HandshakeLimiter) Release(ip string) {
	h.mu.Lock()
	stack := h.leases[ip]
	if len(stack) == 0 {
		h.mu.Unlock()
		return
	}
	member := stack[len(stack)-1]
	stack = stack[:len(stack)-1]
	if len(stack) == 0 {
		delete(h.leases, ip)
	} else {
		h.leases[ip] = stack
	}
	h.mu.Unlock()

	if h.inProgress.Add(-1) < 0 {
		h.inProgress.Store(0)
	}
	if member == "" {
		h.fallback.release(ip)
		return
	}

	ctx, cancel := h.c.withTimeout(context.Background())
	defer cancel()
	results := h.c.vk.DoMulti(ctx,
		h.c.vk.B().Zrem().Key(h.globalKey()).Member(member).Build(),
		h.c.vk.B().Zrem().Key(h.ipKey(ip)).Member(member).Build(),
	)
	for _, r := range results {
		if err := r.Error(); err != nil {
			h.c.met.ops.With("handshake", "error").Inc()
			h.c.met.errors.With("handshake").Inc()
			return
		}
	}
	h.c.met.ops.With("handshake", "ok").Inc()
}

// InProgress returns the cluster-wide number of active handshake leases, falling back to
// this node's local in-progress count if Valkey cannot be queried within 200ms.
func (h *HandshakeLimiter) InProgress() int {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	nowMS := strconv.FormatInt(h.c.now().UnixMilli(), 10)
	n, err := h.c.vk.Do(ctx, h.c.vk.B().Zcount().Key(h.globalKey()).Min("("+nowMS).Max("+inf").Build()).AsInt64()
	if err != nil {
		return int(h.inProgress.Load())
	}
	return int(n)
}

// AllowStudio enforces a shared per-studio handshake start-rate token bucket in Valkey.
// On Valkey error it fails open to avoid taking down handshakes during a transient blip,
// because the per-IP limiter has already bounded connection volume.
func (h *HandshakeLimiter) AllowStudio(ctx context.Context, tenant string) bool {
	if tenant == "" {
		return true
	}
	pctx, cancel := h.c.withTimeout(ctx)
	defer cancel()
	n, err := tokenBucketLua.Exec(pctx, h.c.vk,
		[]string{h.studioKey(tenant)},
		[]string{
			strconv.FormatInt(h.c.now().UnixMilli(), 10),
			strconv.FormatFloat(h.studioBurst, 'f', 6, 64),
			strconv.FormatFloat(h.studioPerSecond, 'f', 6, 64),
			strconv.FormatInt(h.studioTTL.Milliseconds(), 10),
		},
	).AsInt64()
	if err != nil {
		h.c.met.ops.With("handshake", "error").Inc()
		h.c.met.errors.With("handshake").Inc()
		h.c.log.Warn("valkey studio handshake rate check failed", "tenant", tenant, "err", err)
		return true
	}
	if n != 1 {
		h.c.met.ops.With("handshake", "denied").Inc()
		return false
	}
	h.c.met.ops.With("handshake", "ok").Inc()
	return true
}

// localGate is a compact in-process fallback limiter used only when Valkey is unreachable.
type localGate struct {
	mu        sync.Mutex
	total     int
	perIP     map[string]int
	started   map[string]*localBucket
	max       int
	maxPerIP  int
	burst     float64
	perSecond float64
	now       func() time.Time
}

type localBucket struct {
	tokens float64
	last   time.Time
}

func newLocalGate(maxTotal, maxPerIP int, burst, perSecond float64, now func() time.Time) *localGate {
	return &localGate{
		perIP:     map[string]int{},
		started:   map[string]*localBucket{},
		max:       maxTotal,
		maxPerIP:  maxPerIP,
		burst:     burst,
		perSecond: perSecond,
		now:       now,
	}
}

func (g *localGate) acquire(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= g.max || g.perIP[ip] >= g.maxPerIP {
		return false
	}
	now := g.now()
	b := g.started[ip]
	if b == nil {
		if len(g.started) >= 50_000 {
			clear(g.started)
		}
		b = &localBucket{tokens: g.burst, last: now}
		g.started[ip] = b
	}
	b.tokens = min(g.burst, b.tokens+now.Sub(b.last).Seconds()*g.perSecond)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	g.total++
	g.perIP[ip]++
	return true
}

func (g *localGate) release(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total > 0 {
		g.total--
	}
	if g.perIP[ip]--; g.perIP[ip] <= 0 {
		delete(g.perIP, ip)
	}
}
