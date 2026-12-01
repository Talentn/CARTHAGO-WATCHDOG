// Package gateway terminates client WebSockets: Hello/Challenge/Prove handshake, TPM
// attestation, session tokens and heartbeat deadlines (plan §5.2-5.4), plus the game-server
// control channel that delivers kicks.
package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/attest/ekroots"
	"carthago/backend/internal/byovd"
	"carthago/backend/internal/economy"
	"carthago/backend/internal/metrics"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/reports"
	"carthago/backend/internal/review"
	"carthago/backend/internal/sdkref"
	"carthago/backend/internal/store"
)

type Config struct {
	// Tenants maps tenant id to the server API key its game servers authenticate with.
	Tenants map[string]string
	// MoreServerKeys are further server keys a tenant's game servers are accepted with,
	// so a studio can replace a key with an overlap period. A tenant must also be in
	// Tenants.
	MoreServerKeys map[string][]string
	// PlayerTickets says, per tenant, what a client handshake must present for its
	// player id (tickets.go). A tenant that is not named is TicketsRequired.
	PlayerTickets map[string]TicketMode

	HeartbeatInterval time.Duration
	HeartbeatTimeout  time.Duration
	TokenTTL          time.Duration
	// RenewBefore: a heartbeat ack carries a fresh token once the current one is this close to expiry.
	RenewBefore time.Duration
	// HelloTimeout bounds the wait for Hello (default 5 s); ProveTimeout bounds Prove when
	// the Challenge asks for TPM attestation (default 60 s); ProveTimeoutNoAttest bounds
	// Prove when no TPM work was requested (default 10 s, capped at ProveTimeout).
	HelloTimeout         time.Duration
	ProveTimeout         time.Duration
	ProveTimeoutNoAttest time.Duration
	// FetchEKCerts allows contacting TPM manufacturer services for EK certificates not in NV
	// and following AIA URLs for missing EK chain intermediates.
	FetchEKCerts bool
	// EKRoots are the trusted TPM manufacturer CAs; nil means the embedded bundle.
	EKRoots *ekroots.Bundle
	// RequireDMAProtection requires Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) for
	// trust level 3 (Ranked boot). Off by default so existing studios are unaffected.
	RequireDMAProtection bool

	// MaxHandshakes and MaxHandshakesPerIP bound client handshakes in progress, in total
	// and per remote address; further connections get HTTP 503. Raise the per-address
	// limit when clients reach the gateway through a proxy that hides their address.
	MaxHandshakes      int
	MaxHandshakesPerIP int
	// HandshakeLimiter optionally replaces the in-process handshake rate/concurrency
	// limiter (e.g. with a shared Valkey-backed limiter across gateway nodes).
	HandshakeLimiter HandshakeLimiter
	// Tickets optionally replaces the store's spent-ticket replay table (e.g. with a
	// Valkey-backed TTL store). Nil uses the gateway's Store.
	Tickets store.TicketStore
	// KickDispatcher optionally fans out session and player kicks to peer gateway nodes
	// (e.g. via Valkey Pub/Sub). Nil uses LocalKickDispatcher.
	KickDispatcher KickDispatcher

	// Detections receives every accepted heartbeat and serves /v1/ingest; nil disables both.
	Detections Detections

	// Economy, when set, serves /v1/economy: the ledger of in-game money the tenant's
	// game servers report to.
	Economy *economy.Service
	// Bans, when set, is asked at every handshake whether the account or the device key is
	// banned (internal/bans). Nil: nobody is refused for a ban.
	Bans BanChecker
	// Appeals, when set, serves /v1/appeals: the studio's backend files a banned player's
	// appeal and asks what became of it. A reviewer decides it on the dashboard.
	Appeals Appeals
	// Pool, when set, is the shadow pool (internal/bans): it is told about every session
	// that starts, and /v1/shadow tells the tenant's matchmaking who is in it.
	Pool ShadowPool
	// Drivers, when set, keeps the driver list each client sends at its handshake and
	// answers the unattested pool on /v1/shadow/status. Without it the list is ignored.
	Drivers DriverLists
	// BYOVD matches reported kernel driver SHA-256 hashes and normalized family names
	// against the studio's BYOVD blocklist (defaults to built-in family names).
	BYOVD *byovd.Matcher
	// Reports, when set, serves POST /v1/reports: reports players make about other
	// players, kept for reviewers (internal/reports).
	Reports *reports.Service
	// Maps, when set, serves /v1/maps: the outlines of maps the match replay draws
	// (internal/outline).
	Maps store.MapOutlineStore
	// Review, when set, is community review (internal/review): /v1/review/ for the game
	// server, and the page a player opens with a review link under /review/. ReviewURL is
	// the public address of this gateway that links are made under (https://host); empty
	// uses the address the game server called.
	Review    *review.Service
	ReviewURL string
	// TestNoticeAfter sends every session an enforcement notice of category TEST this long
	// after its client connected, to try a game's alert screen. Zero disables it.
	TestNoticeAfter time.Duration

	// ScanChallengeEvery is how often a client that answers scan challenges is asked for
	// one (link.go). Zero means once a minute; a negative value asks for none.
	ScanChallengeEvery time.Duration
	// SDKBuilds holds the SDK builds the studios registered. With it the gateway also
	// asks about the SDK's own code; nil leaves the challenges to passes of scan jobs.
	SDKBuilds SDKBuilds

	// ReattestEvery is how often a session with a TPM device key is asked to sign a
	// fresh nonce with it (reattest.go). Zero means every five minutes; negative, never.
	ReattestEvery time.Duration
	// AttestMaxAge is how long a session keeps a trust level above 1 after its device
	// key last answered. Zero means fifteen minutes; negative, without limit.
	AttestMaxAge time.Duration

	// Metrics is the registry the gateway adds its series to (ops.go). Nil: the gateway
	// keeps one of its own, reachable through Gateway.Metrics.
	Metrics *metrics.Registry
	// ReadyChecks are conditions of readiness besides the gateway's own (the store
	// answers, the gateway is not stopping).
	ReadyChecks []ReadyCheck

	Now func() time.Time
}

// BanChecker returns the ban that refuses an account or a device key now, nil for none.
type BanChecker interface {
	Refused(ctx context.Context, tenant, playerHash, deviceID string) (*store.Ban, error)
}

// Detections is the analysis pipeline (internal/pipeline). Heartbeat must not block.
type Detections interface {
	Heartbeat(sess store.Session, hb *pb.Heartbeat)
	// HeartbeatFrom is Heartbeat with what the gateway itself saw of the connection. It
	// reports false when the heartbeat was not taken for analysis.
	HeartbeatFrom(sess store.Session, hb *pb.Heartbeat, link analyzer.Link) bool
	Gameplay(ctx context.Context, tenant string, b *pb.GameplayBatch) (accepted bool, warning string, err error)
}

func (c *Config) defaults() {
	if c.ScanChallengeEvery == 0 {
		c.ScanChallengeEvery = time.Minute
	}
	if c.ReattestEvery == 0 {
		c.ReattestEvery = 5 * time.Minute
	}
	if c.AttestMaxAge == 0 {
		c.AttestMaxAge = 15 * time.Minute
	}
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = 15 * time.Second
	}
	if c.HeartbeatTimeout == 0 {
		c.HeartbeatTimeout = 3 * c.HeartbeatInterval
	}
	if c.TokenTTL == 0 {
		c.TokenTTL = 15 * time.Minute
	}
	if c.RenewBefore == 0 {
		c.RenewBefore = c.TokenTTL / 3
	}
	if c.HelloTimeout == 0 {
		c.HelloTimeout = 5 * time.Second
	}
	if c.ProveTimeout == 0 {
		c.ProveTimeout = 60 * time.Second
	}
	if c.ProveTimeoutNoAttest == 0 {
		c.ProveTimeoutNoAttest = min(10*time.Second, c.ProveTimeout)
	}
	if c.MaxHandshakes <= 0 {
		c.MaxHandshakes = defaultMaxHandshakes
	}
	if c.MaxHandshakesPerIP <= 0 {
		c.MaxHandshakesPerIP = defaultMaxHandshakesPerIP
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.EKRoots == nil {
		b, err := ekroots.Default()
		if err != nil {
			panic(err) // the embedded bundle is checked by ekroots tests
		}
		c.EKRoots = b
	}
}

type Gateway struct {
	cfg        Config
	keys       *Keys
	store      store.Store
	tickets    store.TicketStore
	sessions   *Manager
	log        *slog.Logger
	handshakes HandshakeLimiter

	buildMu sync.Mutex
	builds  map[string]*sdkref.Ref // decoded SDK builds by tenant and build id

	reg  *metrics.Registry
	met  *gatewayMetrics
	life lifecycle
}

func New(cfg Config, keys *Keys, st store.Store, log *slog.Logger) *Gateway {
	cfg.defaults()
	tickets := cfg.Tickets
	if tickets == nil {
		tickets = st
	}
	hs := cfg.HandshakeLimiter
	if hs == nil {
		hs = newHandshakeGate(cfg.MaxHandshakes, cfg.MaxHandshakesPerIP)
	}
	mgr := NewManager(st, log, cfg.Now)
	if cfg.KickDispatcher != nil {
		mgr.SetKickDispatcher(cfg.KickDispatcher)
	}
	g := &Gateway{cfg: cfg, keys: keys, store: st, tickets: tickets, sessions: mgr, log: log, handshakes: hs}
	g.life.ctx, g.life.cancel = context.WithCancel(context.Background())
	reg := cfg.Metrics
	if reg == nil {
		reg = metrics.New()
	}
	g.instrument(reg)
	return g
}

func (g *Gateway) Sessions() *Manager { return g.sessions }

// Notice tells the client of an active session that the session was flagged: a signed
// EnforcementNotice carrying a category and a severity, nothing about the rule behind it.
// It informs only; the session stays up. A session gets at most one notice per category.
func (g *Gateway) Notice(sessionID string, category pb.EnforcementCategory, severity pb.EnforcementSeverity) bool {
	sid, err := hex.DecodeString(sessionID)
	if err != nil || len(sid) != protocol.SessionIDLen {
		return false
	}
	id := make([]byte, protocol.NoticeIDLen)
	if _, err := rand.Read(id); err != nil {
		return false
	}
	issued, delivered, err := g.sessions.Notify(sessionID, uint32(category), func(rec store.Session) (*pb.EnforcementNotice, error) { // #nosec G115 -- an enum constant of the protocol
		return protocol.SignNotice(g.keys.Identity, g.keys.IdentityKID, &pb.EnforcementNoticeBody{
			NoticeId: id, SessionId: sid, TenantId: rec.TenantID, PlayerIdHash: rec.PlayerHash,
			IssuedAtMs: uint64(g.cfg.Now().UnixMilli()), Category: uint32(category), Severity: uint32(severity), // #nosec G115 -- the current time in milliseconds, and two enum constants of the protocol
		})
	})
	if err != nil {
		g.log.Warn("enforcement notice", "session", sessionID, "err", err)
		return false
	}
	if issued {
		g.log.Info("enforcement notice", "session", sessionID, "notice", hex.EncodeToString(id), "category", noticeName(category.String(), "ENFORCEMENT_CATEGORY_"),
			"severity", noticeName(severity.String(), "ENFORCEMENT_SEVERITY_"), "delivered", delivered)
	}
	return issued
}

func noticeName(s, prefix string) string { return strings.ToLower(strings.TrimPrefix(s, prefix)) }

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/client", g.handleClient)
	mux.HandleFunc("GET /v1/gs", g.handleGameServer)
	if g.cfg.Detections != nil {
		mux.HandleFunc("GET /v1/ingest", g.handleIngest)
		mux.HandleFunc("POST /v1/decoys/interactions", g.handleDecoyInteractions)
	}
	if g.cfg.Economy != nil {
		mux.HandleFunc("POST /v1/economy/events", g.handleEconomyEvents)
		mux.HandleFunc("POST /v1/economy/balances", g.handleEconomyBalances)
		mux.HandleFunc("GET /v1/economy/dirty", g.handleEconomyDirty)
		mux.HandleFunc("GET /v1/economy/status", g.handleEconomyStatus)
	}
	if g.cfg.Pool != nil {
		mux.HandleFunc("GET /v1/shadow/status", g.handleShadowStatus)
		mux.HandleFunc("POST /v1/shadow/status", g.handleShadowStatus)
		mux.HandleFunc("GET /v1/shadow/pool", g.handleShadowPool)
	}
	if g.cfg.Reports != nil {
		mux.HandleFunc("POST /v1/reports", g.handleReport)
	}
	if g.cfg.Appeals != nil {
		mux.HandleFunc("POST /v1/appeals", g.handleAppeal)
		mux.HandleFunc("GET /v1/appeals", g.handleAppealState)
	}
	if g.cfg.Maps != nil {
		mux.HandleFunc("POST /v1/maps", g.handleMapPut)
		mux.HandleFunc("GET /v1/maps", g.handleMapList)
		mux.HandleFunc("DELETE /v1/maps", g.handleMapDelete)
	}
	if g.cfg.Review != nil {
		mux.HandleFunc("POST /v1/review/links", g.handleReviewLink)
		mux.HandleFunc("GET /v1/review/standing", g.handleReviewStanding)
		mux.HandleFunc("GET /v1/review/badges", g.handleReviewBadges)
		mux.HandleFunc("POST /v1/review/badges/ack", g.handleReviewBadgesAck)
		mux.Handle("/review/", g.cfg.Review.Handler())
	}
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(g.keys.Public())
	})
	// /healthz: the process answers. /readyz: it can take traffic (ops.go).
	mux.HandleFunc("GET /healthz", handleHealth)
	mux.HandleFunc("GET /readyz", g.handleReady)
	return mux
}
