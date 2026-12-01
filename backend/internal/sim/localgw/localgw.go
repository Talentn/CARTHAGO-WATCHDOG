// Package localgw starts a complete Carthago gateway inside a demo tool: the real
// handshake with TPM attestation, the detection pipeline, the ban service with the shadow
// pool, the known-cheat list, the economy ledger, community review, the Oracle when it is
// given a bundle, River durable background jobs, the game-server API and the dashboard,
// over an isolated PostgreSQL schema. It is wired the way cmd/carthago-gateway wires it,
// with client notices on and with the ban policy a demo asks for (DemoPolicy unless
// Config.BanPolicy says otherwise; a real gateway starts with the policy off), and listens
// on loopback only.
package localgw

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/attest/ekroots"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/dashboard"
	"carthago/backend/internal/economy"
	"carthago/backend/internal/gateway"
	"carthago/backend/internal/hotstate"
	"carthago/backend/internal/jobs"
	"carthago/backend/internal/learning"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/pipeline"
	"carthago/backend/internal/reports"
	"carthago/backend/internal/review"
	"carthago/backend/internal/store"
)

const (
	Tenant       = "demo"
	ServerKey    = "demo-server-key"
	DashboardKey = "demo-dashboard-key"
)

type Config struct {
	// Dir holds the gateway's keys and Oracle bundle.
	Dir string
	// DatabaseURL is the PostgreSQL connection string. When empty, CARTHAGO_DATABASE_URL
	// (or store.DefaultDevDatabaseURL) is used with a fresh temporary schema that is
	// dropped when Gateway.Close returns.
	DatabaseURL string
	// ValkeyURL optionally enables shared Valkey hot state (tickets, rate limits, ban
	// caps, standing-ban cache, kick pub/sub). When empty, CARTHAGO_VALKEY_URL is used
	// if set; otherwise the demo runs in single-node PostgreSQL mode.
	ValkeyURL string
	// Listen and DashboardListen are loopback addresses.
	Listen, DashboardListen string
	// HeartbeatInterval is what the gateway asks of its clients. Default 1 s, so a demo
	// does not wait.
	HeartbeatInterval time.Duration
	// OracleDir, when set, holds an Oracle bundle: sessions are scored, and the built-in
	// analyst without a language model writes the opinions.
	OracleDir string
	// ReviewLinkTTL is how long a community review link works. Default 30 minutes.
	ReviewLinkTTL time.Duration
	// BanPolicy is the gateway's ban policy. Default: DemoPolicy, which is not what a real
	// gateway starts with.
	BanPolicy *bans.Policy
	// Log receives the gateway's own log lines. Default: none.
	Log io.Writer
}

// Gateway is the running gateway and what a demo needs to look inside it.
type Gateway struct {
	Store    *store.Postgres
	Jobs     *jobs.Runner
	Bans     *bans.Service
	Review   *review.Service
	Oracle   *oracle.Engine
	Bundle   *oracle.Bundle
	Identity ed25519.PublicKey
	// API is http://host:port of the client and game-server API, Dashboard of the dashboard.
	API, Dashboard string

	stop []func()
}

type kickFunc func(id, reason string)

func (f kickFunc) Kick(id, reason string) { f(id, reason) }

// DemoPolicy is the ban policy the simulators run under: enforce, on one strong
// observation, a ban of the default length. A real gateway starts with the policy off.
func DemoPolicy() bans.Policy {
	return bans.Policy{Mode: bans.ModeEnforce, MinTier: analyzer.TierStrong, Duration: bans.DefaultDuration}
}

// Start opens an isolated PostgreSQL schema, starts River and the gateway, and serves both listeners.
func Start(ctx context.Context, cfg Config) (*Gateway, error) {
	out := cfg.Log
	if out == nil {
		out = io.Discard
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = time.Second
	}
	for _, addr := range []string{cfg.Listen, cfg.DashboardListen} {
		if !gateway.IsLoopbackListen(addr) {
			return nil, fmt.Errorf("%s is not a loopback address: the demo keys must not be reachable from other machines", addr)
		}
	}
	dsn := cfg.DatabaseURL
	var dropSchema func()
	if dsn == "" {
		base, _, err := store.ResolveDatabaseURL("", "")
		if err != nil {
			return nil, err
		}
		if base == "" {
			base = store.DefaultDevDatabaseURL
		}
		var dropErr func() error
		var err2 error
		dsn, _, dropErr, err2 = store.CreateTempSchema(ctx, base, "carthago_demo_")
		if err2 != nil {
			return nil, fmt.Errorf("create demo schema: %w", err2)
		}
		dropSchema = func() { _ = dropErr() }
	}
	st, err := store.OpenPostgres(ctx, dsn, store.WithKeyDir(cfg.Dir))
	if err != nil {
		if dropSchema != nil {
			dropSchema()
		}
		return nil, err
	}
	g := &Gateway{Store: st}
	if dropSchema != nil {
		g.stop = append(g.stop, dropSchema)
	}
	g.stop = append(g.stop, func() { _ = st.Close() })
	ok := false
	defer func() {
		if !ok {
			g.Close()
		}
	}()
	keys, err := gateway.LoadOrCreateKeys(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if err := keys.WritePublic(filepath.Join(cfg.Dir, "public-keys.json")); err != nil {
		return nil, err
	}
	g.Identity = keys.Identity.Public().(ed25519.PublicKey)
	roots, err := ekroots.Default()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	g.stop = append(g.stop, cancel)

	runner, err := jobs.New(st, jobs.Config{
		Logger:            log,
		FetchPollInterval: 50 * time.Millisecond,
		SoftStopTimeout:   2 * time.Second,
		ShadowSweepEvery:  2 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	g.Jobs = runner
	g.stop = append(g.stop, func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = runner.Stop(stopCtx)
	})

	vkURL := cfg.ValkeyURL
	if vkURL == "" {
		vkURL, _, err = hotstate.ResolveValkeyURL("", "")
		if err != nil {
			return nil, err
		}
	}
	var vkClient *hotstate.Client
	if vkURL != "" {
		var rnd [6]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, err
		}
		vkClient, err = hotstate.Open(ctx, hotstate.Config{
			URL:       vkURL,
			KeyPrefix: "carthago_demo_" + hex.EncodeToString(rnd[:]) + ":",
			Logger:    log,
		})
		if err != nil {
			return nil, fmt.Errorf("open valkey: %w", err)
		}
		g.stop = append(g.stop, vkClient.Close)
	}

	var info *dashboard.OracleInfo
	var observer pipeline.Observer
	if cfg.OracleDir != "" {
		if g.Bundle, err = oracle.LoadBundle(cfg.OracleDir); err != nil {
			return nil, err
		}
		an, err := analyst.New(analyst.Config{Provider: analyst.Stub{},
			Prompts: analyst.Prompts{Version: g.Bundle.Manifest.Analyst.PromptVersion, System: g.Bundle.SystemPrompt, Case: g.Bundle.CasePrompt}, Usage: st})
		if err != nil {
			return nil, err
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		// A demo's sessions are reviewed while they are still connected and without the
		// usual wait for a burst of findings to settle.
		if g.Oracle, err = oracle.New(oracle.Config{Bundle: g.Bundle, Analyst: an, Enqueuer: runner, PseudonymKey: key, ReviewLive: true, Settle: 250 * time.Millisecond}, st, log); err != nil {
			return nil, err
		}
		runner.SetOracle(g.Oracle)
		oracleDone := make(chan struct{})
		go func() {
			defer close(oracleDone)
			g.Oracle.Run(ctx)
		}()
		g.stop = append(g.stop, func() { cancel(); <-oracleDone })
		s := g.Oracle.Status()
		info = &dashboard.OracleInfo{BundleID: s.BundleID, ModelID: s.ModelID, Analyst: s.Analyst, AnalystModel: s.AnalystModel, PromptVersion: s.PromptVersion}
		observer = g.Oracle
	}

	var gw *gateway.Gateway
	pcfg := pipeline.Config{Notices: true, Rules: analyzer.Defaults()}
	if observer != nil {
		pcfg.Observer = observer
	}
	detections := pipeline.New(pcfg, st, st, kickFunc(func(id, reason string) { gw.Sessions().Kick(id, reason) }), log)
	g.stop = append(g.stop, detections.Close)
	g.Bans = bans.New(st, log)
	g.Bans.SetJobEnqueuer(runner)
	runner.SetBans(g.Bans)
	if vkClient != nil {
		g.Bans.SetHourlyCapCounter(vkClient.HourlyCaps(st))
		g.Bans.SetStandingBanLookup(vkClient.StandingBans(st))
	}
	// The demo switches the ban policy on, which a real gateway never does by itself:
	// one strong finding makes a temporary ban, so that a run shows the whole path.
	policy := DemoPolicy()
	if cfg.BanPolicy != nil {
		policy = *cfg.BanPolicy
	}
	if err := g.Bans.SetPolicy(policy); err != nil {
		return nil, err
	}
	detections.SetBanner(g.Bans)
	detections.SetKnownCheats(st)
	detections.SetPool(g.Bans)
	ledger := economy.New(st, g.Bans, log)
	g.Bans.AddHook(ledger)
	g.Bans.AddHook(learning.NewLabeler(st, log))
	g.Review = review.New(st, review.Config{Key: keys.Review, LinkTTL: cfg.ReviewLinkTTL})
	gwCfg := gateway.Config{
		Tenants: map[string]string{Tenant: ServerKey}, HeartbeatInterval: cfg.HeartbeatInterval, HeartbeatTimeout: 30 * time.Second, EKRoots: roots,
		Detections: detections, Bans: g.Bans, Appeals: g.Bans, Pool: g.Bans, Drivers: st, Economy: ledger, Reports: reports.New(st, nil), Maps: st, Review: g.Review,
		SDKBuilds: st,
	}
	if vkClient != nil {
		gwCfg.Tickets = vkClient
		gwCfg.HandshakeLimiter = vkClient.HandshakeLimiter(hotstate.HandshakeConfig{})
		gwCfg.KickDispatcher = vkClient
		gwCfg.ReadyChecks = append(gwCfg.ReadyChecks, gateway.ReadyCheck{Name: "valkey", Check: vkClient.Ping})
	}
	gw = gateway.New(gwCfg, keys, st, log)
	detections.SetNotifier(gw)
	g.Bans.SetEnder(gw.Sessions())
	if vkClient != nil {
		subDone := make(chan struct{})
		go func() {
			defer close(subDone)
			_ = vkClient.Subscribe(ctx, func(ev gateway.KickEvent) {
				gw.Sessions().ApplyRemoteKick(ev)
			})
		}()
		g.stop = append(g.stop, func() { cancel(); <-subDone })
	}

	if err := runner.Start(ctx); err != nil {
		return nil, err
	}

	d, err := dashboard.New(dashboard.Config{Keys: map[string]string{Tenant: DashboardKey}, AllowedHosts: []string{"localhost", "127.0.0.1", "::1"}, Oracle: info, Bans: g.Bans}, st, log)
	if err != nil {
		return nil, err
	}
	authCfg := dashboard.AuthConfig{Loopback: true}
	if vkClient != nil {
		authCfg.LoginLimits = vkClient
	}
	if err := d.ConfigureAuth(authCfg); err != nil {
		return nil, err
	}
	var addrs []string
	for _, s := range []struct {
		addr string
		h    http.Handler
	}{{cfg.Listen, gw.Handler()}, {cfg.DashboardListen, d.Handler()}} {
		ln, err := net.Listen("tcp", s.addr)
		if err != nil {
			return nil, fmt.Errorf("%w (another run may still be open: close it, or pick other ports with -listen and -dashboard-listen)", err)
		}
		srv := &http.Server{Handler: s.h, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		g.stop = append(g.stop, func() { _ = srv.Close() })
		addrs = append(addrs, ln.Addr().String())
	}
	g.API, g.Dashboard = "http://"+addrs[0], "http://"+addrs[1]
	ok = true
	return g, nil
}

// ClientURL is what a client SDK is given as its gateway.
func (g *Gateway) ClientURL() string { return "ws" + g.API[len("http"):] + "/v1/client" }

// IdentityHex is the gateway identity key a client pins.
func (g *Gateway) IdentityHex() string { return hex.EncodeToString(g.Identity) }

// AdminInvite is a one-time link that creates an admin account on the dashboard. Once an
// admin exists the shared demo key no longer signs in.
func (g *Gateway) AdminInvite(ctx context.Context) (string, error) {
	token, _, err := dashboard.Bootstrap{Store: g.Store}.InviteAdmin(ctx, Tenant, "admin")
	if err != nil {
		return "", err
	}
	return g.Dashboard + "/invite/" + token, nil
}

func (g *Gateway) Close() {
	for i := len(g.stop) - 1; i >= 0; i-- {
		g.stop[i]()
	}
}
