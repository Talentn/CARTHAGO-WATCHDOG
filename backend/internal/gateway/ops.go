package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"carthago/backend/internal/metrics"
)

// What an operator needs of a running gateway: whether it is alive, whether it can take
// traffic, what it is doing in numbers, and a way to stop it without cutting work in half.

// gatewayMetrics are the series of the gateway package. Their label values are fixed
// strings from this package; nothing a client or a game server sends becomes a label.
type gatewayMetrics struct {
	handshakes       metrics.CounterVec
	handshakeSeconds metrics.Histogram
	heartbeats       metrics.CounterVec
	ingest           metrics.CounterVec
	gsSlow           metrics.CounterVec
	reattest         metrics.CounterVec
	tickets          metrics.CounterVec
	conns            [connKinds]atomic.Int64
}

type connKind int

const (
	connClient connKind = iota
	connGameServer
	connIngest
	connKinds
)

func (g *Gateway) instrument(r *metrics.Registry) {
	g.reg = r
	g.sessions.met = newSessionMetrics(r)
	g.met = &gatewayMetrics{
		handshakes:       r.Counter("carthago_handshakes_total", "Client handshakes by outcome: ok, rejected (the client's fault), banned, busy (refused by the handshake limits), shutting_down, error (the gateway's fault).", "result"),
		handshakeSeconds: r.Histogram("carthago_handshake_duration_seconds", "Time from the first frame of a handshake that succeeded to its session.", metrics.LatencyBuckets),
		heartbeats:       r.Counter("carthago_heartbeats_total", "Heartbeats by what was done with them: accepted, rate_limited (faster than negotiated, acknowledged and ignored), not_analysed (accepted, but the analysis queue was full), invalid (the session was ended for it).", "result"),
		ingest:           r.Counter("carthago_ingest_batches_total", "Gameplay batches by outcome: accepted, duplicate, busy (the game server retries), invalid, error.", "result"),
		gsSlow:           r.Counter("carthago_gameserver_slow_closed_total", "Game-server control channels closed because the game server was not reading; it reconnects and watches again."),
		reattest:         r.Counter("carthago_attestation_changes_total", "Sessions whose trust level changed after the handshake: expired (the device key did not answer in time) or renewed.", "change"),
		tickets:          r.Counter("carthago_player_tickets_total", "Client handshakes by what bound their session to an account: ok (a player ticket), resumed (the token of the device's earlier bound session), none (an unbound session, where the studio allows it), or why the handshake was refused: ticket_required, bad_ticket, ticket_expired, ticket_wrong_player, ticket_wrong_device, ticket_replayed, resume_expired, resume_refused.", "result"),
	}
	r.GaugeFunc("carthago_sessions_active", "Sessions with a running heartbeat deadline.", func() float64 { return float64(g.sessions.Active()) })
	r.GaugeFunc("carthago_handshakes_in_progress", "Client handshakes that hold a slot of the handshake limit.", func() float64 { return float64(g.handshakes.inProgress()) })
	r.GaugeFunc("carthago_client_connections", "Open client WebSockets, in a handshake or in a session.", func() float64 { return float64(g.met.conns[connClient].Load()) })
	r.GaugeFunc("carthago_gameserver_connections", "Open game-server control channels (/v1/gs).", func() float64 { return float64(g.met.conns[connGameServer].Load()) })
	r.GaugeFunc("carthago_ingest_connections", "Open gameplay streams (/v1/ingest).", func() float64 { return float64(g.met.conns[connIngest].Load()) })
	r.GaugeFunc("carthago_shutting_down", "1 once the gateway has begun to stop.", func() float64 {
		if g.Draining() {
			return 1
		}
		return 0
	})
	r.GaugeFunc("go_goroutines", "Goroutines that currently exist.", func() float64 { return float64(runtime.NumGoroutine()) })
	r.GaugeFunc("go_memstats_heap_alloc_bytes", "Heap bytes allocated and still in use.", func() float64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc)
	})
	r.GaugeFunc("go_memstats_sys_bytes", "Bytes of memory obtained from the operating system.", func() float64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.Sys)
	})
	start := time.Now()
	r.GaugeFunc("carthago_uptime_seconds", "Seconds since this gateway process created its gateway.", func() float64 { return time.Since(start).Seconds() })
}

// Metrics is the registry the gateway's series are in: the one of Config.Metrics, or the
// gateway's own when none was given. Other parts of the process add theirs to it.
func (g *Gateway) Metrics() *metrics.Registry { return g.reg }

// lifecycle is what Shutdown needs: the connections that are open and whether new ones
// are still taken.
type lifecycle struct {
	mu       sync.Mutex
	draining bool
	open     sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
}

// Draining reports whether Shutdown has begun.
func (g *Gateway) Draining() bool {
	g.life.mu.Lock()
	defer g.life.mu.Unlock()
	return g.life.draining
}

// enter counts one WebSocket handler in. It reports false once the gateway is stopping:
// the caller answers 503 and the peer comes back to the next process.
func (g *Gateway) enter(kind connKind) (leave func(), ok bool) {
	g.life.mu.Lock()
	defer g.life.mu.Unlock()
	if g.life.draining {
		return nil, false
	}
	g.life.open.Add(1)
	g.met.conns[kind].Add(1)
	return sync.OnceFunc(func() {
		g.met.conns[kind].Add(-1)
		g.life.open.Done()
	}), true
}

// refuseDraining answers a connection that arrived while the gateway stops.
func refuseDraining(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "gateway is restarting", http.StatusServiceUnavailable)
}

// closeOnDrain closes ws with "going away" when the gateway begins to stop, so the peer
// learns at once that it has to connect again and does not wait for a timeout. The
// returned function ends the watch; call it when the handler returns.
func (g *Gateway) closeOnDrain(ws *websocket.Conn) (stop func() bool) {
	return context.AfterFunc(g.life.ctx, func() {
		_ = ws.Close(websocket.StatusGoingAway, "gateway restarting")
	})
}

// Shutdown stops the gateway's part of the process in order. New WebSockets are refused
// with 503; every heartbeat deadline is stopped, so no timer writes to a store that is
// about to close; open client, game-server and gameplay connections are closed with
// "going away" (1001) and Shutdown waits for their handlers to return, until ctx is done.
//
// Sessions stay active in the store. The next process reads them back and gives each a
// new deadline (Manager.Recover): a restart does not end a session by itself, and does
// not let one go on without heartbeats either.
//
// The plain HTTP endpoints are the http.Server's to drain; call its Shutdown as well.
func (g *Gateway) Shutdown(ctx context.Context) error {
	g.life.mu.Lock()
	already := g.life.draining
	g.life.draining = true
	g.life.mu.Unlock()
	if !already {
		live := g.sessions.Stop()
		g.log.Info("gateway stopping: deadlines stopped, connections are being closed", "sessions_left_for_the_next_start", live,
			"clients", g.met.conns[connClient].Load(), "game_servers", g.met.conns[connGameServer].Load(), "gameplay_streams", g.met.conns[connIngest].Load())
		g.life.cancel()
	}
	done := make(chan struct{})
	go func() {
		g.life.open.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		left := g.met.conns[connClient].Load() + g.met.conns[connGameServer].Load() + g.met.conns[connIngest].Load()
		return fmt.Errorf("gateway shutdown: %d connections still open: %w", left, ctx.Err())
	}
}

// pinger is the part of the store the readiness check uses.
type pinger interface {
	Ping(ctx context.Context) error
}

// readyTimeout bounds one readiness check: a store that takes longer to answer a
// one-row query than this is not serving handshakes either.
const readyTimeout = 2 * time.Second

// Ready says whether the gateway can take traffic now: nil, or the first check that
// failed. Liveness (/healthz) only says the process answers; a load balancer and an
// orchestrator route by this.
func (g *Gateway) Ready(ctx context.Context) error {
	if g.Draining() {
		return errNotReady{"shutting_down", ErrShuttingDown}
	}
	if p, ok := g.store.(pinger); ok {
		pctx, cancel := context.WithTimeout(ctx, readyTimeout)
		defer cancel()
		if err := p.Ping(pctx); err != nil {
			return errNotReady{"store", err}
		}
	}
	for _, c := range g.cfg.ReadyChecks {
		if err := c.Check(ctx); err != nil {
			return errNotReady{c.Name, err}
		}
	}
	return nil
}

// ReadyCheck is one more condition of readiness, named by the part of the process that
// knows it. Name is what /readyz prints; the error goes to the log only.
type ReadyCheck struct {
	Name  string
	Check func(ctx context.Context) error
}

type errNotReady struct {
	check string
	err   error
}

func (e errNotReady) Error() string { return e.check + ": " + e.err.Error() }
func (e errNotReady) Unwrap() error { return e.err }

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("ok\n"))
}

// handleReady answers 200 "ready" or 503 with the name of the check that failed. The
// name is one of a few fixed words; the error behind it is logged, not sent, because
// this endpoint is on the listener players reach.
func (g *Gateway) handleReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	err := g.Ready(r.Context())
	if err == nil {
		_, _ = w.Write([]byte("ready\n"))
		return
	}
	check := "internal"
	var nr errNotReady
	if errors.As(err, &nr) {
		check = nr.check
	}
	if !errors.Is(err, ErrShuttingDown) {
		g.log.Warn("not ready", "check", check, "err", err)
	}
	w.Header().Set("Retry-After", "5")
	http.Error(w, "not ready: "+check, http.StatusServiceUnavailable)
}

// OpsHandler serves what monitoring reads: /metrics in the Prometheus text format, and
// /healthz and /readyz as on the main listener. It is meant for its own listener, on
// loopback or a private network. With a token every request needs
// "Authorization: Bearer <token>", which a Prometheus scrape configuration can send.
func (g *Gateway) OpsHandler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", g.reg.Handler())
	mux.HandleFunc("GET /healthz", handleHealth)
	mux.HandleFunc("GET /readyz", g.handleReady)
	if token == "" {
		return mux
	}
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(key))
		if subtle.ConstantTimeCompare(want[:], got[:]) != 1 || !bearer {
			w.Header().Set("WWW-Authenticate", `Bearer realm="carthago-ops"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
