package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"carthago/backend/internal/gateway"
	"carthago/backend/internal/metrics"
	"carthago/backend/internal/reports"
	"carthago/backend/internal/store"
)

// How the gateway starts and stops as a process: its log format, the listener that
// monitoring reads, the HTTP limits of the public listener, and the order of a shutdown.

const envOpsToken = "CARTHAGO_OPS_TOKEN" // #nosec G101 -- the name of an environment variable, not a credential

type opsFlags struct {
	listen, token, logFormat *string
	shutdownTimeout, grace   *time.Duration
	analysisQueue            *int
	retentionDays            *int
	pruneEmptyAfter          *time.Duration
	reportsPerHour           *int
}

func opsFlagSet(fs *flag.FlagSet) *opsFlags {
	return &opsFlags{
		listen:          fs.String("ops-listen", "", "address of the operations listener: /metrics (Prometheus text format), /healthz and /readyz (empty disables it; /healthz and /readyz are also on -listen). Keep it on loopback or a private network"),
		token:           fs.String("ops-token", "", "bearer token the operations listener asks for; required when -ops-listen is not loopback, at least 16 characters. Prefer the environment variable "+envOpsToken+", which does not show in a process list"),
		logFormat:       fs.String("log-format", "text", "log format on standard error: text, or json (one object per line, for a log collector)"),
		shutdownTimeout: fs.Duration("shutdown-timeout", 20*time.Second, "on SIGTERM or an interrupt: how long open connections and requests get to finish before they are cut"),
		grace:           fs.Duration("restart-grace", 0, "after a start: how long a session that was live when the gateway stopped has before it is kicked for a heartbeat timeout; its client has to sign in again within it (0 = -hb-timeout)"),
		retentionDays:   fs.Int("retention-days", 0, "remove ended sessions with their attestations, telemetry and evidence, and unused device keys, once they are older than this many days; what a ban in force, an open proposal or a label needs is held (0 keeps everything; at least 90; PostgreSQL store only)"),
		pruneEmptyAfter: fs.Duration("prune-empty-after", 24*time.Hour, "remove ended sessions that never sent a heartbeat or evidence, their orphaned device keys, and expired spent player-ticket nonces once older than this duration (0 disables; PostgreSQL store only)"),
		reportsPerHour:  fs.Int("reports-per-hour", 0, fmt.Sprintf("player reports one studio may make in an hour, whoever the reporters are (0 = default %d)", reports.MaxPerStudioHour)),
		analysisQueue:   fs.Int("analysis-queue", 0, "ordinary heartbeats and gameplay batches that may wait for analysis (0 = default 4096); when full, ordinary heartbeats are acknowledged and not analysed and gameplay batches are answered busy. Heartbeats carrying findings use a separate priority queue of the same size and wait briefly for room instead of dropping behind ordinary traffic"),
	}
}

func (f *opsFlags) opsToken() string {
	if *f.token != "" {
		return *f.token
	}
	return os.Getenv(envOpsToken)
}

// check refuses an operations listener that other hosts reach without a token: its
// numbers say how many players are online and how the gateway is doing.
func (f *opsFlags) check() error {
	switch *f.logFormat {
	case "text", "json":
	default:
		return fmt.Errorf("-log-format %q: want text or json", *f.logFormat)
	}
	if *f.shutdownTimeout <= 0 {
		return errors.New("-shutdown-timeout must be positive")
	}
	if *f.grace < 0 {
		return errors.New("-restart-grace cannot be negative")
	}
	if *f.analysisQueue < 0 || *f.reportsPerHour < 0 {
		return errors.New("-analysis-queue and -reports-per-hour cannot be negative")
	}
	if *f.pruneEmptyAfter < 0 {
		return errors.New("-prune-empty-after cannot be negative")
	}
	if err := checkRetention(*f.retentionDays); err != nil {
		return err
	}
	if *f.listen == "" || gateway.IsLoopbackListen(*f.listen) {
		return nil
	}
	if len(f.opsToken()) < minExposedKeyLen {
		return fmt.Errorf("refusing to serve metrics on %s without a token: set %s (or -ops-token) to at least %d random characters, or keep -ops-listen on loopback", *f.listen, envOpsToken, minExposedKeyLen)
	}
	return nil
}

func newLogger(format string, level slog.Level, w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// The limits of the listener players and game servers reach. A WebSocket leaves them
// behind when it is upgraded (its own limits are in internal/gateway/limits.go); they
// bound the plain HTTP endpoints: a request has 30 s to arrive, an answer 60 s to be
// written, an idle connection is closed after two minutes and headers end at 64 KiB.
func newGatewayServer(addr string, h http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{Addr: addr, Handler: h, TLSConfig: tlsCfg,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
}

// serveOps starts the operations listener. It returns nil when it is switched off.
func serveOps(addr, token string, gw *gateway.Gateway, log *slog.Logger) (*http.Server, error) {
	if addr == "" {
		return nil, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: gw.OpsHandler(token), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	go func() {
		log.Info("operations listener", "addr", "http://"+ln.Addr().String(), "paths", "/metrics /healthz /readyz", "token_required", token != "")
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("operations listener", "err", err)
		}
	}()
	return srv, nil
}

// queueStats is the analysis pipeline and the Oracle engine as the metrics see them.
type queueStats interface {
	Queued() int
	QueueSize() int
	Dropped() uint64
}

func registerQueue(r *metrics.Registry, prefix, what string, q queueStats) {
	r.GaugeFunc(prefix+"_queue_depth", what+" waiting.", func() float64 { return float64(q.Queued()) })
	r.GaugeFunc(prefix+"_queue_capacity", "The most "+what+" that may wait.", func() float64 { return float64(q.QueueSize()) })
	r.CounterFunc(prefix+"_dropped_total", what+" not taken because the queue was full.", func() float64 { return float64(q.Dropped()) })
}

// process is what a shutdown has to stop, in the order stop does it.
type process struct {
	log     *slog.Logger
	timeout time.Duration

	gw *gateway.Gateway
	// servers are the HTTP servers: the gateway's, the dashboard's, the operations one.
	servers []*http.Server
	// background are the goroutines that end with the process context; stop waits for them.
	background sync.WaitGroup
	// timers stops what would otherwise fire into a closed store (the ban service).
	timers func()
	// drain finishes queued analysis; closers run after it, in order; the store is last.
	drain   func()
	closers []func()
}

// stop shuts the process down so that nothing is cut in half and nothing writes to the
// store after it is closed:
//
//  1. the gateway refuses new WebSockets, stops every heartbeat deadline and closes the
//     open connections with "going away"; the HTTP servers stop listening and finish the
//     requests in flight. All of them share one time limit, after which what is left is cut;
//  2. the background loops (the shadow-pool sweep, pruning) have returned;
//  3. the ban timers are stopped;
//  4. the analysis queue is drained: a heartbeat that was acknowledged is analysed;
//  5. the Oracle and whatever else holds the store are closed, and then the store.
//
// The caller has cancelled the process context before calling stop.
func (p *process) stop() {
	began := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := p.gw.Shutdown(ctx); err != nil {
			p.log.Warn("shutdown: connections were cut at the time limit", "err", err)
		}
	}()
	for _, s := range p.servers {
		if s == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Shutdown(ctx); err != nil {
				p.log.Warn("shutdown: requests were cut at the time limit", "addr", s.Addr, "err", err)
				_ = s.Close()
			}
		}()
	}
	wg.Wait()
	p.background.Wait()
	if p.timers != nil {
		p.timers()
	}
	if p.drain != nil {
		p.drain()
	}
	for _, c := range p.closers {
		c()
	}
	p.log.Info("gateway stopped", "took", time.Since(began).Round(time.Millisecond).String())
}

func reportService(st store.ReportStore, perStudioHour int) *reports.Service {
	svc := reports.New(st, nil)
	svc.PerStudioHour = perStudioHour
	return svc
}
