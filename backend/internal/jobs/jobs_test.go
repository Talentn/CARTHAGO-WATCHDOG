package jobs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

type flakyProvider struct {
	mu       sync.Mutex
	failures int
	calls    int
}

func (p *flakyProvider) Name() string   { return "flaky-test" }
func (p *flakyProvider) Model() string  { return "flaky-1" }
func (p *flakyProvider) External() bool { return false }
func (p *flakyProvider) Complete(ctx context.Context, r analyst.Request) (analyst.Response, error) {
	p.mu.Lock()
	p.calls++
	n := p.calls
	fail := p.failures
	p.mu.Unlock()
	if n <= fail {
		return analyst.Response{}, errors.New("temporary provider outage")
	}
	return analyst.Stub{}.Complete(ctx, r)
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", timeout)
}

// Transactional Oracle enqueue via River: score + oracle_cases + river_job commit in one
// transaction, retry with snooze on transient analyst errors, survive runner restart, and
// write the final verdict while transitioning oracle_cases to done.
func TestRiverOracleTransactionalRetryAndRestart(t *testing.T) {
	ctx := context.Background()
	dsn := pgtest.Schema(t)
	pg, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()

	now := time.Now().UTC().Truncate(time.Millisecond)
	sess := &store.Session{
		SessionID: "sess-river-1", TenantID: "t1", PlayerHash: "p1", DeviceID: "dev1",
		State: store.SessionClosed, Bound: true, CreatedAt: now.Add(-time.Minute),
		ExpiresAt: now.Add(time.Hour), LastHeartbeat: now.Add(-time.Minute),
	}
	if err := pg.UpsertDevice(ctx, &store.Device{DeviceID: "dev1", TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	if err := pg.PutSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := pg.AddEvidence(ctx, []store.Evidence{{
		TenantID: "t1", PlayerHash: "p1", SessionID: "sess-river-1",
		Source: store.SourceClient, Rule: "memory_tamper", Severity: 3, Score: 0.9,
		Summary: "tamper", ObservedAt: now,
	}}); err != nil {
		t.Fatal(err)
	}

	// First runner: enqueue transactionally WITHOUT starting workers yet, then close it
	// to verify the River job survives a process restart.
	r1, err := New(pg, Config{FetchPollInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	score := &store.OracleScore{
		TenantID: "t1", SessionID: "sess-river-1", PlayerHash: "p1",
		ModelID: "test-model", FeatureVersion: oracle.FeatureVersion,
		Score: 0.92, Band: store.OracleBandReview, Signals: "[]", Features: "{}", UpdatedAt: now,
	}
	oc := &store.OracleCase{
		TenantID: "t1", SessionID: "sess-river-1", PlayerHash: "p1",
		DueAt: now, CreatedAt: now,
	}
	if err := r1.PutOracleScoreAndEnqueueCase(ctx, score, oc); err != nil {
		t.Fatal(err)
	}
	// Duplicate enqueue while job is still available deduplicates cleanly.
	if err := r1.EnqueueOracleCase(ctx, "t1", "sess-river-1", now); err != nil {
		t.Fatal(err)
	}
	var jobCount int
	if err := pg.Pool().QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind = 'oracle_review'`).Scan(&jobCount); err != nil || jobCount != 1 {
		t.Fatalf("expected 1 unique oracle_review job in river_job, got %d (err=%v)", jobCount, err)
	}

	// Second runner (after "restart"): analyst fails once (River snoozes), succeeds on retry.
	prov := &flakyProvider{failures: 1}
	an, err := analyst.New(analyst.Config{
		Provider: prov,
		Prompts:  analyst.DefaultPrompts(),
		Usage:    pg,
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle := &oracle.Bundle{
		Manifest: oracle.Manifest{
			BundleID: "test-bundle",
			Behaviour: oracle.BehaviourRef{
				ID:             "test-model",
				FeatureVersion: oracle.FeatureVersion,
			},
			Analyst: oracle.AnalystRef{PromptVersion: "test-1"},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r2, err := New(pg, Config{
		Logger:            log,
		FetchPollInterval: 50 * time.Millisecond,
		SoftStopTimeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := oracle.New(oracle.Config{
		Bundle:       bundle,
		Analyst:      an,
		Enqueuer:     r2,
		PseudonymKey: []byte("0123456789abcdef0123456789abcdef"),
		Settle:       10 * time.Millisecond,
		RetryAfter:   100 * time.Millisecond,
		RetryMax:     500 * time.Millisecond,
	}, pg, log)
	if err != nil {
		t.Fatal(err)
	}
	r2.SetOracle(eng)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := r2.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		if err := r2.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	waitUntil(t, 10*time.Second, func() bool {
		c, err := pg.GetOracleCase(ctx, "t1", "sess-river-1")
		return err == nil && c.State == store.OracleCaseDone
	})

	c, err := pg.GetOracleCase(ctx, "t1", "sess-river-1")
	if err != nil || c.State != store.OracleCaseDone || c.Attempts != 1 {
		t.Fatalf("unexpected oracle case after retry: %+v err=%v", c, err)
	}
	v, err := pg.GetOracleVerdict(ctx, "t1", "sess-river-1")
	if err != nil || v.Status != store.OracleVerdictOK {
		t.Fatalf("unexpected oracle verdict: %+v err=%v", v, err)
	}
}

type fakeEnder struct {
	mu    sync.Mutex
	ended []string
}

func (f *fakeEnder) EndSessions(tenant, playerHash, deviceID, reason string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = append(f.ended, tenant+":"+playerHash+":"+reason)
	return 1
}

func (f *fakeEnder) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ended)
}

// Transactional delayed/shadow ban enqueue + durable webhook retries on River.
func TestRiverBanEnforceAndWebhookRetry(t *testing.T) {
	ctx := context.Background()
	pg := pgtest.Open(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	var webhookAttempts atomic.Int32
	var delivered atomic.Int32
	r, err := New(pg, Config{
		Logger:            log,
		FetchPollInterval: 50 * time.Millisecond,
		SoftStopTimeout:   2 * time.Second,
		OnBanWebhook: func(ctx context.Context, ev BanWebhookArgs) error {
			if webhookAttempts.Add(1) == 1 {
				return errors.New("simulated webhook 503")
			}
			delivered.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	svc := bans.New(pg, log)
	ender := &fakeEnder{}
	svc.SetEnder(ender)
	svc.SetJobEnqueuer(r)
	r.SetBans(svc)

	// Configure a short shadow period so the automatic ban enters the shadow pool and lands via River.
	if err := pg.SetShadowPeriod(ctx, "t1", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetPolicy(bans.Policy{
		Mode:     bans.ModeEnforce,
		MinTier:  analyzer.TierCorroborated,
		Duration: 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := pg.UpsertDevice(ctx, &store.Device{DeviceID: "d-shadow", TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	sess := store.Session{
		SessionID: "s-shadow", TenantID: "t1", PlayerHash: "p-shadow", DeviceID: "d-shadow",
		State: store.SessionActive, Bound: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastHeartbeat: now,
	}
	if err := pg.PutSession(ctx, &sess); err != nil {
		t.Fatal(err)
	}
	// Two independent mechanisms (corroborated strong integrity evidence) so Consider makes a shadow ban.
	if err := pg.AddEvidence(ctx, []store.Evidence{
		{TenantID: "t1", PlayerHash: "p-shadow", SessionID: "s-shadow", Source: store.SourceClient, Rule: "mapped_image", Tier: int(analyzer.TierStrong), Class: string(analyzer.ClassIntegrity), Mechanism: string(analyzer.MechMemory), Integrity: true, Severity: 4, Score: 1, Summary: "m", ObservedAt: now},
		{TenantID: "t1", PlayerHash: "p-shadow", SessionID: "s-shadow", Source: store.SourceClient, Rule: "external_writer", Tier: int(analyzer.TierStrong), Class: string(analyzer.ClassIntegrity), Mechanism: string(analyzer.MechHandles), Integrity: true, Severity: 4, Score: 1, Summary: "h", ObservedAt: now},
	}); err != nil {
		t.Fatal(err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := r.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		if err := r.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	out, err := svc.Consider(ctx, sess)
	if err != nil || !out.Created || out.Ban == nil || !out.Ban.Shadow {
		t.Fatalf("expected shadow ban created, got %+v err=%v", out, err)
	}

	// River should land the shadow ban at EffectiveAt and kick the player's sessions,
	// AND retry the ban.created webhook after its simulated failure.
	waitUntil(t, 10*time.Second, func() bool {
		return ender.count() >= 1 && delivered.Load() >= 1
	})
	if webhookAttempts.Load() < 2 {
		t.Fatalf("expected webhook retry (>=2 attempts), got %d", webhookAttempts.Load())
	}
}

// Periodic River jobs run retention and hygiene pruning on start and shut down cleanly.
func TestRiverPeriodicRetentionAndHygiene(t *testing.T) {
	ctx := context.Background()
	pg := pgtest.Open(t)

	var retCalls, hygCalls atomic.Int32
	r, err := New(pg, Config{
		FetchPollInterval: 50 * time.Millisecond,
		SoftStopTimeout:   2 * time.Second,
		RetentionDays:     90,
		RetentionEvery:    time.Hour,
		HygieneAge:        24 * time.Hour,
		HygieneEvery:      time.Hour,
		OnRetention: func(ctx context.Context, days, batch int) error {
			_, err := pg.PruneBefore(ctx, time.Now().AddDate(0, 0, -days), batch)
			retCalls.Add(1)
			return err
		},
		OnHygiene: func(ctx context.Context, age time.Duration, batch int) error {
			_, err := pg.PruneEmptySessions(ctx, time.Now().Add(-age), batch)
			hygCalls.Add(1)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := r.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, func() bool {
		return retCalls.Load() >= 1 && hygCalls.Load() >= 1
	})
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	if err := r.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}
