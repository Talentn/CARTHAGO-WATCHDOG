package oracle

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/pipeline"
	"carthago/backend/internal/store"
)

// scriptedProvider fails the first N calls, then delegates to Stub.
type scriptedProvider struct {
	analyst.Stub
	external bool
	mu       sync.Mutex
	failLeft int
	calls    int
}

func (p *scriptedProvider) Name() string   { return "scripted" }
func (p *scriptedProvider) Model() string  { return "scripted-1" }
func (p *scriptedProvider) External() bool { return p.external }
func (p *scriptedProvider) Complete(ctx context.Context, r analyst.Request) (analyst.Response, error) {
	p.mu.Lock()
	p.calls++
	fail := p.failLeft > 0
	if fail {
		p.failLeft--
	}
	p.mu.Unlock()
	if fail {
		return analyst.Response{}, errors.New("temporary outage")
	}
	return p.Stub.Complete(ctx, r)
}
func (p *scriptedProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// A failed case stays in the database queue and is retried on the timer with exponential
// backoff, with no new session activity required.
func TestEngineRetriesFailedCaseOnTimer(t *testing.T) {
	prov := &scriptedProvider{failLeft: 2}
	h := newHarness(t, false, func(c *Config) {
		var err error
		c.RetryAfter = 10 * time.Minute
		c.RetryMax = time.Hour
		c.Analyst, err = analyst.New(analyst.Config{
			Provider: prov,
			Prompts:  analyst.Prompts{Version: c.Bundle.Manifest.Analyst.PromptVersion, System: c.Bundle.SystemPrompt, Case: c.Bundle.CasePrompt},
			Usage:    nil,
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	s := h.session("s-fail", "p-fail", 1)
	_ = h.st.AddEvidence(ctx, []store.Evidence{{TenantID: "studio", PlayerHash: "p-fail", SessionID: "s-fail", Source: store.SourceClient,
		Rule: "code_patch", Severity: 4, Score: 0.9, Integrity: true, ObservedAt: h.clock()}})

	h.eng.SessionActivity(s, true, h.clock())
	h.flush()

	// Attempt 1 failed: verdict says provider_error, queue row waits 10m.
	if prov.callCount() != 1 {
		t.Fatalf("after first try: %d calls, want 1", prov.callCount())
	}
	v, err := h.st.GetOracleVerdict(ctx, "studio", "s-fail")
	if err != nil || v.Status != store.OracleVerdictUnavailable || v.Reason != analyst.ReasonProvider {
		t.Fatalf("verdict after failure: %+v %v", v, err)
	}
	qc, err := h.st.GetOracleCase(ctx, "studio", "s-fail")
	if err != nil || qc.State != store.OracleCaseWaiting || qc.Attempts != 1 || qc.Reason != analyst.ReasonProvider {
		t.Fatalf("queued case after first failure: %+v %v", qc, err)
	}

	// Before RetryAfter, the timer does not retry.
	h.advance(5 * time.Minute)
	h.flush()
	if prov.callCount() != 1 {
		t.Fatalf("retried before RetryAfter: %d calls", prov.callCount())
	}

	// Past RetryAfter, with NO new session activity, attempt 2 runs and fails; backoff doubles to 20m.
	h.advance(6 * time.Minute)
	h.flush()
	if prov.callCount() != 2 {
		t.Fatalf("did not retry after RetryAfter: %d calls", prov.callCount())
	}
	qc, _ = h.st.GetOracleCase(ctx, "studio", "s-fail")
	if qc.State != store.OracleCaseWaiting || qc.Attempts != 2 {
		t.Fatalf("case after second failure: %+v", qc)
	}

	// 15m later (< 20m backoff): still waiting.
	h.advance(15 * time.Minute)
	h.flush()
	if prov.callCount() != 2 {
		t.Fatalf("did not respect doubled backoff: %d calls", prov.callCount())
	}

	// Past 20m backoff: attempt 3 succeeds, verdict is OK, queue row is done.
	h.advance(6 * time.Minute)
	h.flush()
	if prov.callCount() != 3 {
		t.Fatalf("did not retry after second backoff: %d calls", prov.callCount())
	}
	v, _ = h.st.GetOracleVerdict(ctx, "studio", "s-fail")
	if v.Status != store.OracleVerdictOK || v.CheatType != analyst.TypeTampering {
		t.Fatalf("verdict after recovery: %+v", v)
	}
	qc, _ = h.st.GetOracleCase(ctx, "studio", "s-fail")
	if qc.State != store.OracleCaseDone || qc.Reason != "" {
		t.Fatalf("case after recovery: %+v", qc)
	}
}

// A rate-limited case stays queued and gets an opinion once the studio's hourly window
// has room again, without any new activity on the session.
func TestEngineRetriesRateLimitedCase(t *testing.T) {
	var h *harness
	prov := &countingProvider{}
	h = newHarness(t, false, func(c *Config) {
		var err error
		c.RetryAfter = 20 * time.Minute
		c.Analyst, err = analyst.New(analyst.Config{
			Provider: prov,
			Prompts:  analyst.Prompts{Version: c.Bundle.Manifest.Analyst.PromptVersion, System: c.Bundle.SystemPrompt, Case: c.Bundle.CasePrompt},
			Limits:   analyst.Limits{CasesPerHour: 1, CasesPerDay: 100, TokensPerDay: 100000},
			Now:      c.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	for _, id := range []string{"s-first", "s-second"} {
		s := h.session(id, "p-"+id, 1)
		_ = h.st.AddEvidence(ctx, []store.Evidence{{TenantID: "studio", PlayerHash: "p-" + id, SessionID: id, Source: store.SourceClient,
			Rule: "code_patch", Severity: 4, Score: 0.9, Integrity: true, ObservedAt: h.clock()}})
		h.eng.SessionActivity(s, true, h.clock())
	}
	h.flush()

	// Exactly one got an opinion; the other hit the hourly limit and is waiting to retry.
	okCount, limitedID := 0, ""
	for _, id := range []string{"s-first", "s-second"} {
		v, err := h.st.GetOracleVerdict(ctx, "studio", id)
		if err != nil {
			t.Fatalf("verdict for %s: %v", id, err)
		}
		if v.Status == store.OracleVerdictOK {
			okCount++
		} else if v.Reason == analyst.ReasonRateLimited {
			limitedID = id
		}
	}
	if okCount != 1 || limitedID == "" {
		t.Fatalf("expected 1 ok and 1 rate_limited, got ok=%d limited=%q", okCount, limitedID)
	}
	qc, err := h.st.GetOracleCase(ctx, "studio", limitedID)
	if err != nil || qc.State != store.OracleCaseWaiting || qc.Reason != analyst.ReasonRateLimited {
		t.Fatalf("rate-limited case row: %+v %v", qc, err)
	}

	// An hour later the hourly window is clear: the sweep retries the rate-limited case.
	h.advance(61 * time.Minute)
	h.flush()
	v, err := h.st.GetOracleVerdict(ctx, "studio", limitedID)
	if err != nil || v.Status != store.OracleVerdictOK {
		t.Fatalf("rate-limited case after window cleared: %+v %v", v, err)
	}
	qc, _ = h.st.GetOracleCase(ctx, "studio", limitedID)
	if qc.State != store.OracleCaseDone {
		t.Fatalf("case row after retry: %+v", qc)
	}
}

// Waiting cases in SQLite survive a gateway restart: a new Engine opened on the same
// database picks them up on its timer without any new session events.
func TestEngineQueueSurvivesRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "oracle.db")
	bundleDir := t.TempDir()
	writeTestBundle(t, bundleDir, Thresholds{Watch: 0.2, Review: 0.6})
	bundle, err := LoadBundle(bundleDir)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	started := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now.Add(time.Since(started)) }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	key := []byte("0123456789abcdef0123456789abcdef")
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	start := func(st Store, prov analyst.Provider, reviewLive bool) (*Engine, func()) {
		an, err := analyst.New(analyst.Config{
			Provider: prov,
			Prompts:  analyst.Prompts{Version: bundle.Manifest.Analyst.PromptVersion, System: bundle.SystemPrompt, Case: bundle.CasePrompt},
			Usage:    st,
			Now:      clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		eng, err := New(Config{
			Bundle: bundle, Analyst: an, PseudonymKey: key,
			Settle: 10 * time.Millisecond, EndedAfter: time.Minute, RetryAfter: 10 * time.Minute,
			ReviewLive: reviewLive, Now: clock,
		}, st, quiet)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { eng.Run(ctx); close(done) }()
		return eng, func() { cancel(); <-done }
	}

	ctx := context.Background()
	sq, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Process 1: s-retry fails on the analyst; s-live is still connected so its case waits.
	if err := sq.UpsertDevice(ctx, &store.Device{DeviceID: "dev-1", TenantID: "studio", KeyAlg: 1, PublicKey: []byte("pubkey-1"), FirstSeen: clock(), LastSeen: clock()}); err != nil {
		t.Fatal(err)
	}
	sRetry := store.Session{SessionID: "s-retry", TenantID: "studio", PlayerHash: "p1", DeviceID: "dev-1", State: store.SessionClosed, CreatedAt: clock(), LastHeartbeat: clock(), ExpiresAt: clock().Add(time.Hour)}
	sLive := store.Session{SessionID: "s-live", TenantID: "studio", PlayerHash: "p2", DeviceID: "dev-1", State: store.SessionActive, CreatedAt: clock(), LastHeartbeat: clock(), ExpiresAt: clock().Add(time.Hour)}
	for _, s := range []store.Session{sRetry, sLive} {
		if err := sq.PutSession(ctx, &s); err != nil {
			t.Fatal(err)
		}
		if err := sq.AddEvidence(ctx, []store.Evidence{{TenantID: "studio", PlayerHash: s.PlayerHash, SessionID: s.SessionID, Source: store.SourceClient,
			Rule: "code_patch", Severity: 4, Score: 0.9, Integrity: true, ObservedAt: clock()}}); err != nil {
			t.Fatal(err)
		}
	}
	eng1, stop1 := start(sq, &scriptedProvider{failLeft: 10}, false)
	eng1.SessionActivity(sRetry, true, clock())
	eng1.SessionActivity(sLive, true, clock())
	fctx, fcancel := context.WithTimeout(ctx, 5*time.Second)
	eng1.Flush(fctx)
	if err := fctx.Err(); err != nil {
		fcancel()
		t.Fatalf("process 1 did not flush: %v", err)
	}
	fcancel()
	stop1()
	// Confirm both cases are persisted in SQLite before closing the database: s-retry
	// failed once and is waiting for backoff; s-live is still waiting for its session to end.
	if c1, err := sq.GetOracleCase(ctx, "studio", "s-retry"); err != nil || c1.State != store.OracleCaseWaiting || c1.Attempts != 1 {
		t.Fatalf("before restart, s-retry case: %+v %v", c1, err)
	}
	if c2, err := sq.GetOracleCase(ctx, "studio", "s-live"); err != nil || c2.State != store.OracleCaseWaiting || c2.Attempts != 0 {
		t.Fatalf("before restart, s-live case: %+v %v", c2, err)
	}
	if err := sq.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen the database in Process 2 with a working analyst. Close s-live and move the
	// clock past RetryAfter. Send NO events to Process 2.
	sq2, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer sq2.Close()
	sLive.State = store.SessionClosed
	if err := sq2.PutSession(ctx, &sLive); err != nil {
		t.Fatal(err)
	}
	// Also put an orphaned queue entry whose session was pruned; the sweep must drop it.
	_, _ = sq2.QueueOracleCase(ctx, &store.OracleCase{TenantID: "studio", SessionID: "s-gone", PlayerHash: "p-gone", DueAt: clock(), CreatedAt: clock()})
	advance(15 * time.Minute)

	eng2, stop2 := start(sq2, analyst.Stub{}, false)
	defer stop2()
	fctx2, fcancel2 := context.WithTimeout(ctx, 5*time.Second)
	eng2.Flush(fctx2)
	if err := fctx2.Err(); err != nil {
		fcancel2()
		t.Fatalf("process 2 did not flush: %v", err)
	}
	fcancel2()

	for _, id := range []string{"s-retry", "s-live"} {
		v, err := sq2.GetOracleVerdict(ctx, "studio", id)
		if err != nil || v.Status != store.OracleVerdictOK {
			t.Fatalf("after restart, %s verdict: %+v %v", id, v, err)
		}
		qc, err := sq2.GetOracleCase(ctx, "studio", id)
		if err != nil || qc.State != store.OracleCaseDone {
			t.Fatalf("after restart, %s case: %+v %v", id, qc, err)
		}
	}
	if _, err := sq2.GetOracleCase(ctx, "studio", "s-gone"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("orphaned case was not deleted: %v", err)
	}
}

// A case that keeps failing past CaseMaxAge is marked gave_up and stops being retried.
func TestEngineGivesUpAfterMaxAge(t *testing.T) {
	prov := &scriptedProvider{failLeft: 100}
	h := newHarness(t, false, func(c *Config) {
		var err error
		c.RetryAfter = 10 * time.Minute
		c.RetryMax = 20 * time.Minute
		c.CaseMaxAge = 45 * time.Minute
		c.Analyst, err = analyst.New(analyst.Config{
			Provider: prov,
			Prompts:  analyst.Prompts{Version: c.Bundle.Manifest.Analyst.PromptVersion, System: c.Bundle.SystemPrompt, Case: c.Bundle.CasePrompt},
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	s := h.session("s-old", "p-old", 1)
	_ = h.st.AddEvidence(ctx, []store.Evidence{{TenantID: "studio", PlayerHash: "p-old", SessionID: "s-old", Source: store.SourceClient,
		Rule: "code_patch", Severity: 4, Score: 0.9, Integrity: true, ObservedAt: h.clock()}})
	h.eng.SessionActivity(s, true, h.clock())
	h.flush()

	h.advance(11 * time.Minute)
	h.flush()
	h.advance(21 * time.Minute)
	h.flush()
	h.advance(21 * time.Minute)
	h.flush()

	qc, err := h.st.GetOracleCase(ctx, "studio", "s-old")
	if err != nil || qc.State != store.OracleCaseGaveUp {
		t.Fatalf("case should be gave_up: %+v %v", qc, err)
	}
	calls := prov.callCount()
	h.advance(24 * time.Hour)
	h.flush()
	if prov.callCount() != calls {
		t.Fatalf("retried after giving up: %d -> %d", calls, prov.callCount())
	}
}

// A tenant that has not opted in to an external analyst gets an external_not_allowed
// verdict record on disk, nothing is sent to the provider, and the case is not retried.
func TestEngineStoresExternalNotAllowed(t *testing.T) {
	var sent atomic.Int32
	prov := &scriptedProvider{external: true}
	h := newHarness(t, false, func(c *Config) {
		var err error
		c.Analyst, err = analyst.New(analyst.Config{
			Provider:        &spyExternalProvider{scriptedProvider: prov, sent: &sent},
			Prompts:         analyst.Prompts{Version: c.Bundle.Manifest.Analyst.PromptVersion, System: c.Bundle.SystemPrompt, Case: c.Bundle.CasePrompt},
			ExternalTenants: map[string]bool{"opted-in": true},
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	// studio is NOT opted in.
	sNo := h.session("s-no", "p-no", 1)
	_ = h.st.AddEvidence(ctx, []store.Evidence{{TenantID: "studio", PlayerHash: "p-no", SessionID: "s-no", Source: store.SourceClient,
		Rule: "code_patch", Severity: 4, Score: 0.9, Integrity: true, ObservedAt: h.clock()}})
	h.eng.MatchFinished("studio", "m1", []pipeline.MatchPlayer{{Session: sNo, Slot: 1, Stats: cheaterStats()}}, h.clock())

	// opted-in IS opted in.
	sYes := store.Session{SessionID: "s-yes", TenantID: "opted-in", PlayerHash: "p-yes", TrustLevel: 1, State: store.SessionActive, CreatedAt: h.clock(), LastHeartbeat: h.clock()}
	_ = h.st.PutSession(ctx, &sYes)
	_ = h.st.AddEvidence(ctx, []store.Evidence{{TenantID: "opted-in", PlayerHash: "p-yes", SessionID: "s-yes", Source: store.SourceClient,
		Rule: "code_patch", Severity: 4, Score: 0.9, Integrity: true, ObservedAt: h.clock()}})
	h.eng.SessionActivity(sYes, true, h.clock())
	h.flush()

	if sent.Load() != 1 {
		t.Fatalf("external provider calls = %d, want 1 (opted-in tenant only)", sent.Load())
	}
	vNo, err := h.st.GetOracleVerdict(ctx, "studio", "s-no")
	if err != nil || vNo.Status != store.OracleVerdictUnavailable || vNo.Reason != analyst.ReasonNotOptedIn {
		t.Fatalf("non-opted-in tenant verdict: %+v %v", vNo, err)
	}
	qcNo, err := h.st.GetOracleCase(ctx, "studio", "s-no")
	if err != nil || qcNo.State != store.OracleCaseDone || qcNo.Reason != analyst.ReasonNotOptedIn {
		t.Fatalf("non-opted-in tenant case: %+v %v", qcNo, err)
	}
	vYes, err := h.st.GetOracleVerdict(ctx, "opted-in", "s-yes")
	if err != nil || vYes.Status != store.OracleVerdictOK {
		t.Fatalf("opted-in tenant verdict: %+v %v", vYes, err)
	}
}

type spyExternalProvider struct {
	*scriptedProvider
	sent *atomic.Int32
}

func (p *spyExternalProvider) Complete(ctx context.Context, r analyst.Request) (analyst.Response, error) {
	p.sent.Add(1)
	return p.scriptedProvider.Complete(ctx, r)
}

// A flood of low-severity findings (> 500) must not push an earlier high/critical finding
// out of scoring or out of the analyst's case file: severity comes before recency.
func TestEngineSelectsFindingsBySeverityBeforeRecency(t *testing.T) {
	h := newHarness(t, true, nil)
	ctx := context.Background()
	s := h.session("s-flood", "p-flood", 2)
	// First: one critical tampering finding at t0.
	t0 := h.clock()
	if err := h.st.AddEvidence(ctx, []store.Evidence{{
		TenantID: "studio", PlayerHash: "p-flood", SessionID: "s-flood",
		Source: store.SourceClient, Rule: "code_patch", Severity: 4, Score: 0.95,
		Integrity: true, Summary: "early critical patch", ObservedAt: t0,
	}}); err != nil {
		t.Fatal(err)
	}
	// Then flood 550 newer low-severity findings, exceeding the 500-row cap.
	flood := make([]store.Evidence, 550)
	for i := range flood {
		flood[i] = store.Evidence{
			TenantID: "studio", PlayerHash: "p-flood", SessionID: "s-flood",
			Source: store.SourceClient, Rule: "overlay_window", Severity: 1, Score: 0.1,
			ObservedAt: t0.Add(time.Duration(i+1) * time.Millisecond),
		}
	}
	if err := h.st.AddEvidence(ctx, flood); err != nil {
		t.Fatal(err)
	}

	h.eng.SessionActivity(s, true, t0.Add(time.Second))
	h.flush()

	sc, err := h.st.GetOracleScore(ctx, "studio", "s-flood")
	if err != nil || sc.Band != store.OracleBandReview {
		t.Fatalf("score after low-severity flood: %+v %v (expected review band)", sc, err)
	}
	v, err := h.st.GetOracleVerdict(ctx, "studio", "s-flood")
	if err != nil || v.Status != store.OracleVerdictOK || v.CheatType != analyst.TypeTampering {
		t.Fatalf("verdict after low-severity flood: %+v %v (expected client_tampering)", v, err)
	}
}
