// Package jobs runs durable, transactional background jobs on PostgreSQL via River
// (river + riverpgxv5). State transitions that originate work (Oracle scoring/case
// queueing, delayed or shadow-pool ban creation, and optional ban lifecycle webhooks)
// insert their River jobs inside the same PostgreSQL transaction via InsertTx.
package jobs

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"carthago/backend/internal/store"
)

const (
	QueueDefault     = river.QueueDefault
	QueueOracle      = "oracle"
	QueueMaintenance = "maintenance"
)

// activeUniqueStates deduplicates jobs while an instance is still queued, scheduled,
// running, or retrying, while allowing a fresh job to be enqueued once a previous run
// has completed (for example when new evidence arrives for a previously reviewed session).
var activeUniqueStates = []rivertype.JobState{
	rivertype.JobStateAvailable,
	rivertype.JobStatePending,
	rivertype.JobStateRunning,
	rivertype.JobStateRetryable,
	rivertype.JobStateScheduled,
}

// OracleProcessor is implemented by *oracle.Engine.
type OracleProcessor interface {
	ProcessCase(ctx context.Context, tenant, sessionID string) (snooze time.Duration, requeue bool, err error)
}

// BanEnforcer is implemented by *bans.Service.
type BanEnforcer interface {
	ApplyDue(ctx context.Context, tenant string, id int64, playerHash, deviceID string)
	LandDue(ctx context.Context, tenant string, id int64) error
	Sweep(ctx context.Context) int
}

// RetentionFunc runs one periodic retention pruning pass.
type RetentionFunc func(ctx context.Context, retentionDays, batchSize int) error

// HygieneFunc runs one periodic empty-session / expired-ticket hygiene pass.
type HygieneFunc func(ctx context.Context, emptyAge time.Duration, batchSize int) error

// BanWebhookFunc delivers one durable ban lifecycle notification (ban.created, ban.lifted).
type BanWebhookFunc func(ctx context.Context, ev BanWebhookArgs) error

// Config controls River worker concurrency, shutdown timing, and periodic maintenance jobs.
type Config struct {
	Logger *slog.Logger
	// SoftStopTimeout gives running jobs time to finish gracefully before River cancels
	// their contexts. Default 10s.
	SoftStopTimeout time.Duration
	// FetchPollInterval overrides River's job polling interval (useful for fast tests).
	FetchPollInterval time.Duration
	// OracleWorkers bounds concurrent Oracle analyst jobs (default 2).
	OracleWorkers int
	// DefaultWorkers bounds concurrent ban-enforcement and webhook jobs (default 8).
	DefaultWorkers int

	// Periodic maintenance schedules. Zero disables the corresponding periodic job.
	ShadowSweepEvery time.Duration
	RetentionDays    int
	RetentionEvery   time.Duration
	RetentionBatch   int
	HygieneAge       time.Duration
	HygieneEvery     time.Duration
	HygieneBatch     int

	OnRetention  RetentionFunc
	OnHygiene    HygieneFunc
	OnBanWebhook BanWebhookFunc
}

// OracleReviewArgs runs one Oracle analyst review for a queued session case.
type OracleReviewArgs struct {
	TenantID  string `json:"tenant_id" river:"unique"`
	SessionID string `json:"session_id" river:"unique"`
}

func (OracleReviewArgs) Kind() string { return "oracle_review" }

func (OracleReviewArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       QueueOracle,
		MaxAttempts: 25,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: activeUniqueStates,
		},
	}
}

// BanEnforceArgs applies a delayed or shadow-pool ban at its EffectiveAt timestamp.
type BanEnforceArgs struct {
	TenantID   string `json:"tenant_id" river:"unique"`
	BanID      int64  `json:"ban_id" river:"unique"`
	PlayerHash string `json:"player_hash"`
	DeviceID   string `json:"device_id"`
	Shadow     bool   `json:"shadow"`
}

func (BanEnforceArgs) Kind() string { return "ban_enforce" }

func (BanEnforceArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       QueueDefault,
		MaxAttempts: 10,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: activeUniqueStates,
		},
	}
}

// ShadowSweepArgs sweeps any shadow-pool bans whose period has elapsed.
type ShadowSweepArgs struct{}

func (ShadowSweepArgs) Kind() string { return "shadow_sweep" }

func (ShadowSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       QueueDefault,
		MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{
			ByQueue: true,
			ByState: activeUniqueStates,
		},
	}
}

// RetentionPruneArgs runs one bounded retention pass (store.PruneBefore).
type RetentionPruneArgs struct {
	RetentionDays int `json:"retention_days"`
	BatchSize     int `json:"batch_size"`
}

func (RetentionPruneArgs) Kind() string { return "retention_prune" }

func (RetentionPruneArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       QueueMaintenance,
		MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{
			ByQueue: true,
			ByState: activeUniqueStates,
		},
	}
}

// HygienePruneArgs runs one bounded empty-session and expired-ticket hygiene pass.
type HygienePruneArgs struct {
	EmptyAgeSeconds int64 `json:"empty_age_seconds"`
	BatchSize       int   `json:"batch_size"`
}

func (HygienePruneArgs) Kind() string { return "hygiene_prune" }

func (HygienePruneArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       QueueMaintenance,
		MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{
			ByQueue: true,
			ByState: activeUniqueStates,
		},
	}
}

// BanWebhookArgs delivers a durable ban lifecycle notification (ban.created / ban.lifted).
type BanWebhookArgs struct {
	Event       string `json:"event"`
	TenantID    string `json:"tenant_id"`
	BanID       int64  `json:"ban_id"`
	Ref         string `json:"ref"`
	PlayerHash  string `json:"player_hash"`
	DeviceID    string `json:"device_id,omitempty"`
	Rule        string `json:"rule,omitempty"`
	BannedBy    string `json:"banned_by,omitempty"`
	Shadow      bool   `json:"shadow,omitempty"`
	EffectiveMs int64  `json:"effective_ms,omitempty"`
	ExpiresMs   int64  `json:"expires_ms,omitempty"`
}

func (BanWebhookArgs) Kind() string { return "ban_webhook" }

func (BanWebhookArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       QueueDefault,
		MaxAttempts: 10,
	}
}

// Runner owns the River client and transactional enqueue methods for one gateway process.
type Runner struct {
	pg     *store.Postgres
	client *river.Client[pgx.Tx]
	log    *slog.Logger

	mu         sync.RWMutex
	oracle     OracleProcessor
	bans       BanEnforcer
	retention  RetentionFunc
	hygiene    HygieneFunc
	banWebhook BanWebhookFunc

	startMu sync.Mutex
	started bool
	stopped bool
}

// New creates a River-backed job runner attached to pg's connection pool and schema.
// Call Start(ctx) once handlers (SetOracle, SetBans) are wired, and Stop(ctx) before
// closing pg.
func New(pg *store.Postgres, cfg Config) (*Runner, error) {
	if pg == nil {
		return nil, fmt.Errorf("jobs: postgres store is required")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.SoftStopTimeout <= 0 {
		cfg.SoftStopTimeout = 10 * time.Second
	}
	if cfg.OracleWorkers <= 0 {
		cfg.OracleWorkers = 2
	}
	if cfg.DefaultWorkers <= 0 {
		cfg.DefaultWorkers = 8
	}
	if cfg.RetentionBatch <= 0 {
		cfg.RetentionBatch = 500
	}
	if cfg.HygieneBatch <= 0 {
		cfg.HygieneBatch = 500
	}

	r := &Runner{
		pg:         pg,
		log:        log,
		retention:  cfg.OnRetention,
		hygiene:    cfg.OnHygiene,
		banWebhook: cfg.OnBanWebhook,
	}

	workers := river.NewWorkers()
	river.AddWorker(workers, &oracleReviewWorker{r: r})
	river.AddWorker(workers, &banEnforceWorker{r: r})
	river.AddWorker(workers, &shadowSweepWorker{r: r})
	river.AddWorker(workers, &retentionPruneWorker{r: r})
	river.AddWorker(workers, &hygienePruneWorker{r: r})
	river.AddWorker(workers, &banWebhookWorker{r: r})

	var periodic []*river.PeriodicJob
	if cfg.ShadowSweepEvery > 0 {
		periodic = append(periodic, river.NewPeriodicJob(
			river.PeriodicInterval(cfg.ShadowSweepEvery),
			func() (river.JobArgs, *river.InsertOpts) {
				return ShadowSweepArgs{}, nil
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		))
	}
	if cfg.RetentionDays > 0 && cfg.RetentionEvery > 0 {
		days, batch := cfg.RetentionDays, cfg.RetentionBatch
		periodic = append(periodic, river.NewPeriodicJob(
			river.PeriodicInterval(cfg.RetentionEvery),
			func() (river.JobArgs, *river.InsertOpts) {
				return RetentionPruneArgs{RetentionDays: days, BatchSize: batch}, nil
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		))
	}
	if cfg.HygieneAge > 0 && cfg.HygieneEvery > 0 {
		ageSec, batch := int64(cfg.HygieneAge/time.Second), cfg.HygieneBatch
		if ageSec <= 0 {
			ageSec = 1
		}
		periodic = append(periodic, river.NewPeriodicJob(
			river.PeriodicInterval(cfg.HygieneEvery),
			func() (river.JobArgs, *river.InsertOpts) {
				return HygienePruneArgs{EmptyAgeSeconds: ageSec, BatchSize: batch}, nil
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		))
	}

	rcfg := &river.Config{
		Logger:          log.With("component", "river"),
		Schema:          pg.Schema(),
		Workers:         workers,
		PeriodicJobs:    periodic,
		SoftStopTimeout: cfg.SoftStopTimeout,
		Queues: map[string]river.QueueConfig{
			QueueDefault:     {MaxWorkers: cfg.DefaultWorkers},
			QueueOracle:      {MaxWorkers: cfg.OracleWorkers},
			QueueMaintenance: {MaxWorkers: 1},
		},
	}
	if cfg.FetchPollInterval > 0 {
		rcfg.FetchPollInterval = cfg.FetchPollInterval
		if cfg.FetchPollInterval < 100*time.Millisecond {
			rcfg.FetchCooldown = cfg.FetchPollInterval
		}
	}

	client, err := river.NewClient(riverpgxv5.New(pg.Pool()), rcfg)
	if err != nil {
		return nil, fmt.Errorf("jobs: create river client: %w", err)
	}
	r.client = client
	return r, nil
}

// Client exposes the underlying River client for inspection and testing.
func (r *Runner) Client() *river.Client[pgx.Tx] { return r.client }

// SetOracle wires the Oracle engine that processes OracleReviewArgs jobs.
func (r *Runner) SetOracle(o OracleProcessor) {
	r.mu.Lock()
	r.oracle = o
	r.mu.Unlock()
}

// SetBans wires the ban service that processes BanEnforceArgs and ShadowSweepArgs jobs.
func (r *Runner) SetBans(b BanEnforcer) {
	r.mu.Lock()
	r.bans = b
	r.mu.Unlock()
}

// Start begins River job fetching, periodic scheduling, and worker execution.
func (r *Runner) Start(ctx context.Context) error {
	r.startMu.Lock()
	defer r.startMu.Unlock()
	if r.started {
		return nil
	}
	if err := r.client.Start(ctx); err != nil {
		return fmt.Errorf("jobs: start river: %w", err)
	}
	r.started = true
	return nil
}

// Stop gracefully drains River workers and stops all background goroutines. Safe to call
// even if Start was never called or Stop was already called.
func (r *Runner) Stop(ctx context.Context) error {
	r.startMu.Lock()
	if !r.started || r.stopped {
		r.startMu.Unlock()
		return nil
	}
	r.stopped = true
	r.startMu.Unlock()

	if err := r.client.Stop(ctx); err != nil {
		cancelCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = r.client.StopAndCancel(cancelCtx)
		return err
	}
	return nil
}

// PutOracleScoreAndEnqueueCase atomically stores the Oracle score, upserts oracle_cases,
// and inserts a River OracleReviewArgs job inside one PostgreSQL transaction.
func (r *Runner) PutOracleScoreAndEnqueueCase(ctx context.Context, score *store.OracleScore, c *store.OracleCase) error {
	tx, err := r.pg.Pool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := r.pg.PutOracleScoreAndQueueCaseTx(ctx, tx, score, c); err != nil {
		return err
	}
	opts := &river.InsertOpts{}
	if !c.DueAt.IsZero() {
		opts.ScheduledAt = c.DueAt
	}
	if _, err := r.client.InsertTx(ctx, tx, OracleReviewArgs{
		TenantID:  c.TenantID,
		SessionID: c.SessionID,
	}, opts); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// EnqueueOracleCase ensures a River OracleReviewArgs job exists for an existing case.
func (r *Runner) EnqueueOracleCase(ctx context.Context, tenant, sessionID string, dueAt time.Time) error {
	opts := &river.InsertOpts{}
	if !dueAt.IsZero() {
		opts.ScheduledAt = dueAt
	}
	_, err := r.client.Insert(ctx, OracleReviewArgs{
		TenantID:  tenant,
		SessionID: sessionID,
	}, opts)
	return err
}

// AddBanAndEnqueue atomically persists a ban row and inserts any scheduled enforcement
// job (delayed or shadow-pool ban) plus an optional ban.created webhook job inside one
// PostgreSQL transaction.
func (r *Runner) AddBanAndEnqueue(ctx context.Context, b *store.Ban) error {
	tx, err := r.pg.Pool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := r.pg.AddBanTx(ctx, tx, b); err != nil {
		return err
	}
	if b.Shadow || b.EffectiveAt.After(b.BannedAt) {
		if _, err := r.client.InsertTx(ctx, tx, BanEnforceArgs{
			TenantID:   b.TenantID,
			BanID:      b.ID,
			PlayerHash: b.PlayerHash,
			DeviceID:   b.DeviceID,
			Shadow:     b.Shadow,
		}, &river.InsertOpts{
			ScheduledAt: b.EffectiveAt,
		}); err != nil {
			return err
		}
	}
	r.mu.RLock()
	hasWebhook := r.banWebhook != nil
	r.mu.RUnlock()
	if hasWebhook {
		if _, err := r.client.InsertTx(ctx, tx, banWebhookArgs("ban.created", b), nil); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// EnqueueBanEnforce inserts a deduplicated BanEnforceArgs job for a pending ban found on startup.
func (r *Runner) EnqueueBanEnforce(ctx context.Context, b *store.Ban) error {
	_, err := r.client.Insert(ctx, BanEnforceArgs{
		TenantID:   b.TenantID,
		BanID:      b.ID,
		PlayerHash: b.PlayerHash,
		DeviceID:   b.DeviceID,
		Shadow:     b.Shadow,
	}, &river.InsertOpts{
		ScheduledAt: b.EffectiveAt,
	})
	return err
}

// EnqueueBanLifecycle enqueues a durable ban lifecycle notification when a webhook handler
// is configured.
func (r *Runner) EnqueueBanLifecycle(ctx context.Context, event string, b *store.Ban) error {
	r.mu.RLock()
	hasWebhook := r.banWebhook != nil
	r.mu.RUnlock()
	if !hasWebhook {
		return nil
	}
	_, err := r.client.Insert(ctx, banWebhookArgs(event, b), nil)
	return err
}

func banWebhookArgs(event string, b *store.Ban) BanWebhookArgs {
	var eff, exp int64
	if !b.EffectiveAt.IsZero() {
		eff = b.EffectiveAt.UnixMilli()
	}
	if !b.ExpiresAt.IsZero() {
		exp = b.ExpiresAt.UnixMilli()
	}
	return BanWebhookArgs{
		Event:       event,
		TenantID:    b.TenantID,
		BanID:       b.ID,
		Ref:         b.Ref,
		PlayerHash:  b.PlayerHash,
		DeviceID:    b.DeviceID,
		Rule:        b.Rule,
		BannedBy:    b.BannedBy,
		Shadow:      b.Shadow,
		EffectiveMs: eff,
		ExpiresMs:   exp,
	}
}

type oracleReviewWorker struct {
	river.WorkerDefaults[OracleReviewArgs]
	r *Runner
}

func (w *oracleReviewWorker) Work(ctx context.Context, job *river.Job[OracleReviewArgs]) error {
	w.r.mu.RLock()
	o := w.r.oracle
	w.r.mu.RUnlock()
	if o == nil {
		return nil
	}
	snooze, requeue, err := o.ProcessCase(ctx, job.Args.TenantID, job.Args.SessionID)
	if err != nil {
		return err
	}
	if requeue {
		return river.JobSnooze(0)
	}
	if snooze > 0 {
		return river.JobSnooze(snooze)
	}
	return nil
}

type banEnforceWorker struct {
	river.WorkerDefaults[BanEnforceArgs]
	r *Runner
}

func (w *banEnforceWorker) Work(ctx context.Context, job *river.Job[BanEnforceArgs]) error {
	w.r.mu.RLock()
	b := w.r.bans
	w.r.mu.RUnlock()
	if b == nil {
		return nil
	}
	if job.Args.Shadow {
		return b.LandDue(ctx, job.Args.TenantID, job.Args.BanID)
	}
	b.ApplyDue(ctx, job.Args.TenantID, job.Args.BanID, job.Args.PlayerHash, job.Args.DeviceID)
	return nil
}

type shadowSweepWorker struct {
	river.WorkerDefaults[ShadowSweepArgs]
	r *Runner
}

func (w *shadowSweepWorker) Work(ctx context.Context, _ *river.Job[ShadowSweepArgs]) error {
	w.r.mu.RLock()
	b := w.r.bans
	w.r.mu.RUnlock()
	if b == nil {
		return nil
	}
	b.Sweep(ctx)
	return nil
}

type retentionPruneWorker struct {
	river.WorkerDefaults[RetentionPruneArgs]
	r *Runner
}

func (w *retentionPruneWorker) Work(ctx context.Context, job *river.Job[RetentionPruneArgs]) error {
	w.r.mu.RLock()
	fn := w.r.retention
	w.r.mu.RUnlock()
	if fn == nil || job.Args.RetentionDays <= 0 {
		return nil
	}
	return fn(ctx, job.Args.RetentionDays, job.Args.BatchSize)
}

type hygienePruneWorker struct {
	river.WorkerDefaults[HygienePruneArgs]
	r *Runner
}

func (w *hygienePruneWorker) Work(ctx context.Context, job *river.Job[HygienePruneArgs]) error {
	w.r.mu.RLock()
	fn := w.r.hygiene
	w.r.mu.RUnlock()
	if fn == nil || job.Args.EmptyAgeSeconds <= 0 {
		return nil
	}
	return fn(ctx, time.Duration(job.Args.EmptyAgeSeconds)*time.Second, job.Args.BatchSize)
}

type banWebhookWorker struct {
	river.WorkerDefaults[BanWebhookArgs]
	r *Runner
}

func (w *banWebhookWorker) Work(ctx context.Context, job *river.Job[BanWebhookArgs]) error {
	w.r.mu.RLock()
	fn := w.r.banWebhook
	w.r.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx, job.Args)
}
