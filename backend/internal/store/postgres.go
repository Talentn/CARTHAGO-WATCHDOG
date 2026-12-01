package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"

	"carthago/backend/migrations"
)

// Postgres is the PostgreSQL store backed by pgx/v5 (pgxpool).
type Postgres struct {
	pool   *pgxpool.Pool
	dsn    string
	schema string
	auth   pgAuth
}

// PostgresOption configures OpenPostgres.
type PostgresOption func(*pgOpenOptions)

type pgOpenOptions struct {
	keyDir       string
	maxConns     int32
	skipRiverMig bool
}

// WithKeyDir loads dashboard-secret.key from dir (if present) so dashboard audit writes
// carry this gateway's HMAC seal.
func WithKeyDir(dir string) PostgresOption {
	return func(o *pgOpenOptions) { o.keyDir = dir }
}

// WithMaxConns sets the pgxpool MaxConns cap (defaults to 20).
func WithMaxConns(n int32) PostgresOption {
	return func(o *pgOpenOptions) { o.maxConns = n }
}

// OpenPostgres connects to PostgreSQL, runs Carthago and River migrations under a
// schema-scoped advisory lock, and returns a ready store.
func OpenPostgres(ctx context.Context, dsn string, opts ...PostgresOption) (*Postgres, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("database URL is required (set CARTHAGO_DATABASE_URL, -database-url-file, or -database-url)")
	}
	var opt pgOpenOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&opt)
		}
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if opt.maxConns > 0 {
		cfg.MaxConns = opt.maxConns
	} else if cfg.MaxConns <= 0 {
		cfg.MaxConns = 20
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	var schema string
	if err := pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		pool.Close()
		return nil, fmt.Errorf("current_schema: %w", err)
	}
	if schema == "" {
		schema = "public"
	}
	if err := migratePostgres(ctx, pool, schema, !opt.skipRiverMig); err != nil {
		pool.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	s := &Postgres{pool: pool, dsn: dsn, schema: schema}
	if opt.keyDir != "" {
		key, err := ReadDashboardKey(opt.keyDir)
		if err != nil {
			pool.Close()
			return nil, err
		}
		if key != nil {
			s.SetAuditSeal(AuditSealFromKey(key))
		}
	}
	return s, nil
}

// Pool exposes the underlying pgxpool.Pool for transactional River job orchestration.
func (s *Postgres) Pool() *pgxpool.Pool { return s.pool }

// Schema returns the PostgreSQL schema this store operates in.
func (s *Postgres) Schema() string { return s.schema }

// DSN returns the connection string used to open this store.
func (s *Postgres) DSN() string { return s.dsn }

const createSchemaMigrationsPG = `CREATE TABLE IF NOT EXISTS schema_migrations (
	number     INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_ms BIGINT NOT NULL
)`

func migratePostgres(ctx context.Context, pool *pgxpool.Pool, schema string, migrateRiver bool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()

	// Serialize schema migrations per schema across concurrent processes.
	lockKey := "carthago_migrate:" + schema
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, lockKey)
	}()

	if _, err := conn.Exec(ctx, createSchemaMigrationsPG); err != nil {
		return err
	}
	known := make(map[int]bool, len(migrations.Postgres))
	for _, m := range migrations.Postgres {
		known[m.Number] = true
	}
	applied, err := readAppliedMigrationsPG(ctx, conn)
	if err != nil {
		return err
	}
	var unknown []string
	for n, name := range applied {
		if !known[n] {
			unknown = append(unknown, fmt.Sprintf("%d_%s", n, name))
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("database has migrations newer than this gateway understands (%s); upgrade the gateway or restore a matching database", strings.Join(unknown, ", "))
	}
	for _, m := range migrations.Postgres {
		if _, ok := applied[m.Number]; ok {
			continue
		}
		if err := applyMigrationPG(ctx, conn, m); err != nil {
			return err
		}
	}
	if migrateRiver {
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		migrator, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{
			Schema: schema,
			Logger: quiet,
		})
		if err != nil {
			return fmt.Errorf("river migrator: %w", err)
		}
		if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
			return fmt.Errorf("river migrate: %w", err)
		}
	}
	return nil
}

func readAppliedMigrationsPG(ctx context.Context, conn *pgxpool.Conn) (map[int]string, error) {
	rows, err := conn.Query(ctx, `SELECT number, name FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]string{}
	for rows.Next() {
		var n int
		var name string
		if err := rows.Scan(&n, &name); err != nil {
			return nil, err
		}
		out[n] = name
	}
	return out, rows.Err()
}

func applyMigrationPG(ctx context.Context, conn *pgxpool.Conn, m migrations.Migration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var have int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE number = $1`, m.Number).Scan(&have); err != nil {
		return err
	}
	if have > 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, m.SQL); err != nil {
		return fmt.Errorf("migration %04d_%s: %w", m.Number, m.Name, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (number, name, applied_ms) VALUES ($1, $2, $3)`,
		m.Number, m.Name, time.Now().UnixMilli()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

func (s *Postgres) GetDevice(ctx context.Context, id string) (*Device, error) {
	d := Device{DeviceID: id}
	var first, last int64
	err := s.pool.QueryRow(ctx, `SELECT tenant_id, key_alg, public_key, ak_public, ek_public_sha256, ek_cert_matches, ek_chain, ek_chain_root, bound_via, first_seen_ms, last_seen_ms
		FROM devices WHERE device_id = $1`, id).
		Scan(&d.TenantID, &d.KeyAlg, &d.PublicKey, &d.AKPublic, &d.EKPublicSHA256, &d.EKCertMatches, &d.EKChain, &d.EKChainRoot, &d.BoundVia, &first, &last)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.FirstSeen, d.LastSeen = fromMS(first), fromMS(last)
	return &d, nil
}

func (s *Postgres) UpsertDevice(ctx context.Context, d *Device) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO devices (device_id, tenant_id, key_alg, public_key, ak_public, ek_public_sha256, ek_cert_matches, ek_chain, ek_chain_root, bound_via, first_seen_ms, last_seen_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (device_id) DO UPDATE SET ak_public = excluded.ak_public, ek_public_sha256 = excluded.ek_public_sha256,
			ek_cert_matches = excluded.ek_cert_matches, ek_chain = excluded.ek_chain, ek_chain_root = excluded.ek_chain_root,
			bound_via = excluded.bound_via, last_seen_ms = excluded.last_seen_ms`,
		d.DeviceID, d.TenantID, d.KeyAlg, d.PublicKey, d.AKPublic, d.EKPublicSHA256, d.EKCertMatches, d.EKChain, d.EKChainRoot, d.BoundVia, ms(d.FirstSeen), ms(d.LastSeen))
	return err
}

func (s *Postgres) PutSession(ctx context.Context, x *Session) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO sessions (session_id, tenant_id, player_hash, device_id, trust_level, attest_flags, state, kick_reason, created_ms, expires_ms, last_heartbeat_ms, heartbeats, player_bound)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (session_id) DO UPDATE SET state = excluded.state, kick_reason = excluded.kick_reason, expires_ms = excluded.expires_ms,
			last_heartbeat_ms = excluded.last_heartbeat_ms, heartbeats = excluded.heartbeats, trust_level = excluded.trust_level, attest_flags = excluded.attest_flags`,
		x.SessionID, x.TenantID, x.PlayerHash, x.DeviceID, x.TrustLevel, int64(x.AttestFlags), string(x.State), x.KickReason, // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
		ms(x.CreatedAt), ms(x.ExpiresAt), ms(x.LastHeartbeat), int64(x.Heartbeats), x.Bound) // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
	return err
}

func (s *Postgres) SpendTicket(ctx context.Context, tenant, nonce string, expires, now time.Time) (bool, error) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM spent_tickets WHERE expires_ms < $1`, ms(now)); err != nil {
		return false, err
	}
	res, err := s.pool.Exec(ctx, `INSERT INTO spent_tickets (tenant_id, nonce, expires_ms) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, tenant, nonce, ms(expires))
	if err != nil {
		return false, err
	}
	return res.RowsAffected() == 1, nil
}

func (s *Postgres) GetSession(ctx context.Context, id string) (*Session, error) {
	x := Session{SessionID: id}
	var flags, hb, created, expires, last int64
	var state string
	err := s.pool.QueryRow(ctx, `SELECT tenant_id, player_hash, device_id, trust_level, attest_flags, state, kick_reason, created_ms, expires_ms, last_heartbeat_ms, heartbeats, player_bound
		FROM sessions WHERE session_id = $1`, id).
		Scan(&x.TenantID, &x.PlayerHash, &x.DeviceID, &x.TrustLevel, &flags, &state, &x.KickReason, &created, &expires, &last, &hb, &x.Bound)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	x.AttestFlags, x.Heartbeats, x.State = uint64(flags), uint64(hb), SessionState(state) // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
	x.CreatedAt, x.ExpiresAt, x.LastHeartbeat = fromMS(created), fromMS(expires), fromMS(last)
	return &x, nil
}

// ActiveSessions returns every session the database holds as active, for all tenants:
// what a gateway reads back when it starts (gateway.Manager.Recover).
func (s *Postgres) ActiveSessions(ctx context.Context) ([]Session, error) {
	rows, err := s.pool.Query(ctx, `SELECT session_id, tenant_id, player_hash, device_id, trust_level, attest_flags, kick_reason, created_ms, expires_ms, last_heartbeat_ms, heartbeats, player_bound
		FROM sessions WHERE state = $1 ORDER BY created_ms`, string(SessionActive))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		x := Session{State: SessionActive}
		var flags, hb, created, expires, last int64
		if err := rows.Scan(&x.SessionID, &x.TenantID, &x.PlayerHash, &x.DeviceID, &x.TrustLevel, &flags, &x.KickReason, &created, &expires, &last, &hb, &x.Bound); err != nil {
			return nil, err
		}
		x.AttestFlags, x.Heartbeats = uint64(flags), uint64(hb) // #nosec G115 -- both were stored from a uint64 as its bit pattern (PutSession)
		x.CreatedAt, x.ExpiresAt, x.LastHeartbeat = fromMS(created), fromMS(expires), fromMS(last)
		out = append(out, x)
	}
	return out, rows.Err()
}

// Ping reports whether the database answers a query: the gateway's readiness check.
func (s *Postgres) Ping(ctx context.Context) error {
	var one int
	return s.pool.QueryRow(ctx, `SELECT 1`).Scan(&one)
}

func (s *Postgres) AddAttestation(ctx context.Context, a *Attestation) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO attestations (session_id, device_id, verified_ms, quote_ok, secure_boot, hvci, dma_protection, test_signing, kernel_debug, boot_debug, code_integrity, ranked_policy, failures)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		a.SessionID, a.DeviceID, ms(a.VerifiedAt), a.QuoteOK, a.SecureBoot, a.HVCI, a.DMAProtection, a.TestSigning, a.KernelDebug, a.BootDebug, a.CodeIntegrity, a.RankedPolicy, a.Failures)
	return err
}

func (s *Postgres) Close() error {
	s.pool.Close()
	return nil
}

// pgAuth holds dashboard audit-sealing state kept in memory beside the pool.
type pgAuth struct {
	mu   sync.RWMutex
	seal func(string) string
}

var (
	_ Store           = (*Postgres)(nil)
	_ AuthStore       = (*Postgres)(nil)
	_ BanStore        = (*Postgres)(nil)
	_ CheatStore      = (*Postgres)(nil)
	_ DriverStore     = (*Postgres)(nil)
	_ EconomyStore    = (*Postgres)(nil)
	_ EvidenceStore   = (*Postgres)(nil)
	_ GameplayStore   = (*Postgres)(nil)
	_ OracleStore     = (*Postgres)(nil)
	_ ReplayStore     = (*Postgres)(nil)
	_ ReportStore     = (*Postgres)(nil)
	_ SDKStore        = (*Postgres)(nil)
	_ ToxicityStore   = (*Postgres)(nil)
	_ MapOutlineStore = (*Postgres)(nil)
	_ ReviewStore     = (*Postgres)(nil)
)
