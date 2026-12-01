package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite" // pure Go, no cgo

	"carthago/backend/migrations"
)

type SQLite struct {
	db   *sql.DB
	auth sqliteAuth
}

// OpenSQLite opens (creating if needed) a database file and applies the schema.
func OpenSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrate(db); err != nil {
		db.Close() // #nosec G104 -- already returning the migration error
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrateNumbered(db); err != nil {
		db.Close() // #nosec G104 -- already returning the migration error
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	s := &SQLite{db: db}
	// Whoever writes to this database's audit log seals the entries, when the dashboard
	// key is beside it: the gateway, its command-line tools and anything else that opens
	// the file there. Otherwise a tool's entry would look like one written from outside.
	if !strings.Contains(path, ":memory:") {
		key, err := ReadDashboardKey(filepath.Dir(path))
		if err != nil {
			db.Close() // #nosec G104 -- already returning the error of the key file
			return nil, err
		}
		if key != nil {
			s.SetAuditSeal(AuditSealFromKey(key))
		}
	}
	return s, nil
}

// migrate applies the migrations newer than PRAGMA user_version. Databases created before
// versioning have user_version 0 and the idempotent 0001 schema.
func migrate(db *sql.DB) error {
	v, err := schemaVersion(db)
	if err != nil {
		return err
	}
	if v > len(migrations.SQLite) {
		if v, err = adoptPositioned(db, v); err != nil {
			return err
		}
	}
	// A database written by a newer gateway may have columns and meanings this version does
	// not know; running on it could corrupt it quietly.
	if v > len(migrations.SQLite) {
		return fmt.Errorf("database schema version %d is newer than this gateway understands (%d); upgrade the gateway or restore a matching database", v, len(migrations.SQLite))
	}
	for i, m := range migrations.SQLite {
		if i < v {
			continue
		}
		if err := applyPositioned(db, i, m); err != nil {
			return err
		}
	}
	return nil
}

// schemaVersion reads user_version with the connection's first statement, which is also
// where a new file is switched to write-ahead logging. SQLite does not wait for that
// switch: beside another process that is creating the same database it answers "locked"
// at once, whatever the busy timeout. So the read is tried again for as long as any other
// statement would have waited.
func schemaVersion(db *sql.DB) (int, error) {
	const wait, step = 5 * time.Second, 10 * time.Millisecond
	for tried := time.Duration(0); ; tried += step {
		var v int
		err := db.QueryRow(`PRAGMA user_version`).Scan(&v)
		var busy *sqlite.Error
		if err == nil || tried >= wait || !errors.As(err, &busy) || busy.Code()&0xff != sqliteBusy {
			return v, err
		}
		time.Sleep(step)
	}
}

// sqliteBusy is SQLITE_BUSY, the primary result code of "database is locked".
const sqliteBusy = 5

// underWriteLock runs fn on one connection, in a transaction that holds the database's
// write lock from its first statement. A transaction begun the usual way takes the lock
// at its first write, which is too late for a migration: two processes that open a new
// database at the same moment (a command-line tool beside a gateway at its first start)
// would both find a step pending. fn says whether there is something to commit.
func underWriteLock(db *sql.DB, fn func(ctx context.Context, c *sql.Conn) (bool, error)) error {
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close() // #nosec G104 -- hands the connection back to the pool
	if _, err := c.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	commit, err := fn(ctx, c)
	if err != nil || !commit {
		c.ExecContext(ctx, `ROLLBACK`) // #nosec G104 -- nothing to keep, and err is what matters
		return err
	}
	if _, err := c.ExecContext(ctx, `COMMIT`); err != nil {
		c.ExecContext(ctx, `ROLLBACK`) // #nosec G104 -- already returning the error of the commit
		return err
	}
	return nil
}

// applyPositioned applies the migration at position i of the closed list, unless another
// process has applied it since user_version was read. Without the second look the step
// would run twice, and where its SQL can run twice the version would be written back to
// i+1 over a later one, leaving a database every later start refuses.
func applyPositioned(db *sql.DB, i int, m string) error {
	return underWriteLock(db, func(ctx context.Context, c *sql.Conn) (bool, error) {
		var v int
		if err := c.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
			return false, err
		}
		if v > i {
			return false, nil
		}
		if _, err := c.ExecContext(ctx, m); err != nil {
			return false, fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := c.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			return false, err
		}
		return true, nil
	})
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

func (s *SQLite) GetDevice(ctx context.Context, id string) (*Device, error) {
	d := Device{DeviceID: id}
	var first, last int64
	err := s.db.QueryRowContext(ctx, `SELECT tenant_id, key_alg, public_key, ak_public, ek_public_sha256, ek_cert_matches, ek_chain, ek_chain_root, bound_via, first_seen_ms, last_seen_ms
		FROM devices WHERE device_id = ?`, id).
		Scan(&d.TenantID, &d.KeyAlg, &d.PublicKey, &d.AKPublic, &d.EKPublicSHA256, &d.EKCertMatches, &d.EKChain, &d.EKChainRoot, &d.BoundVia, &first, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.FirstSeen, d.LastSeen = fromMS(first), fromMS(last)
	return &d, nil
}

func (s *SQLite) UpsertDevice(ctx context.Context, d *Device) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO devices (device_id, tenant_id, key_alg, public_key, ak_public, ek_public_sha256, ek_cert_matches, ek_chain, ek_chain_root, bound_via, first_seen_ms, last_seen_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (device_id) DO UPDATE SET ak_public = excluded.ak_public, ek_public_sha256 = excluded.ek_public_sha256,
			ek_cert_matches = excluded.ek_cert_matches, ek_chain = excluded.ek_chain, ek_chain_root = excluded.ek_chain_root,
			bound_via = excluded.bound_via, last_seen_ms = excluded.last_seen_ms`,
		d.DeviceID, d.TenantID, d.KeyAlg, d.PublicKey, d.AKPublic, d.EKPublicSHA256, d.EKCertMatches, d.EKChain, d.EKChainRoot, d.BoundVia, ms(d.FirstSeen), ms(d.LastSeen))
	return err
}

func (s *SQLite) PutSession(ctx context.Context, x *Session) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (session_id, tenant_id, player_hash, device_id, trust_level, attest_flags, state, kick_reason, created_ms, expires_ms, last_heartbeat_ms, heartbeats, player_bound)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (session_id) DO UPDATE SET state = excluded.state, kick_reason = excluded.kick_reason, expires_ms = excluded.expires_ms,
			last_heartbeat_ms = excluded.last_heartbeat_ms, heartbeats = excluded.heartbeats, trust_level = excluded.trust_level, attest_flags = excluded.attest_flags`,
		x.SessionID, x.TenantID, x.PlayerHash, x.DeviceID, x.TrustLevel, int64(x.AttestFlags), string(x.State), x.KickReason, // #nosec G115 -- SQLite has no unsigned integers: a uint64 is stored as its bit pattern and read back the same way
		ms(x.CreatedAt), ms(x.ExpiresAt), ms(x.LastHeartbeat), int64(x.Heartbeats), x.Bound) // #nosec G115 -- SQLite has no unsigned integers: a uint64 is stored as its bit pattern and read back the same way
	return err
}

func (s *SQLite) SpendTicket(ctx context.Context, tenant, nonce string, expires, now time.Time) (bool, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM spent_tickets WHERE expires_ms < ?`, ms(now)); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO spent_tickets (tenant_id, nonce, expires_ms) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, tenant, nonce, ms(expires))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *SQLite) GetSession(ctx context.Context, id string) (*Session, error) {
	x := Session{SessionID: id}
	var flags, hb, created, expires, last int64
	var state string
	err := s.db.QueryRowContext(ctx, `SELECT tenant_id, player_hash, device_id, trust_level, attest_flags, state, kick_reason, created_ms, expires_ms, last_heartbeat_ms, heartbeats, player_bound
		FROM sessions WHERE session_id = ?`, id).
		Scan(&x.TenantID, &x.PlayerHash, &x.DeviceID, &x.TrustLevel, &flags, &state, &x.KickReason, &created, &expires, &last, &hb, &x.Bound)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	x.AttestFlags, x.Heartbeats, x.State = uint64(flags), uint64(hb), SessionState(state) // #nosec G115 -- SQLite has no unsigned integers: a uint64 is stored as its bit pattern and read back the same way
	x.CreatedAt, x.ExpiresAt, x.LastHeartbeat = fromMS(created), fromMS(expires), fromMS(last)
	return &x, nil
}

// ActiveSessions returns every session the database holds as active, for all tenants:
// what a gateway reads back when it starts (gateway.Manager.Recover).
func (s *SQLite) ActiveSessions(ctx context.Context) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT session_id, tenant_id, player_hash, device_id, trust_level, attest_flags, kick_reason, created_ms, expires_ms, last_heartbeat_ms, heartbeats, player_bound
		FROM sessions WHERE state = ? ORDER BY created_ms`, string(SessionActive))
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
func (s *SQLite) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

func (s *SQLite) AddAttestation(ctx context.Context, a *Attestation) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO attestations (session_id, device_id, verified_ms, quote_ok, secure_boot, hvci, test_signing, kernel_debug, boot_debug, code_integrity, ranked_policy, failures)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.SessionID, a.DeviceID, ms(a.VerifiedAt), a.QuoteOK, a.SecureBoot, a.HVCI, a.TestSigning, a.KernelDebug, a.BootDebug, a.CodeIntegrity, a.RankedPolicy, a.Failures)
	return err
}

func (s *SQLite) Close() error { return s.db.Close() }
