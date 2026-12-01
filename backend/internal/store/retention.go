package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"carthago/backend/migrations"
)

// PruneReport is what one pruning run removed.
type PruneReport struct {
	Sessions int64            // sessions removed
	Evidence int64            // evidence rows removed that named no session on record
	Devices  int64            // device keys removed
	Held     int64            // sessions older than the cutoff that were kept
	Rows     map[string]int64 // rows removed, by table
}

// Total is the number of rows removed over all tables.
func (r PruneReport) Total() int64 {
	var n int64
	for _, v := range r.Rows {
		n += v
	}
	return n
}

// Tables lists the report's tables in order, as "table=rows".
func (r PruneReport) Tables() []string {
	out := make([]string, 0, len(r.Rows))
	for t, n := range r.Rows {
		if n > 0 {
			out = append(out, fmt.Sprintf("%s=%d", t, n))
		}
	}
	sort.Strings(out)
	return out
}

var pruneKeep = map[string]bool{
	"sessions": true, "bans": true, "ban_proposals": true, "ban_appeals": true, "session_labels": true, "session_label_audit": true,
	"review_cases": true, "review_assignments": true, "economy_entries": true, "economy_flags": true,
}

const heldSQL = `(EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = s.tenant_id AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= $1)
		AND (b.player_hash = s.player_hash OR (b.device_id <> '' AND b.device_id = s.device_id)))
	OR EXISTS (SELECT 1 FROM ban_proposals p WHERE p.tenant_id = s.tenant_id AND p.player_hash = s.player_hash AND p.state = 'open')
	OR EXISTS (SELECT 1 FROM session_labels l WHERE l.tenant_id = s.tenant_id AND l.session_id = s.session_id))`

const oldSessionSQL = `s.state <> 'active' AND s.created_ms < $1 AND s.last_heartbeat_ms < $1`

const emptySessionSQL = oldSessionSQL + `
	AND NOT EXISTS (SELECT 1 FROM session_telemetry t WHERE t.session_id = s.session_id)
	AND NOT EXISTS (SELECT 1 FROM evidence e WHERE e.session_id = s.session_id)`

// sessionTables returns tables in the current PostgreSQL schema that hold a session_id
// column, excluding dashboard_*, river_*, schema_migrations, and pruneKeep tables.
func (s *Postgres) sessionTables(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.table_name, BOOL_OR(c.column_name = 'tenant_id')
		FROM information_schema.columns c
		JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		WHERE c.table_schema = current_schema()
			AND t.table_type = 'BASE TABLE'
			AND c.table_name NOT LIKE 'dashboard_%'
			AND c.table_name NOT LIKE 'river_%'
			AND c.table_name <> 'schema_migrations'
		GROUP BY c.table_name
		HAVING BOOL_OR(c.column_name = 'session_id')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var hasTenant bool
		if err := rows.Scan(&name, &hasTenant); err != nil {
			return nil, err
		}
		if !pruneKeep[name] && validIdent(name) {
			out[name] = hasTenant
		}
	}
	return out, rows.Err()
}

func validIdent(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// PruneBefore removes ended sessions older than before (in transactions of at most batch
// sessions) with their per-session tables, unlinked old evidence, finished old matches,
// expired spent tickets, and orphaned device keys.
func (s *Postgres) PruneBefore(ctx context.Context, before time.Time, batch int) (PruneReport, error) {
	rep := PruneReport{Rows: map[string]int64{}}
	if batch <= 0 {
		batch = 200
	}
	cut := ms(before)
	tables, err := s.sessionTables(ctx)
	if err != nil {
		return rep, err
	}
	names := make([]string, 0, len(tables))
	for t := range tables {
		names = append(names, t)
	}
	sort.Strings(names)

	for {
		n, err := s.pruneSessions(ctx, false, cut, batch, names, tables, &rep)
		if err != nil {
			return rep, err
		}
		if n < batch {
			break
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
	}
	for {
		res, err := s.pool.Exec(ctx, `DELETE FROM evidence WHERE id IN (SELECT e.id FROM evidence e WHERE e.observed_ms < $1
			AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = e.session_id)
			AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = e.tenant_id AND b.player_hash = e.player_hash AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= $1))
			AND NOT EXISTS (SELECT 1 FROM ban_proposals p WHERE p.tenant_id = e.tenant_id AND p.player_hash = e.player_hash AND p.state = 'open')
			LIMIT $2)`, cut, batch*10)
		if err != nil {
			return rep, err
		}
		n := res.RowsAffected()
		rep.Evidence += n
		rep.Rows["evidence"] += n
		if n < int64(batch*10) {
			break
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
	}
	if res, err := s.pool.Exec(ctx, `DELETE FROM gameplay_sessions WHERE updated_ms < $1
		AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = gameplay_sessions.session_id)
		AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = gameplay_sessions.tenant_id AND b.player_hash = gameplay_sessions.player_hash AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= $1))
		AND NOT EXISTS (SELECT 1 FROM ban_proposals p WHERE p.tenant_id = gameplay_sessions.tenant_id AND p.player_hash = gameplay_sessions.player_hash AND p.state = 'open')`, cut); err != nil {
		return rep, err
	} else if n := res.RowsAffected(); n > 0 {
		rep.Rows["gameplay_sessions"] += n
	}
	if res, err := s.pool.Exec(ctx, `DELETE FROM matches WHERE updated_ms < $1
		AND NOT EXISTS (SELECT 1 FROM gameplay_sessions g WHERE g.tenant_id = matches.tenant_id AND g.match_id = matches.match_id)
		AND NOT EXISTS (SELECT 1 FROM gameplay_batches b WHERE b.tenant_id = matches.tenant_id AND b.match_id = matches.match_id)
		AND NOT EXISTS (SELECT 1 FROM match_replays r WHERE r.tenant_id = matches.tenant_id AND r.match_id = matches.match_id)`, cut); err != nil {
		return rep, err
	} else if n := res.RowsAffected(); n > 0 {
		rep.Rows["matches"] += n
	}
	if res, err := s.pool.Exec(ctx, `DELETE FROM spent_tickets WHERE expires_ms < $1`, cut); err != nil {
		return rep, err
	} else if n := res.RowsAffected(); n > 0 {
		rep.Rows["spent_tickets"] += n
	}
	res, err := s.pool.Exec(ctx, `DELETE FROM devices WHERE last_seen_ms < $1
		AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM attestations a WHERE a.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.device_id = devices.device_id AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= $1))`, cut)
	if err != nil {
		return rep, err
	}
	rep.Devices = res.RowsAffected()
	rep.Rows["devices"] = rep.Devices
	err = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM sessions s WHERE `+oldSessionSQL, cut).Scan(&rep.Held)
	return rep, err
}

// PruneEmptySessions removes ended sessions older than before that never sent a heartbeat
// or produced evidence (and are not held by a ban, proposal or label), along with their
// orphaned device keys and expired spent player-ticket nonces.
func (s *Postgres) PruneEmptySessions(ctx context.Context, before time.Time, batch int) (PruneReport, error) {
	rep := PruneReport{Rows: map[string]int64{}}
	if batch <= 0 {
		batch = 200
	}
	cut := ms(before)
	tables, err := s.sessionTables(ctx)
	if err != nil {
		return rep, err
	}
	names := make([]string, 0, len(tables))
	for t := range tables {
		names = append(names, t)
	}
	sort.Strings(names)
	for {
		n, err := s.pruneSessions(ctx, true, cut, batch, names, tables, &rep)
		if err != nil {
			return rep, err
		}
		if n < batch {
			break
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
	}
	if res, err := s.pool.Exec(ctx, `DELETE FROM spent_tickets WHERE expires_ms < $1`, cut); err != nil {
		return rep, err
	} else if n := res.RowsAffected(); n > 0 {
		rep.Rows["spent_tickets"] += n
	}
	res, err := s.pool.Exec(ctx, `DELETE FROM devices WHERE last_seen_ms < $1
		AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM attestations a WHERE a.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.device_id = devices.device_id AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= $1))`, cut)
	if err != nil {
		return rep, err
	}
	rep.Devices = res.RowsAffected()
	if rep.Devices > 0 {
		rep.Rows["devices"] = rep.Devices
	}
	return rep, nil
}

func (s *Postgres) pruneSessions(ctx context.Context, emptyOnly bool, cut int64, batch int, names []string, tenantCol map[string]bool, rep *PruneReport) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := `SELECT s.session_id, s.tenant_id FROM sessions s WHERE ` + oldSessionSQL + ` AND NOT ` + heldSQL + ` ORDER BY s.created_ms LIMIT $2`
	if emptyOnly {
		q = `SELECT s.session_id, s.tenant_id FROM sessions s WHERE ` + emptySessionSQL + ` AND NOT ` + heldSQL + ` ORDER BY s.created_ms LIMIT $2`
	}
	rows, err := tx.Query(ctx, q, cut, batch)
	if err != nil {
		return 0, err
	}
	type key struct{ id, tenant string }
	var found []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.id, &k.tenant); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(found) == 0 {
		return 0, nil
	}
	removed := map[string]int64{}
	for _, t := range names {
		delQ := "DELETE FROM " + t + " WHERE session_id = $1" // #nosec G202 -- t is a table name read from information_schema and checked by validIdent
		if tenantCol[t] {
			delQ += " AND tenant_id = $2"
		}
		for _, k := range found {
			var err error
			var n int64
			if tenantCol[t] {
				res, e := tx.Exec(ctx, delQ, k.id, k.tenant)
				err, n = e, res.RowsAffected()
			} else {
				res, e := tx.Exec(ctx, delQ, k.id)
				err, n = e, res.RowsAffected()
			}
			if err != nil {
				return 0, fmt.Errorf("prune %s: %w", t, err)
			}
			removed[t] += n
		}
	}
	for _, k := range found {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE session_id = $1`, k.id); err != nil {
			return 0, fmt.Errorf("prune sessions: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	for t, n := range removed {
		rep.Rows[t] += n
	}
	rep.Rows["sessions"] += int64(len(found))
	rep.Sessions += int64(len(found))
	return len(found), nil
}

// BackupTo writes a consistent logical PostgreSQL backup archive to path using pg_dump
// (custom format, no credentials on argv) and verifies it with pg_restore --list.
// Refuses an existing destination file.
func (s *Postgres) BackupTo(ctx context.Context, path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("backup: no path")
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("backup: %s already exists", path)
	}
	cfg, err := pgx.ParseConfig(s.dsn)
	if err != nil {
		return fmt.Errorf("backup: parse database url: %w", err)
	}
	args := []string{"--format=custom", "--no-owner", "--no-privileges", "--file=" + path}
	if s.schema != "" {
		args = append(args, "--schema="+s.schema)
	}
	env := pgToolEnv(s.dsn, cfg)
	dump := exec.CommandContext(ctx, "pg_dump", args...) // #nosec G204 -- fixed pg_dump binary and validated flags; credentials passed via env
	dump.Env = env
	var stderr bytes.Buffer
	dump.Stderr = &stderr
	if err := dump.Run(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("pg_dump: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	stderr.Reset()
	verify := exec.CommandContext(ctx, "pg_restore", "--list", path) // #nosec G204 -- fixed pg_restore binary verifying the archive just created
	verify.Stderr = &stderr
	if err := verify.Run(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("pg_restore verify: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func pgToolEnv(dsn string, cfg *pgx.ConnConfig) []string {
	env := make([]string, 0, len(os.Environ())+7)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PG") {
			continue
		}
		env = append(env, kv)
	}
	if cfg.Host != "" {
		env = append(env, "PGHOST="+cfg.Host)
	}
	if cfg.Port != 0 {
		env = append(env, "PGPORT="+strconv.Itoa(int(cfg.Port)))
	}
	if cfg.User != "" {
		env = append(env, "PGUSER="+cfg.User)
	}
	if cfg.Password != "" {
		env = append(env, "PGPASSWORD="+cfg.Password)
	}
	if cfg.Database != "" {
		env = append(env, "PGDATABASE="+cfg.Database)
	}
	if u, err := url.Parse(dsn); err == nil {
		if sslmode := u.Query().Get("sslmode"); sslmode != "" {
			env = append(env, "PGSSLMODE="+sslmode)
		}
	}
	return env
}

// PruneCandidates says what a pruning run with this cutoff would find: the ended
// sessions older than it, and how many of those are held.
func (s *Postgres) PruneCandidates(ctx context.Context, before time.Time) (old, held int64, err error) {
	cut := ms(before)
	if err = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM sessions s WHERE `+oldSessionSQL, cut).Scan(&old); err != nil {
		return 0, 0, err
	}
	err = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM sessions s WHERE `+oldSessionSQL+` AND `+heldSQL, cut).Scan(&held)
	return old, held, err
}

// IntegrityCheck verifies database reachability, applied schema migrations, and core
// table readability (including River's job queue table).
func (s *Postgres) IntegrityCheck(ctx context.Context) error {
	if err := s.Ping(ctx); err != nil {
		return fmt.Errorf("integrity check: ping: %w", err)
	}
	var migCount int
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migCount); err != nil {
		return fmt.Errorf("integrity check: schema_migrations: %w", err)
	}
	if migCount != len(migrations.Postgres) {
		return fmt.Errorf("integrity check: schema_migrations has %d rows, want %d", migCount, len(migrations.Postgres))
	}
	for _, tbl := range []string{"devices", "sessions", "bans", "dashboard_audit", "oracle_cases", "river_job"} {
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1)`, tbl).Scan(&exists); err != nil {
			return fmt.Errorf("integrity check: table %s: %w", tbl, err)
		}
		if !exists {
			return fmt.Errorf("integrity check: missing table %s", tbl)
		}
	}
	return nil
}
