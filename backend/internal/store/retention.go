package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Retention. Gameplay batches, replays, chat findings and player reports have their own,
// shorter periods (the pipeline and the reports service prune them). What is pruned here
// is what was kept for good before: ended sessions with their attestations, telemetry,
// evidence, driver lists and Oracle scores, evidence that names no session on record, and
// device keys no session uses any more.
//
// A session is held, whatever its age, while its player or device has a ban that is still
// in force or has not ended before the cutoff, while a ban proposal for its player is
// open, and while a person has labelled it: that is the evidence an appeal or a review
// asks for. Bans, proposals, appeals, labels, review cases, the economy ledger and the
// dashboard's tables (accounts, audit log) are not pruned here.

// PruneReport is what one pruning run removed.
type PruneReport struct {
	Sessions int64            // sessions removed
	Evidence int64            // evidence rows removed that named no session on record
	Devices  int64            // device keys removed
	Held     int64            // sessions older than the cutoff that were kept (see above)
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

// pruneKeep are the tables with a session_id or player_hash column that a pruning run
// leaves alone: the records of a decision, and what belongs to another part.
var pruneKeep = map[string]bool{
	"sessions": true, "bans": true, "ban_proposals": true, "ban_appeals": true, "session_labels": true, "session_label_audit": true,
	"review_cases": true, "review_assignments": true, "economy_entries": true, "economy_flags": true,
}

// held is the condition under which the session row s is kept. Its two parameters are
// the cutoff in milliseconds.
const heldSQL = `(EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = s.tenant_id AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= ?)
		AND (b.player_hash = s.player_hash OR (b.device_id <> '' AND b.device_id = s.device_id)))
	OR EXISTS (SELECT 1 FROM ban_proposals p WHERE p.tenant_id = s.tenant_id AND p.player_hash = s.player_hash AND p.state = 'open')
	OR EXISTS (SELECT 1 FROM session_labels l WHERE l.tenant_id = s.tenant_id AND l.session_id = s.session_id))`

const oldSessionSQL = `s.state <> 'active' AND s.created_ms < ? AND s.last_heartbeat_ms < ?`

// emptySessionSQL matches ended sessions that never produced telemetry or evidence
// (for example abandoned connections or handshake churn). They carry no forensic value
// once ended and can be pruned on a short default-on schedule without touching any
// session that ever sent a heartbeat or evidence.
const emptySessionSQL = oldSessionSQL + `
	AND NOT EXISTS (SELECT 1 FROM session_telemetry t WHERE t.session_id = s.session_id)
	AND NOT EXISTS (SELECT 1 FROM evidence e WHERE e.session_id = s.session_id)`

// sessionTables are the tables that hold rows of one session, found in the schema so
// that a table a later migration adds is pruned with its session. The value says whether
// the table also has a tenant_id column.
func (s *SQLite) sessionTables(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT m.name, (SELECT COUNT(*) FROM pragma_table_info(m.name) c WHERE c.name = 'tenant_id')
		FROM sqlite_master m WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' AND m.name NOT LIKE 'dashboard_%'
		AND EXISTS (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name = 'session_id')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var tenant int
		if err := rows.Scan(&name, &tenant); err != nil {
			return nil, err
		}
		if !pruneKeep[name] && validIdent(name) {
			out[name] = tenant > 0
		}
	}
	return out, rows.Err()
}

// validIdent keeps a table name read from the schema to what can be written into a
// statement as it is.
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

// PruneBefore removes what ended before the cutoff, in transactions of at most batch
// sessions so that the one connection is free for the gateway between them. It stops
// with the context and reports what it removed until then.
func (s *SQLite) PruneBefore(ctx context.Context, before time.Time, batch int) (PruneReport, error) {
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
		res, err := s.db.ExecContext(ctx, `DELETE FROM evidence WHERE id IN (SELECT e.id FROM evidence e WHERE e.observed_ms < ?
			AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = e.session_id)
			AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = e.tenant_id AND b.player_hash = e.player_hash AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= ?))
			AND NOT EXISTS (SELECT 1 FROM ban_proposals p WHERE p.tenant_id = e.tenant_id AND p.player_hash = e.player_hash AND p.state = 'open')
			LIMIT ?)`, cut, cut, batch*10)
		if err != nil {
			return rep, err
		}
		n, _ := res.RowsAffected()
		rep.Evidence += n
		rep.Rows["evidence"] += n
		if n < int64(batch*10) {
			break
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
	}
	if res, err := s.db.ExecContext(ctx, `DELETE FROM gameplay_sessions WHERE updated_ms < ?
		AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = gameplay_sessions.session_id)
		AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = gameplay_sessions.tenant_id AND b.player_hash = gameplay_sessions.player_hash AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= ?))
		AND NOT EXISTS (SELECT 1 FROM ban_proposals p WHERE p.tenant_id = gameplay_sessions.tenant_id AND p.player_hash = gameplay_sessions.player_hash AND p.state = 'open')`, cut, cut); err != nil {
		return rep, err
	} else if n, _ := res.RowsAffected(); n > 0 {
		rep.Rows["gameplay_sessions"] += n
	}
	if res, err := s.db.ExecContext(ctx, `DELETE FROM matches WHERE updated_ms < ?
		AND NOT EXISTS (SELECT 1 FROM gameplay_sessions g WHERE g.tenant_id = matches.tenant_id AND g.match_id = matches.match_id)
		AND NOT EXISTS (SELECT 1 FROM gameplay_batches b WHERE b.tenant_id = matches.tenant_id AND b.match_id = matches.match_id)
		AND NOT EXISTS (SELECT 1 FROM match_replays r WHERE r.tenant_id = matches.tenant_id AND r.match_id = matches.match_id)`, cut); err != nil {
		return rep, err
	} else if n, _ := res.RowsAffected(); n > 0 {
		rep.Rows["matches"] += n
	}
	if res, err := s.db.ExecContext(ctx, `DELETE FROM spent_tickets WHERE expires_ms < ?`, cut); err != nil {
		return rep, err
	} else if n, _ := res.RowsAffected(); n > 0 {
		rep.Rows["spent_tickets"] += n
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE last_seen_ms < ?
		AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM attestations a WHERE a.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.device_id = devices.device_id AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= ?))`, cut, cut)
	if err != nil {
		return rep, err
	}
	rep.Devices, _ = res.RowsAffected()
	rep.Rows["devices"] = rep.Devices
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions s WHERE `+oldSessionSQL, cut, cut).Scan(&rep.Held)
	return rep, err
}

// PruneEmptySessions removes ended sessions older than before that never sent a heartbeat
// or produced evidence (and are not held by a ban, proposal or label), along with their
// orphaned device keys and expired spent player-ticket nonces. Safe to run on a short
// default-on schedule even when -retention-days is off.
func (s *SQLite) PruneEmptySessions(ctx context.Context, before time.Time, batch int) (PruneReport, error) {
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
	if res, err := s.db.ExecContext(ctx, `DELETE FROM spent_tickets WHERE expires_ms < ?`, cut); err != nil {
		return rep, err
	} else if n, _ := res.RowsAffected(); n > 0 {
		rep.Rows["spent_tickets"] += n
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE last_seen_ms < ?
		AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM attestations a WHERE a.device_id = devices.device_id)
		AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.device_id = devices.device_id AND b.lifted_ms = 0 AND (b.expires_ms = 0 OR b.expires_ms >= ?))`, cut, cut)
	if err != nil {
		return rep, err
	}
	rep.Devices, _ = res.RowsAffected()
	if rep.Devices > 0 {
		rep.Rows["devices"] = rep.Devices
	}
	return rep, nil
}

func (s *SQLite) pruneSessions(ctx context.Context, emptyOnly bool, cut int64, batch int, names []string, tenantCol map[string]bool, rep *PruneReport) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	q := `SELECT s.session_id, s.tenant_id FROM sessions s WHERE ` + oldSessionSQL + ` AND NOT ` + heldSQL + ` ORDER BY s.created_ms LIMIT ?`
	if emptyOnly {
		q = `SELECT s.session_id, s.tenant_id FROM sessions s WHERE ` + emptySessionSQL + ` AND NOT ` + heldSQL + ` ORDER BY s.created_ms LIMIT ?`
	}
	rows, err := tx.QueryContext(ctx, q, cut, cut, cut, batch)
	if err != nil {
		return 0, err
	}
	type key struct{ id, tenant string }
	var found []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.id, &k.tenant); err != nil {
			_ = rows.Close()
			return 0, err
		}
		found = append(found, k)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(found) == 0 {
		return 0, nil
	}
	removed := map[string]int64{}
	for _, t := range names {
		// t is a table name from this database's own schema, checked by validIdent.
		q := "DELETE FROM " + t + " WHERE session_id = ?" // #nosec G202 -- t is a table name read from this database's own schema and checked by validIdent; the values are bound
		if tenantCol[t] {
			q += " AND tenant_id = ?"
		}
		stmt, err := tx.PrepareContext(ctx, q)
		if err != nil {
			return 0, err
		}
		for _, k := range found {
			var res sql.Result
			if tenantCol[t] {
				res, err = stmt.ExecContext(ctx, k.id, k.tenant)
			} else {
				res, err = stmt.ExecContext(ctx, k.id)
			}
			if err != nil {
				_ = stmt.Close()
				return 0, fmt.Errorf("prune %s: %w", t, err)
			}
			n, _ := res.RowsAffected()
			removed[t] += n
		}
		if err := stmt.Close(); err != nil {
			return 0, err
		}
	}
	stmt, err := tx.PrepareContext(ctx, `DELETE FROM sessions WHERE session_id = ?`)
	if err != nil {
		return 0, err
	}
	for _, k := range found {
		if _, err := stmt.ExecContext(ctx, k.id); err != nil {
			_ = stmt.Close()
			return 0, fmt.Errorf("prune sessions: %w", err)
		}
	}
	if err := stmt.Close(); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	for t, n := range removed {
		rep.Rows[t] += n
	}
	rep.Rows["sessions"] += int64(len(found))
	rep.Sessions += int64(len(found))
	return len(found), nil
}

// BackupTo writes a consistent copy of the database to a new file at path while the
// gateway keeps running (VACUUM INTO: one read transaction, and a copy without free
// pages or a write-ahead log). It refuses a path that exists.
func (s *SQLite) BackupTo(ctx context.Context, path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("backup: no path")
	}
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

// PruneCandidates says what a pruning run with this cutoff would find: the ended
// sessions older than it, and how many of those are held.
func (s *SQLite) PruneCandidates(ctx context.Context, before time.Time) (old, held int64, err error) {
	cut := ms(before)
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions s WHERE `+oldSessionSQL, cut, cut).Scan(&old); err != nil {
		return 0, 0, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions s WHERE `+oldSessionSQL+` AND `+heldSQL, cut, cut, cut).Scan(&held)
	return old, held, err
}

// IntegrityCheck runs SQLite's own check of the file and returns what it found wrong.
func (s *SQLite) IntegrityCheck(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var bad []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		if line != "ok" {
			bad = append(bad, line)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(bad) > 0 {
		return fmt.Errorf("integrity check: %s", strings.Join(bad, "; "))
	}
	return nil
}
