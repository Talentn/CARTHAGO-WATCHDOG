package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"carthago/backend/internal/metrics"
	"carthago/backend/internal/store"
)

// Backup and retention of the data directory (docs/operations.md).

// minRetentionDays is the shortest retention the gateway accepts. Evidence counts toward
// a ban for up to 90 days (analyzer.Class.Lifetime); pruning sooner would change what the
// ban policy sees.
const minRetentionDays = 90

const (
	retentionFirstRun = time.Minute
	retentionEvery    = time.Hour
	retentionBatch    = 200
)

func checkRetention(days int) error {
	if days != 0 && days < minRetentionDays {
		return fmt.Errorf("-retention-days %d: the shortest retention is %d days, the time evidence counts toward a ban (0 keeps everything)", days, minRetentionDays)
	}
	return nil
}

type pruner interface {
	PruneBefore(ctx context.Context, before time.Time, batch int) (store.PruneReport, error)
}

type emptyPruner interface {
	PruneEmptySessions(ctx context.Context, before time.Time, batch int) (store.PruneReport, error)
}

// hygieneLoop prunes ended sessions that never sent a heartbeat or evidence, orphaned
// device keys, and expired spent_tickets on a short default-on schedule until ctx ends.
func hygieneLoop(ctx context.Context, st emptyPruner, after time.Duration, reg *metrics.Registry, log *slog.Logger, now func() time.Time) {
	hygieneRuns(ctx, st, after, reg, log, now, retentionFirstRun, retentionEvery)
}

func hygieneRuns(ctx context.Context, st emptyPruner, after time.Duration, reg *metrics.Registry, log *slog.Logger, now func() time.Time, first, every time.Duration) {
	rows := reg.Counter("carthago_hygiene_rows_pruned_total", "Rows removed by empty-session and expired-ticket hygiene.")
	wait := time.NewTimer(first)
	defer wait.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wait.C:
		}
		rep, err := st.PruneEmptySessions(ctx, now().Add(-after), retentionBatch)
		rows.With().Add(float64(rep.Total()))
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Warn("hygiene: empty-session pruning failed; it runs again in an hour", "err", err, "removed_before_the_error", rep.Total())
		default:
			if rep.Total() > 0 {
				log.Info("hygiene: pruned empty sessions and expired tickets", "older_than", after.String(), "sessions", rep.Sessions, "devices", rep.Devices, "rows", strings.Join(rep.Tables(), " "))
			}
		}
		wait.Reset(every)
	}
}

// retentionLoop prunes a minute after the start and then every hour, until ctx ends.
func retentionLoop(ctx context.Context, st pruner, days int, reg *metrics.Registry, log *slog.Logger, now func() time.Time) {
	retentionRuns(ctx, st, days, reg, log, now, retentionFirstRun, retentionEvery)
}

func retentionRuns(ctx context.Context, st pruner, days int, reg *metrics.Registry, log *slog.Logger, now func() time.Time, first, every time.Duration) {
	runs := reg.Counter("carthago_retention_runs_total", "Pruning runs, by result.", "result")
	rows := reg.Counter("carthago_retention_rows_pruned_total", "Rows removed because they were older than the retention period.")
	held := reg.Gauge("carthago_retention_sessions_held", "Sessions older than the retention period that the last run kept for a ban, a proposal or a label.")
	wait := time.NewTimer(first)
	defer wait.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wait.C:
		}
		rep, err := st.PruneBefore(ctx, now().Add(-time.Duration(days)*24*time.Hour), retentionBatch)
		rows.With().Add(float64(rep.Total()))
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			runs.With("error").Inc()
			log.Warn("retention: pruning failed; it runs again in an hour", "err", err, "removed_before_the_error", rep.Total())
		default:
			runs.With("ok").Inc()
			held.Set(float64(rep.Held))
			if rep.Total() > 0 {
				log.Info("retention: pruned", "older_than_days", days, "sessions", rep.Sessions, "devices", rep.Devices, "held", rep.Held, "rows", strings.Join(rep.Tables(), " "))
			}
		}
		wait.Reset(every)
	}
}

const backupUsage = `usage:
  carthago-gateway backup -data DIR -out NEWDIR
      Copy the data directory while the gateway runs or is stopped: the database as one
      consistent file, and every key file. NEWDIR must not exist. To restore, stop the
      gateway and start it with -data NEWDIR (or put NEWDIR in the old directory's place).
`

func backupCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("backup", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	out := fl.String("out", "", "directory to create for the copy")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *out == "" || fl.NArg() > 0 {
		fmt.Fprint(stderr, backupUsage)
		return 2
	}
	n, err := backupDataDir(context.Background(), *dataDir, *out)
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway backup:", err)
		return 1
	}
	fmt.Fprintf(stdout, "backup written to %s: the database (checked) and %d other files. It holds the gateway's private keys: store it as you store those.\n", *out, n)
	return 0
}

// backupDataDir copies src to the new directory dst and returns how many files besides
// the database it copied. The database is copied through SQLite (a file copy of a
// database in use can be torn); the copy is opened and checked before it is reported.
func backupDataDir(ctx context.Context, src, dst string) (int, error) {
	dbPath := filepath.Join(src, "gateway.db")
	if _, err := os.Stat(dbPath); err != nil {
		return 0, fmt.Errorf("no gateway database at %s: give -data the data directory the gateway runs with", dbPath)
	}
	if _, err := os.Lstat(dst); err == nil {
		return 0, fmt.Errorf("%s exists: a backup is written to a new directory", dst)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return 0, err
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return 0, err
	}
	err = st.BackupTo(ctx, filepath.Join(dst, "gateway.db"))
	_ = st.Close()
	if err != nil {
		return 0, fmt.Errorf("copy the database: %w", err)
	}
	files := 0
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return err
		}
		to := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(to, 0o700)
		case !d.Type().IsRegular(), filepath.Dir(rel) == "." && strings.HasPrefix(d.Name(), "gateway.db"):
			return nil // the database and its write-ahead log were copied above
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files++
		return copyFile(path, to, info.Mode().Perm())
	})
	if err != nil {
		return files, err
	}
	copied, err := store.OpenSQLite(filepath.Join(dst, "gateway.db"))
	if err != nil {
		return files, fmt.Errorf("the copy does not open: %w", err)
	}
	defer copied.Close()
	return files, copied.IntegrityCheck(ctx)
}

func copyFile(from, to string, mode fs.FileMode) error {
	in, err := os.Open(from) // #nosec G304 -- a file of the data directory the operator named
	if err != nil {
		return err
	}
	defer in.Close()
	// Created with the source's mode, so a private key is never readable by others.
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- inside the backup directory the operator named
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

const pruneUsage = `usage:
  carthago-gateway prune -data DIR -older-than-days N [-dry-run]
      Remove ended sessions older than N days with their attestations, telemetry and
      evidence, and device keys nothing uses any more, once. What a ban in force, an open
      ban proposal or a label still needs is held. -dry-run only counts. The gateway does
      the same every hour when it runs with -retention-days N.
`

func pruneCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("prune", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	days := fl.Int("older-than-days", 0, "age in days")
	dry := fl.Bool("dry-run", false, "count what would be removed, remove nothing")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "carthago-gateway prune:", err)
		return 1
	}
	if *days == 0 || fl.NArg() > 0 {
		fmt.Fprint(stderr, pruneUsage)
		return 2
	}
	if *days < minRetentionDays {
		return fail(fmt.Errorf("-older-than-days %d: the shortest retention is %d days, the time evidence counts toward a ban", *days, minRetentionDays))
	}
	dbPath := filepath.Join(*dataDir, "gateway.db")
	if _, err := os.Stat(dbPath); err != nil {
		return fail(fmt.Errorf("no gateway database at %s: give -data the data directory the gateway runs with", dbPath))
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return fail(err)
	}
	defer st.Close()
	ctx := context.Background()
	before := time.Now().Add(-time.Duration(*days) * 24 * time.Hour)
	if *dry {
		old, held, err := st.PruneCandidates(ctx, before)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "%d ended sessions are older than %d days; %d would be removed, %d are held for a ban, a proposal or a label. Nothing was removed.\n", old, *days, old-held, held)
		return 0
	}
	rep, err := st.PruneBefore(ctx, before, retentionBatch)
	if err != nil {
		return fail(fmt.Errorf("%w (removed before the error: %s)", err, strings.Join(rep.Tables(), " ")))
	}
	fmt.Fprintf(stdout, "removed %d sessions and %d device keys older than %d days (%d rows: %s); %d sessions are held for a ban, a proposal or a label\n",
		rep.Sessions, rep.Devices, *days, rep.Total(), strings.Join(rep.Tables(), " "), rep.Held)
	return 0
}
