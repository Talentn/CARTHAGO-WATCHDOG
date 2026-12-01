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

	"carthago/backend/internal/jobs"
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

func newHygieneJobFunc(st emptyPruner, reg *metrics.Registry, log *slog.Logger, now func() time.Time) jobs.HygieneFunc {
	rows := reg.Counter("carthago_hygiene_rows_pruned_total", "Rows removed by empty-session and expired-ticket hygiene.")
	return func(ctx context.Context, age time.Duration, batch int) error {
		rep, err := st.PruneEmptySessions(ctx, now().Add(-age), batch)
		rows.With().Add(float64(rep.Total()))
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("hygiene: empty-session pruning failed; River will retry", "err", err, "removed_before_the_error", rep.Total())
			}
			return err
		}
		if rep.Total() > 0 {
			log.Info("hygiene: pruned empty sessions and expired tickets", "older_than", age.String(), "sessions", rep.Sessions, "devices", rep.Devices, "rows", strings.Join(rep.Tables(), " "))
		}
		return nil
	}
}

func newRetentionJobFunc(st pruner, reg *metrics.Registry, log *slog.Logger, now func() time.Time) jobs.RetentionFunc {
	runs := reg.Counter("carthago_retention_runs_total", "Pruning runs, by result.", "result")
	rows := reg.Counter("carthago_retention_rows_pruned_total", "Rows removed because they were older than the retention period.")
	held := reg.Gauge("carthago_retention_sessions_held", "Sessions older than the retention period that the last run kept for a ban, a proposal or a label.")
	return func(ctx context.Context, days int, batch int) error {
		rep, err := st.PruneBefore(ctx, now().Add(-time.Duration(days)*24*time.Hour), batch)
		rows.With().Add(float64(rep.Total()))
		if err != nil {
			if ctx.Err() == nil {
				runs.With("error").Inc()
				log.Warn("retention: pruning failed; River will retry", "err", err, "removed_before_the_error", rep.Total())
			}
			return err
		}
		runs.With("ok").Inc()
		held.Set(float64(rep.Held))
		if rep.Total() > 0 {
			log.Info("retention: pruned", "older_than_days", days, "sessions", rep.Sessions, "devices", rep.Devices, "held", rep.Held, "rows", strings.Join(rep.Tables(), " "))
		}
		return nil
	}
}

const backupUsage = `usage:
  carthago-gateway backup -out NEWDIR [-data DIR] [-database-url URL | -database-url-file FILE]
      Create a consistent PostgreSQL custom-format dump (carthago.pgdump) via pg_dump and
      copy every key file from -data while the gateway runs or is stopped. NEWDIR must not
      exist. Prefer CARTHAGO_DATABASE_URL or -database-url-file over -database-url.
      To restore, load carthago.pgdump with pg_restore into PostgreSQL and restore -data.
`

func backupCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("backup", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	dbCfg := addDatabaseFlags(fl)
	out := fl.String("out", "", "directory to create for the copy")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *out == "" || fl.NArg() > 0 {
		fmt.Fprint(stderr, backupUsage)
		return 2
	}
	dsn, err := dbCfg.resolve(false)
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway backup:", err)
		return 1
	}
	n, err := backupDataDir(context.Background(), dsn, *dataDir, *out)
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway backup:", err)
		return 1
	}
	fmt.Fprintf(stdout, "backup written to %s: PostgreSQL dump (carthago.pgdump, checked) and %d other files. It holds the gateway's private keys: store it as you store those.\n", *out, n)
	return 0
}

// backupDataDir dumps PostgreSQL via pg_dump and copies key/bundle files from src to the
// new directory dst, returning how many files besides the database dump it copied.
func backupDataDir(ctx context.Context, dsn, src, dst string) (int, error) {
	if _, err := os.Lstat(dst); err == nil {
		return 0, fmt.Errorf("%s exists: a backup is written to a new directory", dst)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	st, err := store.OpenPostgres(ctx, dsn, store.WithKeyDir(src))
	if err != nil {
		return 0, err
	}
	defer st.Close()
	if err := st.IntegrityCheck(ctx); err != nil {
		return 0, fmt.Errorf("database integrity check: %w", err)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return 0, err
	}
	dumpPath := filepath.Join(dst, "carthago.pgdump")
	if err := st.BackupTo(ctx, dumpPath); err != nil {
		return 0, fmt.Errorf("dump PostgreSQL: %w", err)
	}
	files := 0
	if _, err := os.Stat(src); err == nil {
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
			case !d.Type().IsRegular():
				return nil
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
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	fi, err := os.Stat(dumpPath)
	if err != nil || fi.Size() == 0 {
		return files, fmt.Errorf("database dump %s is missing or empty", dumpPath)
	}
	return files, nil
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
  carthago-gateway prune -older-than-days N [-dry-run] [-data DIR] [-database-url URL | -database-url-file FILE]
      Remove ended sessions older than N days with their attestations, telemetry and
      evidence, and device keys nothing uses any more, once. What a ban in force, an open
      ban proposal or a label still needs is held. -dry-run only counts. The gateway does
      the same every hour via River periodic jobs when it runs with -retention-days N.
`

func pruneCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("prune", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	dbCfg := addDatabaseFlags(fl)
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
	ctx := context.Background()
	st, err := dbCfg.open(ctx, *dataDir)
	if err != nil {
		return fail(err)
	}
	defer st.Close()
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
