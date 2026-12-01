package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"carthago/backend/internal/metrics"
	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

// dataDirWith makes a data directory and isolated PostgreSQL schema that holds one old
// ended session, one old session of a banned player and one recent session, and a private key file.
func dataDirWith(t *testing.T) (string, string) {
	t.Helper()
	ctx := context.Background()
	dsn := pgtest.Schema(t)
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(dir, "models"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.key"), []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "models", "m.bin"), []byte("model"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenPostgres(ctx, dsn, store.WithKeyDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	old := now.Add(-200 * 24 * time.Hour)
	if err := st.UpsertDevice(ctx, &store.Device{DeviceID: "d1", TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: old, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		id, player string
		at         time.Time
	}{{"old", "p1", old}, {"old-banned", "p-banned", old}, {"recent", "p1", now}} {
		if err := st.PutSession(ctx, &store.Session{SessionID: x.id, TenantID: "t1", PlayerHash: x.player, DeviceID: "d1", State: store.SessionClosed, CreatedAt: x.at, ExpiresAt: x.at, LastHeartbeat: x.at}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddBan(ctx, &store.Ban{TenantID: "t1", Ref: "CW-1", PlayerHash: "p-banned", BannedBy: "reviewer@studio.example", Reason: "test", BannedAt: old, EffectiveAt: old}); err != nil {
		t.Fatal(err)
	}
	return dir, dsn
}

func sessionsIn(t *testing.T, dsn, dir string) []string {
	t.Helper()
	st, err := store.OpenPostgres(context.Background(), dsn, store.WithKeyDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var ids []string
	for _, id := range []string{"old", "old-banned", "recent"} {
		if _, err := st.GetSession(context.Background(), id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// OPS-01. A backup contains a consistent PostgreSQL dump and the keys with their modes.
func TestBackupCommand(t *testing.T) {
	dir, dsn := dataDirWith(t)
	out := filepath.Join(t.TempDir(), "backup")
	var stdout, stderr bytes.Buffer
	if code := backupCommand([]string{"-data", dir, "-database-url", dsn, "-out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("backup exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "2 other files") {
		t.Errorf("output: %s", stdout.String())
	}
	dumpPath := filepath.Join(out, "carthago.pgdump")
	if toc, err := exec.Command("pg_restore", "-l", dumpPath).CombinedOutput(); err != nil || !strings.Contains(string(toc), "sessions") {
		t.Errorf("pg_restore -l %s: err=%v out=%s", dumpPath, err, toc)
	}
	key, err := os.Stat(filepath.Join(out, "identity.key"))
	if err != nil || key.Mode().Perm() != 0o600 {
		t.Errorf("identity.key in the backup: %v %v", key, err)
	}
	if b, err := os.ReadFile(filepath.Join(out, "models", "m.bin")); err != nil || string(b) != "model" {
		t.Errorf("a file of a subdirectory was not copied: %q %v", b, err)
	}
	if d, err := os.Stat(out); err != nil || d.Mode().Perm() != 0o700 {
		t.Errorf("the backup directory is readable by others: %v %v", d, err)
	}
	// A backup never writes into a directory that exists, and says so.
	stderr.Reset()
	if code := backupCommand([]string{"-data", dir, "-database-url", dsn, "-out", out}, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "exists") {
		t.Errorf("second backup into the same directory: exit %d, %s", code, stderr.String())
	}
	t.Setenv(store.EnvDatabaseURL, "")
	if code := backupCommand([]string{"-data", dir, "-out", out + "2"}, io.Discard, &stderr); code != 1 {
		t.Errorf("backup without a database URL: exit %d", code)
	}
	if code := backupCommand([]string{"-data", dir}, io.Discard, &stderr); code != 2 {
		t.Errorf("backup without -out: exit %d", code)
	}
}

// OPS-03. The prune command counts first when asked, and removes what is old and not held.
func TestPruneCommand(t *testing.T) {
	dir, dsn := dataDirWith(t)
	var stdout, stderr bytes.Buffer
	if code := pruneCommand([]string{"-data", dir, "-database-url", dsn, "-older-than-days", "90", "-dry-run"}, &stdout, &stderr); code != 0 {
		t.Fatalf("dry run exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "2 ended sessions are older than 90 days; 1 would be removed, 1 are held") {
		t.Errorf("dry run: %s", stdout.String())
	}
	if got := sessionsIn(t, dsn, dir); len(got) != 3 {
		t.Fatalf("a dry run removed sessions: %v", got)
	}
	stdout.Reset()
	if code := pruneCommand([]string{"-data", dir, "-database-url", dsn, "-older-than-days", "90"}, &stdout, &stderr); code != 0 {
		t.Fatalf("prune exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "removed 1 sessions") || !strings.Contains(stdout.String(), "1 sessions are held") {
		t.Errorf("prune: %s", stdout.String())
	}
	if got := strings.Join(sessionsIn(t, dsn, dir), ","); got != "old-banned,recent" {
		t.Errorf("sessions left: %s", got)
	}
	stderr.Reset()
	if code := pruneCommand([]string{"-data", dir, "-database-url", dsn, "-older-than-days", "30"}, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "90 days") {
		t.Errorf("a retention shorter than the evidence lifetime: exit %d, %s", code, stderr.String())
	}
	if code := pruneCommand([]string{"-data", dir, "-database-url", dsn}, io.Discard, &stderr); code != 2 {
		t.Errorf("prune without an age: exit %d", code)
	}
	if err := checkRetention(0); err != nil {
		t.Errorf("0 keeps everything and is accepted: %v", err)
	}
	if err := checkRetention(89); err == nil {
		t.Error("-retention-days 89 was accepted")
	}
	if err := checkRetention(90); err != nil {
		t.Errorf("-retention-days 90: %v", err)
	}
}

type fakePruner struct {
	mu      sync.Mutex
	cutoffs []time.Time
	fail    bool
}

func (f *fakePruner) PruneBefore(_ context.Context, before time.Time, _ int) (store.PruneReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cutoffs = append(f.cutoffs, before)
	if f.fail {
		return store.PruneReport{Rows: map[string]int64{"sessions": 1}}, errors.New("disk full")
	}
	return store.PruneReport{Sessions: 2, Held: 4, Rows: map[string]int64{"sessions": 2, "evidence": 5}}, nil
}

// The gateway's own pruning runs again and again with the cutoff of the moment, counts
// what it removed, survives a failed run and ends with the process.
func TestRetentionRuns(t *testing.T) {
	reg := metrics.New()
	f := &fakePruner{}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		retentionRuns(ctx, f, 90, reg, slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time { return now }, time.Millisecond, 5*time.Millisecond)
	}()
	waitFor := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			f.mu.Lock()
			got := len(f.cutoffs)
			f.mu.Unlock()
			if got >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d runs, want %d", got, n)
			}
		}
	}
	waitFor(2)
	f.mu.Lock()
	f.fail = true
	before := len(f.cutoffs)
	f.mu.Unlock()
	waitFor(before + 2)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end with its context")
	}
	if want := now.Add(-90 * 24 * time.Hour); !f.cutoffs[0].Equal(want) {
		t.Errorf("cutoff %v, want %v", f.cutoffs[0], want)
	}
	var text bytes.Buffer
	if err := reg.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`carthago_retention_runs_total{result="ok"}`, `carthago_retention_runs_total{result="error"}`, "carthago_retention_sessions_held 4", "carthago_retention_rows_pruned_total"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("metrics lack %q:\n%s", want, text.String())
		}
	}
}
