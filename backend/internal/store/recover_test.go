package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// What a gateway reads back after a restart: the sessions held as active, for every
// tenant, oldest first, and none that ended.
func activeSessions(t *testing.T, s interface {
	Store
	ActiveSessions(context.Context) ([]Session, error)
	Ping(context.Context) error
}) {
	t.Helper()
	ctx := context.Background()
	now := time.UnixMilli(1_790_000_000_000).UTC()
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if got, err := s.ActiveSessions(ctx); err != nil || len(got) != 0 {
		t.Fatalf("an empty store has %d active sessions, %v", len(got), err)
	}
	for _, d := range []string{"d1", "d2"} {
		if err := s.UpsertDevice(ctx, &Device{DeviceID: d, TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	put := func(id, tenant, device string, state SessionState, age time.Duration) {
		x := &Session{SessionID: id, TenantID: tenant, PlayerHash: "p-" + id, DeviceID: device, TrustLevel: 2, AttestFlags: 1<<63 | 9, State: state,
			CreatedAt: now.Add(-age), ExpiresAt: now.Add(time.Minute), LastHeartbeat: now.Add(-age / 2), Heartbeats: 7}
		if state == SessionKicked {
			x.KickReason = "heartbeat_timeout"
		}
		if err := s.PutSession(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	put("young", "t1", "d1", SessionActive, time.Minute)
	put("old", "t2", "d2", SessionActive, time.Hour)
	put("kicked", "t1", "d1", SessionKicked, time.Minute)
	put("closed", "t1", "d1", SessionClosed, time.Minute)
	got, err := s.ActiveSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].SessionID != "old" || got[1].SessionID != "young" {
		t.Fatalf("active sessions: %+v", got)
	}
	o := got[0]
	if o.TenantID != "t2" || o.PlayerHash != "p-old" || o.DeviceID != "d2" || o.TrustLevel != 2 || o.AttestFlags != 1<<63|9 || o.State != SessionActive ||
		o.Heartbeats != 7 || !o.CreatedAt.Equal(now.Add(-time.Hour)) || !o.LastHeartbeat.Equal(now.Add(-30*time.Minute)) || !o.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("a recovered session lost something: %+v", o)
	}
	// Once it has ended it is not read back again.
	put("old", "t2", "d2", SessionKicked, time.Hour)
	if got, _ := s.ActiveSessions(ctx); len(got) != 1 || got[0].SessionID != "young" {
		t.Fatalf("after one ended: %+v", got)
	}
}

func TestActiveSessionsMemory(t *testing.T) { activeSessions(t, NewMemory()) }

func TestActiveSessionsSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	activeSessions(t, s)
	// The same answer from a new process on the same file.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.ActiveSessions(context.Background()); err != nil || len(got) != 1 || got[0].SessionID != "young" {
		t.Fatalf("after a reopen: %+v %v", got, err)
	}
	// A closed database is not ready.
	s.Close()
	if err := s.Ping(context.Background()); err == nil {
		t.Fatal("Ping of a closed database succeeded")
	}
}
