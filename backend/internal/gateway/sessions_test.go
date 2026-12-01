package gateway

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"carthago/backend/internal/store"
)

type blockingSessionStore struct {
	*store.Memory
	mu        sync.Mutex
	blockNext bool
	entered   chan struct{}
	release   chan struct{}
	writes    []store.SessionState
}

func (b *blockingSessionStore) PutSession(ctx context.Context, s *store.Session) error {
	b.mu.Lock()
	block := b.blockNext
	if block {
		b.blockNext = false
	}
	b.mu.Unlock()
	if block {
		close(b.entered)
		<-b.release
	}
	b.mu.Lock()
	b.writes = append(b.writes, s.State)
	b.mu.Unlock()
	return b.Memory.PutSession(ctx, s)
}

// A Heartbeat whose PutSession is slow or delayed must never overwrite a concurrent
// Kick back to SessionActive in the store.
func TestHeartbeatAndKickPersistRace(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	st := &blockingSessionStore{
		Memory:  store.NewMemory(),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	m := NewManager(st, slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time { return now })
	t.Cleanup(func() { m.Stop() })

	rec := store.Session{
		SessionID:  "s-race-1",
		TenantID:   "demo",
		PlayerHash: "alice",
		DeviceID:   "dev-1",
		Bound:      true,
		CreatedAt:  now,
		ExpiresAt:  now.Add(15 * time.Minute),
	}
	if err := m.Start(rec, time.Hour); err != nil {
		t.Fatal(err)
	}

	// Block Heartbeat inside PutSession while Kick runs concurrently.
	st.mu.Lock()
	st.blockNext = true
	st.mu.Unlock()

	hbDone := make(chan bool, 1)
	go func() { hbDone <- m.Heartbeat(rec.SessionID, time.Time{}) }()
	<-st.entered

	kickDone := make(chan struct{})
	go func() {
		m.Kick(rec.SessionID, "banned")
		close(kickDone)
	}()

	// Wait until Kick has flipped the in-memory session state and is waiting on persist.
	waitFor(t, "kick state flipped in memory", func() bool {
		s, ok := m.Get(rec.SessionID)
		return ok && s.State == store.SessionKicked
	})

	// Release Heartbeat's blocked PutSession; Kick's persist must run after it and
	// leave the store in SessionKicked.
	close(st.release)
	if !<-hbDone {
		t.Fatal("Heartbeat returned false")
	}
	<-kickDone

	got, err := st.GetSession(context.Background(), rec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != store.SessionKicked || got.KickReason != "banned" || got.Heartbeats != 1 {
		t.Fatalf("final stored session = %+v, want State=kicked KickReason=banned Heartbeats=1", got)
	}
	st.mu.Lock()
	last := st.writes[len(st.writes)-1]
	st.mu.Unlock()
	if last != store.SessionKicked {
		t.Fatalf("last persisted state = %v, want kicked (writes: %v)", last, st.writes)
	}
}
