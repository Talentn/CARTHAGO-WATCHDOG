package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func exercise(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := s.GetDevice(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetDevice missing: %v", err)
	}
	d := &Device{DeviceID: "dev1", TenantID: "t", KeyAlg: 2, PublicKey: []byte{4, 1, 2}, FirstSeen: now, LastSeen: now}
	if err := s.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Minute)
	bound := *d
	bound.AKPublic, bound.BoundVia, bound.EKCertMatches, bound.LastSeen, bound.FirstSeen = []byte{9, 9}, "ek-certify", true, later, later
	bound.EKChain, bound.EKChainRoot = "verified", "CN=Test Root"
	if err := s.UpsertDevice(ctx, &bound); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDevice(ctx, "dev1")
	if err != nil || string(got.AKPublic) != "\x09\x09" || !got.EKCertMatches || got.EKChain != "verified" || got.EKChainRoot != "CN=Test Root" || !got.FirstSeen.Equal(now) || !got.LastSeen.Equal(later) {
		t.Fatalf("device after upsert: %+v %v", got, err)
	}

	x := &Session{SessionID: "s1", TenantID: "t", PlayerHash: "p", DeviceID: "dev1", TrustLevel: 3, AttestFlags: 1<<63 | 5,
		State: SessionActive, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute), LastHeartbeat: now}
	if err := s.PutSession(ctx, x); err != nil {
		t.Fatal(err)
	}
	x.State, x.KickReason, x.Heartbeats = SessionKicked, "heartbeat_timeout", 7
	if err := s.PutSession(ctx, x); err != nil {
		t.Fatal(err)
	}
	gs, err := s.GetSession(ctx, "s1")
	if err != nil || gs.State != SessionKicked || gs.KickReason != "heartbeat_timeout" || gs.Heartbeats != 7 || gs.AttestFlags != 1<<63|5 || !gs.ExpiresAt.Equal(x.ExpiresAt) {
		t.Fatalf("session: %+v %v", gs, err)
	}
	if err := s.AddAttestation(ctx, &Attestation{SessionID: "s1", DeviceID: "dev1", VerifiedAt: now, QuoteOK: true, CodeIntegrity: "enabled"}); err != nil {
		t.Fatal(err)
	}
}

func TestMemory(t *testing.T) { exercise(t, NewMemory()) }

func TestPostgres(t *testing.T) {
	ctx := context.Background()
	dsn := newTestSchema(t)
	s, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, s)
	s.Close()
	s, err = OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.GetDevice(ctx, "dev1"); err != nil {
		t.Fatalf("not persisted: %v", err)
	}
}

// A database from a newer gateway is refused rather than opened and written with an older
// idea of the schema.
func TestPostgresRefusesNewerSchema(t *testing.T) {
	ctx := context.Background()
	dsn := newTestSchema(t)
	s, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO schema_migrations (number, name, applied_ms) VALUES (9999, 'future_feature', 1)`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err := OpenPostgres(ctx, dsn); err == nil {
		s.Close()
		t.Fatal("opened a database with a newer schema migration")
	} else if !strings.Contains(err.Error(), "9999_future_feature") || !strings.Contains(err.Error(), "newer than this gateway") {
		t.Fatalf("unexpected error: %v", err)
	}
}
