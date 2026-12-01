package bans

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

func TestHourlyBanCapTurnsExcessIntoProposalsAndAlerts(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	var logBuf bytes.Buffer
	s := New(st, slog.New(slog.NewTextHandler(&logBuf, nil)))
	now := time.UnixMilli(1_700_000_000_000).UTC()
	s.Now = func() time.Time { return now }
	if err := s.SetPolicy(Policy{Mode: ModeEnforce, MinTier: analyzer.TierStrong, Duration: DefaultDuration, MaxPerHour: 2}); err != nil {
		t.Fatal(err)
	}

	trigger := func(tenant, player string) Outcome {
		t.Helper()
		ss := store.Session{SessionID: tenant + "-" + player, TenantID: tenant, PlayerHash: player, DeviceID: "dev-" + player, Bound: true}
		_ = st.PutSession(ctx, &ss)
		record(t, s, st, ss, "renderer_replaced", player)
		out, err := s.Consider(ctx, ss)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// First two players in studio t1 are banned automatically.
	for _, p := range []string{"p1", "p2"} {
		out := trigger("t1", p)
		if out.Ban == nil || !out.Created || out.Proposal != nil {
			t.Fatalf("%s: want automatic ban, got %+v", p, out)
		}
	}

	// Third player in t1 hits the cap: Would is false, Consider turns it into a proposal,
	// logs an ERROR alert, and increments the capped-bans counter.
	p3 := store.Session{SessionID: "t1-p3", TenantID: "t1", PlayerHash: "p3", DeviceID: "dev-p3", Bound: true}
	_ = st.PutSession(ctx, &p3)
	record(t, s, st, p3, "renderer_replaced", "p3")
	if s.Would(p3) {
		t.Fatal("Would returned true even though the hourly cap is reached")
	}
	out3, err := s.Consider(ctx, p3)
	if err != nil {
		t.Fatal(err)
	}
	if out3.Ban != nil || out3.Proposal == nil || out3.Decision.Action != ActionPropose || out3.Decision.Capped == "" {
		t.Fatalf("p3 past cap: %+v", out3)
	}
	if was, again, err := Replay(out3.Proposal.Decision); err != nil || !was.Same(again) || again.Action != ActionPropose {
		t.Fatalf("replay capped decision: %v %+v %+v", err, was, again)
	}
	if cappedBans, cappedProps := s.Capped(); cappedBans != 1 || cappedProps != 0 {
		t.Fatalf("capped counters: bans=%d props=%d", cappedBans, cappedProps)
	}
	if !strings.Contains(logBuf.String(), "alert=ban_cap") || !strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("expected ban_cap ERROR alert in logs, got: %s", logBuf.String())
	}

	// Another studio (t2) has its own independent hourly cap.
	outT2 := trigger("t2", "q1")
	if outT2.Ban == nil || !outT2.Created {
		t.Fatalf("studio t2 should not be affected by t1's cap: %+v", outT2)
	}

	// After an hour passes, t1 can enforce automatically again.
	now = now.Add(61 * time.Minute)
	out4 := trigger("t1", "p4")
	if out4.Ban == nil || !out4.Created {
		t.Fatalf("after 1h window passes: %+v", out4)
	}
}

func TestHourlyProposalCapInReviewMode(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	var logBuf bytes.Buffer
	s := New(st, slog.New(slog.NewTextHandler(&logBuf, nil)))
	now := time.UnixMilli(1_700_000_000_000).UTC()
	s.Now = func() time.Time { return now }
	if err := s.SetPolicy(Policy{Mode: ModeReview, MinTier: analyzer.TierStrong, Duration: DefaultDuration, MaxPerHour: 2}); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 3; i++ {
		p := fmt.Sprintf("r%d", i)
		ss := store.Session{SessionID: "s-" + p, TenantID: "t1", PlayerHash: p, DeviceID: "d-" + p, Bound: true}
		_ = st.PutSession(ctx, &ss)
		record(t, s, st, ss, "mapped_image", p)
		out, err := s.Consider(ctx, ss)
		if err != nil {
			t.Fatal(err)
		}
		if i <= 2 && out.Proposal == nil {
			t.Fatalf("%s: expected proposal", p)
		}
		if i == 3 && out.Proposal != nil {
			t.Fatalf("%s: expected proposal to be capped, got %+v", p, out.Proposal)
		}
	}
	if _, cappedProps := s.Capped(); cappedProps != 1 {
		t.Fatalf("capped proposals: %d", cappedProps)
	}
	if evs, _ := st.ListEvidence(ctx, "t1", store.EvidenceFilter{PlayerHash: "r3"}); len(evs) != 1 {
		t.Fatalf("evidence for capped proposal should remain on record: %+v", evs)
	}
	if !strings.Contains(logBuf.String(), "alert=ban_cap") {
		t.Fatalf("expected alert in log: %s", logBuf.String())
	}
}

func TestUnboundSessionEvidenceNeverBans(t *testing.T) {
	ctx := context.Background()
	s, st, _, _ := newService(t)
	// A legacy/unbound session row (Bound: false) with strong evidence on record.
	unbound := store.Session{SessionID: "s-unbound", TenantID: "t1", PlayerHash: "victim", DeviceID: "d-atk", Bound: false}
	_ = st.PutSession(ctx, &unbound)
	e := store.Evidence{TenantID: "t1", PlayerHash: "victim", SessionID: "s-unbound", Source: store.SourceClient, Rule: "renderer_replaced",
		Severity: int(analyzer.SeverityCritical), Score: 1, Integrity: true, Summary: "spoofed", ObservedAt: s.Now()}
	provenance.Stamp(&e, analyzer.TierStrong, store.ObserverClient, 1, "dxgi", "s-unbound")
	_ = st.AddEvidence(ctx, []store.Evidence{e})

	if out, err := s.Consider(ctx, unbound); err != nil || out.Ban != nil || out.Proposal != nil {
		t.Fatalf("unbound session Consider acted: %+v %v", out, err)
	}
	// Even if victim later signs in with a bound session, evidence from the unbound session is ignored.
	bound := store.Session{SessionID: "s-bound", TenantID: "t1", PlayerHash: "victim", DeviceID: "d-real", Bound: true}
	_ = st.PutSession(ctx, &bound)
	if out, err := s.Consider(ctx, bound); err != nil || out.Ban != nil || out.Proposal != nil || len(out.Decision.Counted) != 0 {
		t.Fatalf("evidence from unbound session leaked into bound session: %+v %v", out, err)
	}
}

func TestPolicyValidateCapBounds(t *testing.T) {
	p := DefaultPolicy()
	p.MaxPerHour = -1
	if err := p.Validate(); err == nil {
		t.Fatal("negative MaxPerHour accepted")
	}
	p.MaxPerHour = maxPerHourLimit + 1
	if err := p.Validate(); err == nil {
		t.Fatal("excessive MaxPerHour accepted")
	}
}
