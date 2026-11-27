package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// The same finding of a session is one row however often it is written; the same
// observation in many sessions adds to a player's risk once; and evidence that has
// expired, or that is advice or the scanner's health, adds nothing.
func TestEvidenceCountsOnce(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000).UTC()
	for name, st := range backends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := st.UpsertDevice(ctx, &Device{DeviceID: "dev-a", TenantID: "t1", PublicKey: []byte{1}, FirstSeen: now, LastSeen: now}); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"s1", "s2", "s3"} {
				if err := st.PutSession(ctx, &Session{SessionID: id, TenantID: "t1", PlayerHash: "max", DeviceID: "dev-a", State: SessionActive, CreatedAt: now, LastHeartbeat: now}); err != nil {
					t.Fatal(err)
				}
			}
			row := func(session, rule, class, fingerprint, dedup string, sev int, score float64, at, expires time.Time) Evidence {
				return Evidence{TenantID: "t1", PlayerHash: "max", SessionID: session, Source: SourceClient, Rule: rule, Severity: sev, Score: score, Summary: rule,
					Tier: 2, Class: class, Mechanism: "modules", Observer: ObserverClient, TrustLevel: 1, Fingerprint: fingerprint, Dedup: dedup, ObservedAt: at, ExpiresAt: expires}
			}
			end := now.Add(90 * 24 * time.Hour)
			// The same finding of one session, written three times (a restart, a retry).
			var first int64
			for i := range 3 {
				evs := []Evidence{row("s1", "foreign_module", "integrity", "fp-wall", "k1", 3, 1, now.Add(time.Duration(i)*time.Minute), end)}
				if err := st.AddEvidence(ctx, evs); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					first = evs[0].ID
				}
				if evs[0].ID != first || evs[0].Occurrences != i+1 {
					t.Fatalf("write %d: id %d (first %d), occurrences %d", i, evs[0].ID, first, evs[0].Occurrences)
				}
			}
			// The same observation in two more sessions, and other rows that count for nothing.
			more := []Evidence{
				row("s2", "foreign_module", "integrity", "fp-wall", "k1", 3, 1, now, end),
				row("s3", "foreign_module", "integrity", "fp-wall", "k1", 3, 0.5, now, end),
				row("s3", "code_changed", "integrity", "fp-old", "k2", 4, 1, now.Add(-100*24*time.Hour), now.Add(-10*24*time.Hour)),
				row("s3", "scanner_stalled", ClassHealth, "fp-health", "k3", 3, 1, now, end),
				row("s3", "oracle_opinion", ClassAdvisory, "fp-advice", "k4", 4, 1, now, end),
				row("s3", "debugger", "integrity", "fp-debug", "k5", 2, 0.5, now, end),
			}
			if err := st.AddEvidence(ctx, more); err != nil {
				t.Fatal(err)
			}
			all, err := st.ListEvidence(ctx, "t1", EvidenceFilter{PlayerHash: "max", Limit: 100})
			if err != nil || len(all) != 7 {
				t.Fatalf("rows: %d %v, want 7 (one for s1, six more)", len(all), err)
			}
			for _, e := range all {
				if e.ID == first && (e.Occurrences != 3 || !e.LastSeen.Equal(now.Add(2*time.Minute)) || !e.ObservedAt.Equal(now) || e.Tier != 2 || e.Class != "integrity" ||
					e.Mechanism != "modules" || e.Observer != ObserverClient || e.TrustLevel != 1 || e.Fingerprint != "fp-wall" || !e.ExpiresAt.Equal(end)) {
					t.Fatalf("the de-duplicated row: %+v", e)
				}
			}
			// What a decision reads: strong or better and not expired.
			active, _ := st.ListEvidence(ctx, "t1", EvidenceFilter{PlayerHash: "max", MinTier: 2, ActiveAt: now, Limit: 100})
			for _, e := range active {
				if e.Rule == "code_changed" {
					t.Fatalf("an expired row is listed as active: %+v", e)
				}
			}
			if len(active) != 6 {
				t.Fatalf("active rows: %d, want 6", len(active))
			}
			players, err := st.ListPlayers(ctx, "t1", PlayerFilter{Now: now})
			if err != nil || len(players) != 1 {
				t.Fatalf("players: %+v %v", players, err)
			}
			// One high observation at its highest score, and one medium one: nothing for
			// the two repeats, the expired critical row, the health row or the advice.
			want := RiskWeight[3]*1 + RiskWeight[2]*0.5
			if got := players[0].Risk; got < want-1e-9 || got > want+1e-9 {
				t.Fatalf("risk %v, want %v", got, want)
			}
			// Read after everything has expired, the player's risk is zero.
			later, _ := st.ListPlayers(ctx, "t1", PlayerFilter{Now: end.Add(time.Hour)})
			if len(later) != 1 || later[0].Risk != 0 {
				t.Fatalf("risk after the evidence expired: %+v", later)
			}
			o, err := st.Overview(ctx, "t1", now.Add(-24*time.Hour), now.Add(-time.Minute), now)
			if err != nil || o.FlaggedPlayers != 1 {
				t.Fatalf("overview: %+v %v", o, err)
			}
			if o, _ := st.Overview(ctx, "t1", now.Add(-24*time.Hour), now.Add(-time.Minute), end.Add(time.Hour)); o.FlaggedPlayers != 0 {
				t.Fatalf("a player is flagged on expired evidence: %+v", o)
			}
		})
	}
}

// A row whose writer set no provenance is below strong, of no class, and ends 90 days
// after it was observed: it can be shown and can never count toward a ban.
func TestEvidenceWithoutProvenance(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000).UTC()
	for name, st := range backends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			evs := []Evidence{{TenantID: "t1", PlayerHash: "max", SessionID: "s1", Source: SourceClient, Rule: "foreign_module", Severity: 4, Score: 1, Summary: "x", ObservedAt: now}}
			if err := st.AddEvidence(ctx, evs); err != nil {
				t.Fatal(err)
			}
			if err := st.AddEvidence(ctx, evs); err != nil {
				t.Fatal(err)
			}
			got, _ := st.ListEvidence(ctx, "t1", EvidenceFilter{PlayerHash: "max", Limit: 10})
			if len(got) != 2 {
				t.Fatalf("rows without a de-duplication key were merged: %d", len(got))
			}
			for _, e := range got {
				if e.Tier >= 2 || e.Class != "" || !e.ExpiresAt.Equal(now.Add(DefaultEvidenceLifetime)) || e.Occurrences != 1 {
					t.Fatalf("defaults: %+v", e)
				}
			}
			if strong, _ := st.ListEvidence(ctx, "t1", EvidenceFilter{PlayerHash: "max", MinTier: 2, Limit: 10}); len(strong) != 0 {
				t.Fatalf("a row without a tier is listed as strong: %+v", strong)
			}
		})
	}
}

// Bans with an end, proposals and appeals, in both stores.
func TestBanEndsProposalsAndAppeals(t *testing.T) {
	sq, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()
	for name, st := range map[string]BanStore{"sqlite": sq, "memory": NewMemory()} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			t0 := time.UnixMilli(1_700_000_000_000).UTC()
			week := t0.Add(7 * 24 * time.Hour)
			// The gateway's own ban needs an end, at most 30 days after it takes effect.
			auto := &Ban{TenantID: "t1", Ref: "B-A", PlayerHash: "p1", DeviceID: "d1", BannedBy: BanAutomatic, BannedAt: t0, EffectiveAt: t0}
			if err := st.AddBan(ctx, auto); !errors.Is(err, ErrAutomaticWithoutEnd) {
				t.Fatalf("an automatic ban without an end: %v", err)
			}
			auto.ExpiresAt = t0.Add(MaxAutomaticBan + time.Minute)
			if err := st.AddBan(ctx, auto); !errors.Is(err, ErrAutomaticWithoutEnd) {
				t.Fatalf("an automatic ban of more than 30 days: %v", err)
			}
			auto.ExpiresAt, auto.Tier, auto.Decision = week, 3, `{"action":"ban_temporary"}`
			if err := st.AddBan(ctx, auto); err != nil {
				t.Fatal(err)
			}
			got, err := st.StandingBan(ctx, "t1", "p1", "", t0)
			if err != nil || !got.Temporary() || !got.ExpiresAt.Equal(week) || got.Tier != 3 || got.Decision == "" || got.ConfirmedBy != "" || !got.Active(t0) {
				t.Fatalf("the ban: %+v %v", got, err)
			}
			// When its time is over it stands for nobody, by account or by device key.
			if _, err := st.StandingBan(ctx, "t1", "p1", "d1", week); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an expired ban stands: %v", err)
			}
			if _, err := st.StandingBan(ctx, "t1", "p2", "d1", week.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an expired ban stands for the device key: %v", err)
			}
			if b, err := st.GetBanByRef(ctx, "t1", "B-A"); err != nil || b.ID != auto.ID || !b.Expired(week) {
				t.Fatalf("GetBanByRef: %+v %v", b, err)
			}
			if _, err := st.GetBanByRef(ctx, "t2", "B-A"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("another tenant read the ban: %v", err)
			}
			// Review: by a person only; it can move or remove the end, and not once the ban is over.
			if _, err := st.ReviewBan(ctx, "t1", auto.ID, BanAutomatic, t0, nil, ""); !errors.Is(err, ErrNoReviewer) {
				t.Fatalf("reviewed by the gateway: %v", err)
			}
			if _, err := st.ReviewBan(ctx, "t2", auto.ID, "rex", t0, nil, ""); !errors.Is(err, ErrNotFound) {
				t.Fatalf("reviewed by another tenant: %v", err)
			}
			b, err := st.ReviewBan(ctx, "t1", auto.ID, "rev", t0.Add(time.Hour), nil, "")
			if err != nil || b.ConfirmedBy != "rev" || !b.ConfirmedAt.Equal(t0.Add(time.Hour)) || !b.ExpiresAt.Equal(week) {
				t.Fatalf("confirm: %+v %v", b, err)
			}
			b, err = st.ReviewBan(ctx, "t1", auto.ID, "ada", t0.Add(2*time.Hour), &time.Time{}, "case 12")
			if err != nil || b.Temporary() || b.OverrideReason != "case 12" || b.ConfirmedBy != "ada" {
				t.Fatalf("no end: %+v %v", b, err)
			}
			if _, err := st.StandingBan(ctx, "t1", "p1", "", week.Add(time.Hour)); err != nil {
				t.Fatalf("a ban without an end ended: %v", err)
			}
			short := &Ban{TenantID: "t1", Ref: "B-S", PlayerHash: "p5", BannedBy: "rev", BannedAt: t0, EffectiveAt: t0, ExpiresAt: t0.Add(time.Hour)}
			if err := st.AddBan(ctx, short); err != nil {
				t.Fatal(err)
			}
			if _, err := st.ReviewBan(ctx, "t1", short.ID, "rev", t0.Add(2*time.Hour), nil, ""); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an expired ban was reviewed: %v", err)
			}

			// Proposals: one open per player.
			p := &BanProposal{TenantID: "t1", PlayerHash: "p7", DeviceID: "d7", SessionID: "s7", Rule: "mapped_image", Reason: "x", Tier: 3, Decision: "{}", CreatedAt: t0}
			if created, err := st.AddBanProposal(ctx, p); err != nil || !created || p.ID == 0 || p.State != ProposalOpen {
				t.Fatalf("proposal: %+v %v", p, err)
			}
			dup := &BanProposal{TenantID: "t1", PlayerHash: "p7", Rule: "code_changed", CreatedAt: t0.Add(time.Minute)}
			if created, err := st.AddBanProposal(ctx, dup); err != nil || created || dup.ID != p.ID {
				t.Fatalf("a second open proposal for the player: %+v created=%v %v", dup, created, err)
			}
			if open, _ := st.ListBanProposals(ctx, "t2", ProposalOpen, 0); len(open) != 0 {
				t.Fatalf("another tenant lists the proposal: %+v", open)
			}
			if _, err := st.DecideBanProposal(ctx, "t2", p.ID, ProposalRejected, "rex", "no", "", t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("another tenant decided the proposal: %v", err)
			}
			done, err := st.DecideBanProposal(ctx, "t1", p.ID, ProposalRejected, "rev", "a mod", "", t0.Add(time.Hour))
			if err != nil || done.State != ProposalRejected || done.DecidedBy != "rev" || done.Note != "a mod" {
				t.Fatalf("decide: %+v %v", done, err)
			}
			if _, err := st.DecideBanProposal(ctx, "t1", p.ID, ProposalApproved, "rev", "", "B-X", t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a proposal was decided twice: %v", err)
			}
			if created, err := st.AddBanProposal(ctx, dup); err != nil || !created {
				t.Fatalf("a new proposal after the old one was decided: created=%v %v", created, err)
			}
			if open, _ := st.ListBanProposals(ctx, "t1", ProposalOpen, 0); len(open) != 1 {
				t.Fatalf("open proposals: %+v", open)
			}

			// Appeals: one open per ban.
			a := &BanAppeal{TenantID: "t1", BanID: auto.ID, BanRef: "B-A", PlayerHash: "p1", Statement: "not me", CreatedAt: t0}
			if created, err := st.AddBanAppeal(ctx, a); err != nil || !created || a.State != AppealOpen {
				t.Fatalf("appeal: %+v %v", a, err)
			}
			again := &BanAppeal{TenantID: "t1", BanID: auto.ID, BanRef: "B-A", PlayerHash: "p1", Statement: "again", CreatedAt: t0}
			if created, err := st.AddBanAppeal(ctx, again); err != nil || created || again.ID != a.ID {
				t.Fatalf("a second open appeal: %+v created=%v %v", again, created, err)
			}
			if _, err := st.DecideBanAppeal(ctx, "t2", a.ID, AppealUpheld, "rex", "no", t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("another tenant decided the appeal: %v", err)
			}
			d, err := st.DecideBanAppeal(ctx, "t1", a.ID, AppealUpheld, "bea", "the replay shows it", t0.Add(time.Hour))
			if err != nil || d.State != AppealUpheld || d.DecidedBy != "bea" || d.Statement != "not me" {
				t.Fatalf("decide: %+v %v", d, err)
			}
			list, _ := st.ListBanAppeals(ctx, "t1", "", auto.ID, 0)
			if open, _ := st.ListBanAppeals(ctx, "t1", AppealOpen, 0, 0); len(list) != 1 || len(open) != 0 {
				t.Fatalf("appeals: %+v open %+v", list, open)
			}
		})
	}
}
