package bans

import (
	"context"
	"time"

	"carthago/backend/internal/store"
)

// HourlyCapCounter tracks how many automatic bans and proposals the gateway has issued
// per studio in the trailing hour. Extracted as a narrow interface so multi-node
// deployments can back hourly caps with a shared hot-state store (such as Valkey)
// without rewriting the relational store or ban policy logic.
type HourlyCapCounter interface {
	AutomaticBansSince(ctx context.Context, tenant string, since time.Time) (int, error)
	RecordAutomaticBan(ctx context.Context, tenant string, at time.Time)
	ProposalsSince(ctx context.Context, tenant string, since time.Time) (int, error)
	RecordProposal(ctx context.Context, tenant string, at time.Time)
}

// StandingBanLookup resolves whether an account or device key has a standing ban and
// receives invalidations whenever a ban is created, confirmed, landed, or lifted.
// Extracted as an interface so a hot-state cache (such as Valkey) can sit in front of
// PostgreSQL without changing Service or store callers.
type StandingBanLookup interface {
	StandingBan(ctx context.Context, tenant, playerHash, deviceID string, now time.Time) (*store.Ban, error)
	Invalidate(ctx context.Context, tenant, playerHash, deviceID string)
}

type storeStandingBanLookup struct {
	st store.BanStore
}

func (l storeStandingBanLookup) StandingBan(ctx context.Context, tenant, playerHash, deviceID string, now time.Time) (*store.Ban, error) {
	return l.st.StandingBan(ctx, tenant, playerHash, deviceID, now)
}

func (storeStandingBanLookup) Invalidate(context.Context, string, string, string) {}

type storeHourlyCapCounter struct {
	st store.BanStore
}

func (c storeHourlyCapCounter) AutomaticBansSince(ctx context.Context, tenant string, since time.Time) (int, error) {
	rows, err := c.st.ListBans(ctx, tenant, capScan)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range rows {
		if rows[i].Automatic() && rows[i].BannedAt.After(since) {
			n++
		}
	}
	return n, nil
}

func (storeHourlyCapCounter) RecordAutomaticBan(context.Context, string, time.Time) {}

func (c storeHourlyCapCounter) ProposalsSince(ctx context.Context, tenant string, since time.Time) (int, error) {
	rows, err := c.st.ListBanProposals(ctx, tenant, "", capScan)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range rows {
		if rows[i].CreatedAt.After(since) {
			n++
		}
	}
	return n, nil
}

func (storeHourlyCapCounter) RecordProposal(context.Context, string, time.Time) {}
