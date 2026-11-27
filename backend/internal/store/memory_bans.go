package store

import (
	"context"
	"sort"
	"time"
)

type memBans struct {
	bans      []Ban
	proposals []BanProposal
	appeals   []BanAppeal
	delay     map[string]time.Duration
	shadow    map[string]time.Duration
}

func (m *Memory) bn() *memBans {
	if m.bans == nil {
		m.bans = &memBans{delay: map[string]time.Duration{}, shadow: map[string]time.Duration{}}
	}
	return m.bans
}

func (m *Memory) AddBan(_ context.Context, b *Ban) error {
	if !b.endAllowed() {
		return ErrAutomaticWithoutEnd
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	b.ID = int64(len(mb.bans) + 1)
	mb.bans = append(mb.bans, *b)
	return nil
}

func (m *Memory) LiftBan(_ context.Context, tenant string, id int64, by, note string, at time.Time) (*Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	if id < 1 || id > int64(len(mb.bans)) {
		return nil, ErrNotFound
	}
	b := &mb.bans[id-1]
	if b.TenantID != tenant || b.Lifted() {
		return nil, ErrNotFound
	}
	b.LiftedBy, b.LiftedAt, b.LiftNote = by, at, note
	out := *b
	return &out, nil
}

func (m *Memory) ListBans(_ context.Context, tenant string, limit int) ([]Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	var out []Ban
	for i := len(mb.bans) - 1; i >= 0 && len(out) < limitOr(limit, 200); i-- {
		if mb.bans[i].TenantID == tenant {
			out = append(out, mb.bans[i])
		}
	}
	return out, nil
}

func (m *Memory) GetBan(_ context.Context, tenant string, id int64) (*Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	if id < 1 || id > int64(len(mb.bans)) || mb.bans[id-1].TenantID != tenant {
		return nil, ErrNotFound
	}
	out := mb.bans[id-1]
	return &out, nil
}

func (m *Memory) GetBanByRef(_ context.Context, tenant, ref string) (*Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	for i := len(mb.bans) - 1; i >= 0; i-- {
		if mb.bans[i].TenantID == tenant && mb.bans[i].Ref == ref {
			out := mb.bans[i]
			return &out, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ReviewBan(_ context.Context, tenant string, id int64, by string, at time.Time, expires *time.Time, override string) (*Ban, error) {
	if by == "" || by == BanAutomatic {
		return nil, ErrNoReviewer
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	if id < 1 || id > int64(len(mb.bans)) {
		return nil, ErrNotFound
	}
	b := &mb.bans[id-1]
	if b.TenantID != tenant || b.Lifted() || b.Expired(at) {
		return nil, ErrNotFound
	}
	b.ConfirmedBy, b.ConfirmedAt = by, at
	if expires != nil {
		b.ExpiresAt, b.OverrideReason = *expires, override
	}
	out := *b
	return &out, nil
}

func (m *Memory) AddBanProposal(_ context.Context, p *BanProposal) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	for _, have := range mb.proposals {
		if have.TenantID == p.TenantID && have.PlayerHash == p.PlayerHash && have.State == ProposalOpen {
			*p = have
			return false, nil
		}
	}
	p.ID, p.State = int64(len(mb.proposals)+1), ProposalOpen
	mb.proposals = append(mb.proposals, *p)
	return true, nil
}

func (m *Memory) ListBanProposals(_ context.Context, tenant, state string, limit int) ([]BanProposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	var out []BanProposal
	for i := len(mb.proposals) - 1; i >= 0 && len(out) < limitOr(limit, 200); i-- {
		if p := mb.proposals[i]; p.TenantID == tenant && (state == "" || p.State == state) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *Memory) DecideBanProposal(_ context.Context, tenant string, id int64, state, by, note, banRef string, at time.Time) (*BanProposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	if id < 1 || id > int64(len(mb.proposals)) {
		return nil, ErrNotFound
	}
	p := &mb.proposals[id-1]
	if p.TenantID != tenant || p.State != ProposalOpen {
		return nil, ErrNotFound
	}
	p.State, p.DecidedBy, p.DecidedAt, p.Note, p.BanRef = state, by, at, note, banRef
	out := *p
	return &out, nil
}

func (m *Memory) AddBanAppeal(_ context.Context, a *BanAppeal) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	for _, have := range mb.appeals {
		if have.TenantID == a.TenantID && have.BanID == a.BanID && have.State == AppealOpen {
			*a = have
			return false, nil
		}
	}
	a.ID, a.State = int64(len(mb.appeals)+1), AppealOpen
	mb.appeals = append(mb.appeals, *a)
	return true, nil
}

func (m *Memory) ListBanAppeals(_ context.Context, tenant, state string, banID int64, limit int) ([]BanAppeal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	var out []BanAppeal
	for i := len(mb.appeals) - 1; i >= 0 && len(out) < limitOr(limit, 200); i-- {
		if a := mb.appeals[i]; a.TenantID == tenant && (state == "" || a.State == state) && (banID == 0 || a.BanID == banID) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *Memory) DecideBanAppeal(_ context.Context, tenant string, id int64, state, by, note string, at time.Time) (*BanAppeal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	if id < 1 || id > int64(len(mb.appeals)) {
		return nil, ErrNotFound
	}
	a := &mb.appeals[id-1]
	if a.TenantID != tenant || a.State != AppealOpen {
		return nil, ErrNotFound
	}
	a.State, a.DecidedBy, a.DecidedAt, a.Note = state, by, at, note
	out := *a
	return &out, nil
}

func (m *Memory) StandingBan(_ context.Context, tenant, playerHash, deviceID string, now time.Time) (*Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var found *Ban
	for i := range m.bn().bans {
		b := &m.bans.bans[i]
		if b.TenantID != tenant || b.Lifted() || b.Expired(now) || (b.PlayerHash != playerHash && (deviceID == "" || b.DeviceID != deviceID)) {
			continue
		}
		if found == nil || b.EffectiveAt.Before(found.EffectiveAt) {
			found = b
		}
	}
	if found == nil {
		return nil, ErrNotFound
	}
	out := *found
	return &out, nil
}

func (m *Memory) BanDelay(_ context.Context, tenant string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bn().delay[tenant], nil
}

func (m *Memory) SetBanDelay(_ context.Context, tenant string, d time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bn().delay[tenant] = clampBanDelay(d)
	return nil
}

func (m *Memory) ShadowPeriod(_ context.Context, tenant string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bn().shadow[tenant], nil
}

func (m *Memory) SetShadowPeriod(_ context.Context, tenant string, d time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bn().shadow[tenant] = clampShadowPeriod(d)
	return nil
}

func (m *Memory) ListShadowBans(_ context.Context, tenant string) ([]Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Ban
	for _, b := range m.bn().bans {
		if b.Shadow && !b.Lifted() && b.LandedAt.IsZero() && (tenant == "" || b.TenantID == tenant) {
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EffectiveAt.Before(out[j].EffectiveAt) })
	return out, nil
}

func (m *Memory) LandShadowBan(_ context.Context, tenant string, id int64, at time.Time) (*Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	if id < 1 || id > int64(len(mb.bans)) {
		return nil, ErrNotFound
	}
	b := &mb.bans[id-1]
	if b.TenantID != tenant || !b.Shadow || b.Lifted() || !b.LandedAt.IsZero() {
		return nil, ErrNotFound
	}
	b.LandedAt = at
	if at.Before(b.EffectiveAt) {
		b.EffectiveAt = at
	}
	out := *b
	return &out, nil
}

func (m *Memory) ListShadowMembers(_ context.Context, tenant, of string) ([]Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.bn()
	var out []Ban
	for i := len(mb.bans) - 1; i >= 0 && of != ""; i-- {
		if b := mb.bans[i]; b.TenantID == tenant && b.ShadowOf == of {
			out = append(out, b)
		}
	}
	return out, nil
}
