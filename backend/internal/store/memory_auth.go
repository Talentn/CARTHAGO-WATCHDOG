package store

import (
	"bytes"
	"context"
	"sort"
	"time"
)

type memAuth struct {
	users    []DashUser // index = id - 1
	codes    map[int64]map[string]bool
	invites  map[string]DashInvite
	sessions map[string]DashSession
	settings map[string]TenantSettings
	audit    []AuditEntry
	auditSeq int64
	floors   map[string]AuditFloor
	seal     func(string) string
	passkeys []Passkey
	passSeq  int64
	limits   map[[2]string]LoginLimit
}

func (m *Memory) au() *memAuth {
	if m.auth == nil {
		m.auth = &memAuth{codes: map[int64]map[string]bool{}, invites: map[string]DashInvite{}, sessions: map[string]DashSession{}, settings: map[string]TenantSettings{}, floors: map[string]AuditFloor{}}
	}
	return m.auth
}

func (a *memAuth) user(tenant string, id int64) *DashUser {
	if id < 1 || id > int64(len(a.users)) || a.users[id-1].TenantID != tenant {
		return nil
	}
	return &a.users[id-1]
}

func cloneUser(u *DashUser) *DashUser {
	c := *u
	c.TOTPSecret = append([]byte(nil), u.TOTPSecret...)
	if len(u.TOTPSecret) == 0 {
		c.TOTPSecret = nil
	}
	return &c
}

func (m *Memory) CountDashUsers(_ context.Context, tenant string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for i := range m.au().users {
		if m.auth.users[i].TenantID == tenant {
			n++
		}
	}
	return n, nil
}

func (m *Memory) CreateDashUser(_ context.Context, u *DashUser) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	for i := range a.users {
		if a.users[i].TenantID == u.TenantID && a.users[i].Name == u.Name {
			return ErrConflict
		}
	}
	u.ID = int64(len(a.users) + 1)
	a.users = append(a.users, *cloneUser(u))
	return nil
}

func (m *Memory) GetDashUser(_ context.Context, tenant string, id int64) (*DashUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.au().user(tenant, id)
	if u == nil {
		return nil, ErrNotFound
	}
	return cloneUser(u), nil
}

func (m *Memory) GetDashUserByName(_ context.Context, tenant, name string) (*DashUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	for i := range a.users {
		if a.users[i].TenantID == tenant && a.users[i].Name == name {
			return cloneUser(&a.users[i]), nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListDashUsers(_ context.Context, tenant string) ([]DashUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []DashUser
	for i := range m.au().users {
		if m.auth.users[i].TenantID == tenant {
			out = append(out, *cloneUser(&m.auth.users[i]))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) UpdateDashUser(_ context.Context, tenant string, id int64, ch DashUserChange) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.au().user(tenant, id)
	if cur == nil {
		return ErrNotFound
	}
	if ch.Role != nil {
		cur.Role = *ch.Role
	}
	if ch.Disabled != nil {
		cur.Disabled = *ch.Disabled
	}
	if ch.PasswordHash != nil {
		cur.PasswordHash, cur.PasswordChangedAt = *ch.PasswordHash, ch.PasswordChangedAt
	}
	if ch.TOTPSecret != nil {
		cur.TOTPSecret, cur.TOTPLastStep = nil, 0
		if len(*ch.TOTPSecret) > 0 {
			cur.TOTPSecret = append([]byte(nil), *ch.TOTPSecret...)
		}
	}
	if ch.LastLoginAt != nil {
		cur.LastLoginAt = *ch.LastLoginAt
	}
	return nil
}

func (m *Memory) AdvanceTOTPStep(_ context.Context, tenant string, userID, step int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.au().user(tenant, userID)
	if u == nil || u.TOTPLastStep >= step {
		return false, nil
	}
	u.TOTPLastStep = step
	return true, nil
}

func (m *Memory) SetRecoveryCodes(_ context.Context, tenant string, userID int64, hashes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.au().user(tenant, userID) == nil {
		return ErrNotFound
	}
	set := map[string]bool{}
	for _, h := range hashes {
		set[h] = true
	}
	m.au().codes[userID] = set
	return nil
}

func (m *Memory) UseRecoveryCode(_ context.Context, tenant string, userID int64, hash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	set := m.au().codes[userID]
	if m.auth.user(tenant, userID) == nil || !set[hash] {
		return false, nil
	}
	delete(set, hash)
	return true, nil
}

func (m *Memory) CountRecoveryCodes(_ context.Context, tenant string, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.au().user(tenant, userID) == nil {
		return 0, nil
	}
	return len(m.auth.codes[userID]), nil
}

func (m *Memory) AddPasskey(_ context.Context, p *Passkey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	if a.user(p.TenantID, p.UserID) == nil {
		return ErrNotFound
	}
	for i := range a.passkeys {
		if bytes.Equal(a.passkeys[i].CredentialID, p.CredentialID) {
			return ErrConflict
		}
	}
	a.passSeq++
	p.ID = a.passSeq
	c := *p
	c.CredentialID, c.PublicKey = bytes.Clone(p.CredentialID), bytes.Clone(p.PublicKey)
	a.passkeys = append(a.passkeys, c)
	return nil
}

func (m *Memory) ListPasskeys(_ context.Context, tenant string, userID int64) ([]Passkey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Passkey
	for _, p := range m.au().passkeys {
		if p.TenantID == tenant && p.UserID == userID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *Memory) PasskeyCounts(_ context.Context, tenant string) (map[int64]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[int64]int{}
	for _, p := range m.au().passkeys {
		if p.TenantID == tenant {
			out[p.UserID]++
		}
	}
	return out, nil
}

func (m *Memory) UsePasskey(_ context.Context, tenant string, userID, id int64, signCount uint32, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	for i := range a.passkeys {
		if p := &a.passkeys[i]; p.ID == id && p.TenantID == tenant && p.UserID == userID {
			p.SignCount, p.LastUsedAt = signCount, at
			return nil
		}
	}
	return ErrNotFound
}

func (m *Memory) deletePasskeys(tenant string, userID, id int64) int {
	a := m.au()
	kept := a.passkeys[:0]
	n := 0
	for _, p := range a.passkeys {
		if p.TenantID == tenant && p.UserID == userID && (id == 0 || p.ID == id) {
			n++
			continue
		}
		kept = append(kept, p)
	}
	a.passkeys = kept
	return n
}

func (m *Memory) DeletePasskey(_ context.Context, tenant string, userID, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id <= 0 || m.deletePasskeys(tenant, userID, id) == 0 {
		return ErrNotFound
	}
	return nil
}

func (m *Memory) DeletePasskeys(_ context.Context, tenant string, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deletePasskeys(tenant, userID, 0), nil
}

func (m *Memory) CreateDashInvite(_ context.Context, v *DashInvite) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.au().invites[v.TokenHash] = *v
	return nil
}

func (m *Memory) GetDashInvite(_ context.Context, tokenHash string, now time.Time) (*DashInvite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.au().invites[tokenHash]
	if !ok || !v.UsedAt.IsZero() || !v.ExpiresAt.After(now) {
		return nil, ErrNotFound
	}
	return &v, nil
}

func (m *Memory) RedeemDashInvite(_ context.Context, tokenHash string, now time.Time) (*DashInvite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.au().invites[tokenHash]
	if !ok || !v.UsedAt.IsZero() || !v.ExpiresAt.After(now) {
		return nil, ErrNotFound
	}
	v.UsedAt = now
	m.auth.invites[tokenHash] = v
	return &v, nil
}

func (m *Memory) ListDashInvites(_ context.Context, tenant string, now time.Time) ([]DashInvite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []DashInvite
	for _, v := range m.au().invites {
		if v.TenantID == tenant && v.UsedAt.IsZero() && v.ExpiresAt.After(now) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].TokenHash < out[j].TokenHash
	})
	return out, nil
}

func (m *Memory) RevokeDashInvite(_ context.Context, tenant, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.au().invites[tokenHash]
	if !ok || v.TenantID != tenant || !v.UsedAt.IsZero() {
		return ErrNotFound
	}
	delete(m.auth.invites, tokenHash)
	return nil
}

func (m *Memory) RevokeDashResets(_ context.Context, tenant string, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, v := range m.au().invites {
		if v.TenantID == tenant && v.Kind == InviteReset && v.UserID == userID && v.UsedAt.IsZero() {
			delete(m.auth.invites, k)
			n++
		}
	}
	return n, nil
}

func (m *Memory) PutDashSession(_ context.Context, x *DashSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.au().sessions[x.IDHash] = *x
	return nil
}

func (m *Memory) GetDashSession(_ context.Context, idHash string) (*DashSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	x, ok := m.au().sessions[idHash]
	if !ok {
		return nil, ErrNotFound
	}
	return &x, nil
}

func (m *Memory) TouchDashSession(_ context.Context, idHash string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if x, ok := m.au().sessions[idHash]; ok {
		x.LastSeenAt = at
		m.auth.sessions[idHash] = x
	}
	return nil
}

func (m *Memory) DeleteDashSession(_ context.Context, idHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.au().sessions, idHash)
	return nil
}

func (m *Memory) DeleteDashSessions(_ context.Context, tenant string, userID int64, exceptHash string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, x := range m.au().sessions {
		if x.TenantID == tenant && x.UserID == userID && k != exceptHash {
			delete(m.auth.sessions, k)
			n++
		}
	}
	return n, nil
}

func (m *Memory) ListDashSessions(_ context.Context, tenant string, userID int64, now time.Time) ([]DashSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []DashSession
	for _, x := range m.au().sessions {
		if x.TenantID == tenant && x.UserID == userID && x.ExpiresAt.After(now) {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeenAt.Equal(out[j].LastSeenAt) {
			return out[i].LastSeenAt.After(out[j].LastSeenAt)
		}
		return out[i].IDHash < out[j].IDHash
	})
	return out, nil
}

func (m *Memory) PruneDashSessions(_ context.Context, now, idleBefore time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, x := range m.au().sessions {
		if !x.ExpiresAt.After(now) || x.LastSeenAt.Before(idleBefore) {
			delete(m.auth.sessions, k)
		}
	}
	return nil
}

func (m *Memory) ConfirmDashSession(_ context.Context, idHash string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if x, ok := m.au().sessions[idHash]; ok {
		x.ReauthAt = at
		m.auth.sessions[idHash] = x
	}
	return nil
}

func (m *Memory) SetDashChallenge(_ context.Context, idHash, challenge string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if x, ok := m.au().sessions[idHash]; ok {
		x.Challenge = challenge
		m.auth.sessions[idHash] = x
	}
	return nil
}

func (m *Memory) TakeDashChallenge(_ context.Context, idHash, challenge string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	x, ok := m.au().sessions[idHash]
	if !ok || challenge == "" || x.Challenge != challenge {
		return false, nil
	}
	x.Challenge = ""
	m.auth.sessions[idHash] = x
	return true, nil
}

func (m *Memory) GetTenantSettings(_ context.Context, tenant string) (TenantSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.au().settings[tenant], nil
}

func (m *Memory) PutTenantSettings(_ context.Context, tenant string, t TenantSettings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.au().settings[tenant] = t
	return nil
}

func (m *Memory) SetAuditSeal(seal func(hash string) string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.au().seal = seal
}

func (m *Memory) AppendAudit(_ context.Context, e *AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	prev := a.floors[e.TenantID].Hash
	for i := len(a.audit) - 1; i >= 0; i-- {
		if a.audit[i].TenantID == e.TenantID {
			prev = a.audit[i].Hash
			break
		}
	}
	e.At = fromMS(ms(e.At))
	a.auditSeq++
	e.ID = a.auditSeq
	e.PrevHash, e.Hash, e.Seal = prev, auditHash(prev, e), ""
	if a.seal != nil {
		e.Seal = a.seal(e.Hash)
	}
	a.audit = append(a.audit, *e)
	return nil
}

func (m *Memory) ListAudit(_ context.Context, tenant string, f AuditFilter) ([]AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	limit := limitOr(f.Limit, 100)
	var out []AuditEntry
	for i := len(a.audit) - 1; i >= 0 && len(out) < limit; i-- {
		e := a.audit[i]
		if e.TenantID != tenant || f.BeforeID > 0 && e.ID >= f.BeforeID || !matchesAction(e.Action, f.ActionPrefixes) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func (m *Memory) AuditAfter(_ context.Context, tenant string, afterID int64, limit int) ([]AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit = limitOr(limit, 100)
	var out []AuditEntry
	for _, e := range m.au().audit {
		if e.TenantID == tenant && e.ID > afterID && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *Memory) VerifyAudit(_ context.Context, tenant string) (AuditCheck, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, i := m.au(), 0
	return checkAudit(tenant, a.floors[tenant], a.seal, func() (*AuditEntry, error) {
		for ; i < len(a.audit); i++ {
			if a.audit[i].TenantID == tenant {
				i++
				return &a.audit[i-1], nil
			}
		}
		return nil, nil
	})
}

func (m *Memory) PruneAudit(_ context.Context, tenant string, before time.Time, maxID int64, at time.Time) (int, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	var through int64
	var hash string
	for _, e := range a.audit {
		if e.TenantID == tenant && e.At.Before(before) && e.ID <= maxID {
			through, hash = e.ID, e.Hash
		}
	}
	if through == 0 {
		return 0, 0, nil
	}
	f := AuditFloor{ThroughID: through, Hash: hash, PrunedAt: at}
	if a.seal != nil {
		f.Seal = a.seal(floorSealInput(tenant, through, hash))
	}
	a.floors[tenant] = f
	kept := make([]AuditEntry, 0, len(a.audit))
	n := 0
	for _, e := range a.audit {
		if e.TenantID == tenant && e.ID <= through {
			n++
			continue
		}
		kept = append(kept, e)
	}
	a.audit = kept
	return n, through, nil
}

func (m *Memory) PutLoginLimit(_ context.Context, l LoginLimit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.au()
	if a.limits == nil {
		a.limits = map[[2]string]LoginLimit{}
	}
	a.limits[[2]string{l.Kind, l.Key}] = l
	return nil
}

func (m *Memory) DeleteLoginLimit(_ context.Context, kind, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.au().limits, [2]string{kind, key})
	return nil
}

func (m *Memory) LoginLimits(_ context.Context, now time.Time) ([]LoginLimit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []LoginLimit
	for k, l := range m.au().limits {
		if !l.Expires.After(now) {
			delete(m.auth.limits, k)
			continue
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}
