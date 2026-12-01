package store

import (
	"context"
	"sort"
	"sync"
	"time"
)

type Memory struct {
	mu               sync.Mutex
	auth             *memAuth
	devices          map[string]Device
	sessions         map[string]Session
	attestations     []Attestation
	evid             *memEvidence
	play             *memGameplay
	oracle           *memOracle
	bans             *memBans
	cheats           []KnownCheat
	cheatSeq         int64
	proposalAccounts map[string]int
	dismissedCheats  map[[2]string]bool
	econ             *memEconomy
	drivers          *memDrivers
	replays          map[[2]string]MatchReplay
	toxicity         *memToxicity
	reports          *memReports
	outlines         map[[2]string]MapOutline
	review           *memReview
	sdkBuilds        []SDKBuild
	spent            map[[2]string]time.Time
}

func NewMemory() *Memory {
	return &Memory{devices: map[string]Device{}, sessions: map[string]Session{}}
}

func (m *Memory) GetDevice(_ context.Context, id string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return nil, ErrNotFound
	}
	return &d, nil
}

func (m *Memory) UpsertDevice(_ context.Context, d *Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.devices[d.DeviceID]; ok && !old.FirstSeen.IsZero() {
		d.FirstSeen = old.FirstSeen
	}
	m.devices[d.DeviceID] = *d
	return nil
}

// ActiveSessions returns every session held as active, oldest first.
func (m *Memory) ActiveSessions(_ context.Context) ([]Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Session
	for _, s := range m.sessions {
		if s.State == SessionActive {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// Ping always succeeds: the memory store has nothing that can stop answering.
func (m *Memory) Ping(context.Context) error { return nil }

func (m *Memory) PutSession(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.SessionID] = *s
	return nil
}

func (m *Memory) SpendTicket(_ context.Context, tenant, nonce string, expires, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, until := range m.spent {
		if until.Before(now) {
			delete(m.spent, k)
		}
	}
	k := [2]string{tenant, nonce}
	if _, used := m.spent[k]; used {
		return false, nil
	}
	if m.spent == nil {
		m.spent = map[[2]string]time.Time{}
	}
	m.spent[k] = expires
	return true, nil
}

func (m *Memory) GetSession(_ context.Context, id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	return &s, nil
}

func (m *Memory) AddAttestation(_ context.Context, a *Attestation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attestations = append(m.attestations, *a)
	return nil
}

func (m *Memory) Close() error { return nil }
