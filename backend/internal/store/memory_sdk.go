package store

import (
	"context"
	"sort"
)

func (m *Memory) PutSDKBuild(_ context.Context, b *SDKBuild) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, have := range m.sdkBuilds {
		if have.TenantID != b.TenantID {
			continue
		}
		if have.CodeID == b.CodeID {
			return ErrDuplicate
		}
		n++
	}
	if n >= MaxSDKBuilds {
		return ErrLimit
	}
	m.sdkBuilds = append(m.sdkBuilds, *b)
	return nil
}

func (m *Memory) SDKBuild(_ context.Context, tenant, codeID string) (*SDKBuild, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.sdkBuilds {
		if b.TenantID == tenant && b.CodeID == codeID {
			return &b, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListSDKBuilds(_ context.Context, tenant string) ([]SDKBuild, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []SDKBuild
	for _, b := range m.sdkBuilds {
		if b.TenantID == tenant {
			b.Code = nil
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].AddedAt.After(out[j].AddedAt) })
	return out, nil
}

func (m *Memory) RemoveSDKBuild(_ context.Context, tenant, codeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, b := range m.sdkBuilds {
		if b.TenantID == tenant && b.CodeID == codeID {
			m.sdkBuilds = append(m.sdkBuilds[:i:i], m.sdkBuilds[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}
