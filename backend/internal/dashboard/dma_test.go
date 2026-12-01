package dashboard

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

func TestDashboardSurfacesDMAProtectionStatus(t *testing.T) {
	if !slices.Contains(attestFlags(protocol.FlagDMAProtection), "DMA Protection") {
		t.Fatalf("attestFlags missing DMA Protection: %v", attestFlags(protocol.FlagDMAProtection))
	}

	st := store.NewMemory()
	f := newFixtureOn(t, st)
	now := f.now
	withDMA := &store.Session{
		SessionID:     "dma11111111111111111111111111111",
		TenantID:      "demo",
		PlayerHash:    "player-dma",
		DeviceID:      "dev-dma",
		TrustLevel:    protocol.TrustRankedBoot,
		AttestFlags:   protocol.FlagTPMDeviceKey | protocol.FlagDMAProtection,
		State:         store.SessionActive,
		CreatedAt:     now.Add(-time.Minute),
		LastHeartbeat: now,
		Bound:         true,
	}
	noDMA := &store.Session{
		SessionID:     "dma22222222222222222222222222222",
		TenantID:      "demo",
		PlayerHash:    "player-nodma",
		DeviceID:      "dev-nodma",
		TrustLevel:    protocol.TrustAttested,
		AttestFlags:   protocol.FlagTPMDeviceKey,
		State:         store.SessionActive,
		CreatedAt:     now.Add(-time.Minute),
		LastHeartbeat: now,
		Bound:         true,
	}
	if err := st.PutSession(t.Context(), withDMA); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSession(t.Context(), noDMA); err != nil {
		t.Fatal(err)
	}

	cookie := f.login(t, "demo", "demo-key")
	rWith := f.do(http.MethodGet, "/sessions/"+withDMA.SessionID, cookie, nil, nil)
	if rWith.Code != http.StatusOK {
		t.Fatalf("GET withDMA status = %d", rWith.Code)
	}
	if !strings.Contains(rWith.Body.String(), "DMA Protection") || !strings.Contains(rWith.Body.String(), "<b>enabled</b>") {
		t.Fatalf("session with DMA Protection should show enabled:\n%s", rWith.Body.String())
	}

	rNo := f.do(http.MethodGet, "/sessions/"+noDMA.SessionID, cookie, nil, nil)
	if rNo.Code != http.StatusOK {
		t.Fatalf("GET noDMA status = %d", rNo.Code)
	}
	if !strings.Contains(rNo.Body.String(), "not enabled or not reported") {
		t.Fatalf("session without DMA Protection should show not enabled or not reported:\n%s", rNo.Body.String())
	}
}
