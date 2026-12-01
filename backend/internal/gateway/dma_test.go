package gateway

import (
	"crypto/ed25519"
	"io"
	"log/slog"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

func TestSoftwareClientCannotClaimDMAProtectionFlag(t *testing.T) {
	e := newEnv(t)
	e.gw.cfg.RequireDMAProtection = true
	// Software client handshake even when EnvReport claims DMA Protection ON must never
	// receive FlagDMAProtection (untrusted self-report without a verified TPM quote).
	c, err := handshakeAs(t, e, softwareKey(), "player-dma", false, func(h *pb.Hello) {
		h.Env = &pb.EnvReport{
			OsBuild:       "Windows 11",
			DmaProtection: pb.DmaProtectionStatus_DMA_PROTECTION_STATUS_ON,
		}
	})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if c.session.TrustLevel != protocol.TrustSoftware {
		t.Fatalf("trust level = %d, want %d", c.session.TrustLevel, protocol.TrustSoftware)
	}
	if c.session.AttestFlags&protocol.FlagDMAProtection != 0 {
		t.Fatalf("software session must not get FlagDMAProtection: %#x", c.session.AttestFlags)
	}
}

func TestReattestPreservesRequireDMAProtectionPolicy(t *testing.T) {
	rankedNoDMA := protocol.FlagTPMDeviceKey | protocol.FlagDeviceKeyCertified | protocol.FlagAKBoundToEK |
		protocol.FlagQuoteVerified | protocol.FlagSecureBoot | protocol.FlagHVCI |
		protocol.FlagTestSigningOff | protocol.FlagKernelDebugOff | protocol.FlagBootDebugOff |
		protocol.FlagCodeIntegrity | protocol.FlagEKCertMatches | protocol.FlagEKChainVerified

	keys, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g := New(
		Config{Tenants: map[string]string{"t": "k"}, RequireDMAProtection: true},
		keys,
		store.NewMemory(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	now := time.Unix(1_700_000_000, 0)
	dk := softwareKey()
	sess := &sessionCtx{
		claims:    protocol.Claims{TrustLevel: protocol.TrustLevelWithPolicy(rankedNoDMA, true), AttestFlags: rankedNoDMA},
		devicePub: ed25519.PublicKey(dk.pub),
	}
	r := g.newReattest(sess, make([]byte, protocol.SessionIDLen), now)
	r.apply(&sess.claims)
	if sess.claims.TrustLevel != protocol.TrustAttested {
		t.Fatalf("without DMA flag under RequireDMAProtection, trust = %d, want %d", sess.claims.TrustLevel, protocol.TrustAttested)
	}

	sess.claims.AttestFlags = rankedNoDMA | protocol.FlagDMAProtection
	r.apply(&sess.claims)
	if sess.claims.TrustLevel != protocol.TrustRankedBoot {
		t.Fatalf("with DMA flag under RequireDMAProtection, trust = %d, want %d", sess.claims.TrustLevel, protocol.TrustRankedBoot)
	}
}
