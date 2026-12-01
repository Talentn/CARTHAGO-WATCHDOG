package protocol

import "testing"

func TestDMAProtectionTrustPolicy(t *testing.T) {
	rankedWithoutDMA := rankedMask
	rankedWithDMA := rankedMask | FlagDMAProtection

	// Backward compatibility: default TrustLevel grants level 3 without DMA Protection.
	if got := TrustLevel(rankedWithoutDMA); got != TrustRankedBoot {
		t.Fatalf("TrustLevel(ranked without DMA) = %d, want %d", got, TrustRankedBoot)
	}
	if got := TrustLevel(rankedWithDMA); got != TrustRankedBoot {
		t.Fatalf("TrustLevel(ranked with DMA) = %d, want %d", got, TrustRankedBoot)
	}
	if got := TrustLevelWithPolicy(rankedWithoutDMA, false); got != TrustRankedBoot {
		t.Fatalf("TrustLevelWithPolicy(without DMA, require=false) = %d, want %d", got, TrustRankedBoot)
	}

	// Studio policy enabled: require DMA Protection for Ranked (level 3); absent caps at level 2.
	if got := TrustLevelWithPolicy(rankedWithoutDMA, true); got != TrustAttested {
		t.Fatalf("TrustLevelWithPolicy(without DMA, require=true) = %d, want %d", got, TrustAttested)
	}
	if got := TrustLevelWithPolicy(rankedWithDMA, true); got != TrustRankedBoot {
		t.Fatalf("TrustLevelWithPolicy(with DMA, require=true) = %d, want %d", got, TrustRankedBoot)
	}

	// Software key or expired attestation still caps as before even if DMA bit is set.
	if got := TrustLevelWithPolicy(FlagDMAProtection, true); got != TrustSoftware {
		t.Fatalf("software key with DMA bit: got %d, want %d", got, TrustSoftware)
	}
	if got := TrustLevelWithPolicy(rankedWithDMA|FlagAttestationExpired, true); got != TrustTPMKey {
		t.Fatalf("expired attestation with DMA bit: got %d, want %d", got, TrustTPMKey)
	}
}
