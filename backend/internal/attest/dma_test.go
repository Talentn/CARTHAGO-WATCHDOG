package attest

import (
	"slices"
	"testing"
)

func TestVBSStateDMAProtectionEnforced(t *testing.T) {
	zero, one := uint64(0), uint64(1)
	if (VBSState{}).DMAProtectionEnforced() {
		t.Fatal("nil IOMMURequired should not report DMA protection enforced")
	}
	if (VBSState{IOMMURequired: &zero}).DMAProtectionEnforced() {
		t.Fatal("zero IOMMURequired should not report DMA protection enforced")
	}
	if !(VBSState{IOMMURequired: &one}).DMAProtectionEnforced() {
		t.Fatal("non-zero IOMMURequired should report DMA protection enforced")
	}
}

func TestEvaluatePolicyRequireDMAProtection(t *testing.T) {
	base := &SecurityState{
		SecureBoot:    true,
		HVCI:          true,
		DMAProtection: false,
		CodeIntegrity: "enabled",
	}

	// Default policy: DMA Protection is optional, so Ranked passes.
	res := EvaluatePolicy(true, base, PolicyOptions{RequireDMAProtection: false})
	if !res.Ranked || len(res.RankedFailures) != 0 {
		t.Fatalf("default policy without DMA: %+v", res)
	}

	// Strict policy: DMA Protection required, so Ranked fails with a clear reason.
	res = EvaluatePolicy(true, base, PolicyOptions{RequireDMAProtection: true})
	if res.Ranked || !slices.Contains(res.RankedFailures, "Kernel DMA Protection (IOMMU) not enabled") {
		t.Fatalf("require DMA without DMA enabled: %+v", res)
	}

	// With DMA Protection enabled, strict policy passes.
	withDMA := *base
	withDMA.DMAProtection = true
	res = EvaluatePolicy(true, &withDMA, PolicyOptions{RequireDMAProtection: true})
	if !res.Ranked || len(res.RankedFailures) != 0 {
		t.Fatalf("require DMA with DMA enabled: %+v", res)
	}
}
