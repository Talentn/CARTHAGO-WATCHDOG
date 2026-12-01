package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"carthago/backend/internal/byovd"
	"carthago/backend/internal/store"
)

func TestDriverListMatchesBYOVDPolicyHashEvenWhenRenamed(t *testing.T) {
	driver := listed("renamed_custom.sys", true)
	hashHex := hex.EncodeToString(driver.ImageHash)
	if len(driver.ImageHash) != sha256.Size {
		t.Fatalf("fixture hash len = %d, want %d", len(driver.ImageHash), sha256.Size)
	}

	m, err := byovd.NewFromPolicy(&byovd.PolicyFile{
		SchemaVersion: byovd.SchemaVersion,
		Entries: []byovd.DriverEntry{
			{Name: "original_vuln.sys", SHA256: hashHex, Family: "FixtureBYOVD"},
		},
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	nonce := [32]byte{9}
	pkg := signedList(nonce, listed("ntfs.sys", true), driver)

	// Without the policy hash, a renamed driver is not flagged.
	plain := readDriverListWith(pkg, nonce, bootRecord(false), byovd.Default())
	if plain.Flagged != 0 {
		t.Fatalf("without policy hash: Flagged = %d, want 0", plain.Flagged)
	}

	// With the policy hash, the exact SHA-256 flags the renamed driver.
	matched := readDriverListWith(pkg, nonce, bootRecord(false), m)
	if matched.Flagged != 1 {
		t.Fatalf("with policy hash: Flagged = %d, want 1", matched.Flagged)
	}
	if len(matched.Drivers[1].Flags) != 1 || matched.Drivers[1].Flags[0] != store.DriverFlagVulnerable {
		t.Fatalf("driver flags = %v, want [%s]", matched.Drivers[1].Flags, store.DriverFlagVulnerable)
	}
}
