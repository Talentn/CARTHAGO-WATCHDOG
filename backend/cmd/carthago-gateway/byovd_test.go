package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"carthago/backend/internal/byovd"
)

func TestDriversImportBlocklistCLI(t *testing.T) {
	sum := sha256.Sum256([]byte("carthago-test-fixture:cli-blocklist"))
	sumHex := hex.EncodeToString(sum[:])

	dir := t.TempDir()
	inPath := filepath.Join(dir, "SiPolicy_Enforced.xml")
	outPath := filepath.Join(dir, "byovd-policy.json")
	xmlBody := `<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">
  <FileRules>
    <Deny ID="ID_DENY_1" FriendlyName="Fixture Driver" FileName="FixtureDrv.sys" Hash="` + strings.ToUpper(sumHex) + `" />
  </FileRules>
</SiPolicy>`
	if err := os.WriteFile(inPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := driversCommand([]string{"import-blocklist", "-in", inPath, "-out", outPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("import-blocklist exit %d: stderr=%q", code, stderr.String())
	}
	m, err := byovd.LoadFile(outPath)
	if err != nil {
		t.Fatalf("LoadFile(%s): %v", outPath, err)
	}
	if res := m.Match("any_name.sys", sumHex, "", ""); !res.Matched || res.Kind != byovd.MatchHash {
		t.Fatalf("imported policy hash match failed: %+v", res)
	}
}
