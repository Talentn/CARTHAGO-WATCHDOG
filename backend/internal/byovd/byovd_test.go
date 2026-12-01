package byovd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixtureSHA256(label string) string {
	sum := sha256.Sum256([]byte("carthago-test-fixture:" + label))
	return hex.EncodeToString(sum[:])
}

func TestDefaultMatcherHasFamiliesAndNoEmbeddedHashes(t *testing.T) {
	m := Default()
	if m.HashCount() != 0 {
		t.Fatalf("Default() must ship zero embedded hashes, got %d", m.HashCount())
	}
	if m.NameCount() < 35 {
		t.Fatalf("Default() name count = %d, want >= 35", m.NameCount())
	}
	for _, sample := range []string{
		"RTCore64.sys", "DBUtil_2_3.sys", "iqvw64e.sys", "gdrv.sys", "gdrv",
		"ene.sys", "AsIO2.sys", "AsUpIO.sys", "zam64.sys", "procexp152.sys",
	} {
		r := m.Match(sample, "", "", "")
		if !r.Matched || r.Kind != MatchName {
			t.Errorf("Match(%q) = %+v, want matched %s", sample, r, MatchName)
		}
	}
	if r := m.Match("ntoskrnl.exe", "", "", ""); r.Matched {
		t.Fatalf("benign kernel image matched: %+v", r)
	}
}

func TestSanitizeBaseNameStripsPaths(t *testing.T) {
	cases := map[string]string{
		`C:\Users\alice\Downloads\RTCore64.sys`: "RTCore64.sys",
		`\SystemRoot\System32\drivers\gdrv.sys`: "gdrv.sys",
		`../../tmp/iqvw64e.sys`:                 "iqvw64e.sys",
		"AsIO2.sys\r\n\x00":                     "AsIO2.sys",
		"  ":                                    "",
		"..":                                    "",
	}
	for in, want := range cases {
		if got := SanitizeBaseName(in); got != want {
			t.Errorf("SanitizeBaseName(%q) = %q, want %q", in, got, want)
		}
	}
	r := Default().Match(`C:\Users\alice\Desktop\AsIO2.sys`, "", "", "")
	if !r.Matched || r.Kind != MatchName || r.BaseName != "AsIO2.sys" {
		t.Fatalf("path was not sanitized in match result: %+v", r)
	}
	if strings.Contains(r.BaseName, "alice") || strings.Contains(r.BaseName, `\`) {
		t.Fatalf("user directory leaked in BaseName: %q", r.BaseName)
	}
}

func TestHashMatchTakesPrecedenceOverNameMatch(t *testing.T) {
	h := fixtureSHA256("renamed-driver")
	pf := &PolicyFile{
		SchemaVersion: SchemaVersion,
		Source:        "test-policy",
		Entries: []DriverEntry{
			{Name: "custom.sys", SHA256: strings.ToUpper(h), Family: "TestFamily"},
		},
	}
	m, err := NewFromPolicy(pf, true)
	if err != nil {
		t.Fatal(err)
	}
	if m.HashCount() != 1 {
		t.Fatalf("HashCount = %d, want 1", m.HashCount())
	}
	// Even when the attacker renames the file, exact SHA-256 still triggers byovd_hash_match.
	r := m.Match("harmless_name.sys", h, "", "")
	if !r.Matched || r.Kind != MatchHash || r.SHA256 != h || r.Family != "TestFamily" {
		t.Fatalf("hash match failed: %+v", r)
	}
	// When both hash and known name match, hash match takes precedence.
	r2 := m.Match("RTCore64.sys", h, "", "")
	if !r2.Matched || r2.Kind != MatchHash {
		t.Fatalf("hash precedence failed: %+v", r2)
	}
}

func TestSignerConstrainedNameMatch(t *testing.T) {
	pf := &PolicyFile{
		SchemaVersion: SchemaVersion,
		Entries: []DriverEntry{
			{Name: "vendorio.sys", Signer: "acme corp", Family: "VendorIO"},
		},
	}
	m, err := NewFromPolicy(pf, false)
	if err != nil {
		t.Fatal(err)
	}
	if r := m.Match("vendorio.sys", "", "", "Other Vendor"); r.Matched {
		t.Fatalf("mismatched signer should not match: %+v", r)
	}
	if r := m.Match("vendorio.sys", "", "", "Acme Corp Driver"); !r.Matched || r.Kind != MatchName {
		t.Fatalf("matching OEM signer failed: %+v", r)
	}
}

func TestParseMicrosoftXMLAndJSONRoundTrip(t *testing.T) {
	h1 := fixtureSHA256("wdac-entry-1")
	h2 := fixtureSHA256("wdac-entry-2")
	xmlDoc := `<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">
  <FileRules>
    <Deny ID="ID_DENY_SHA1_IGNORED" FriendlyName="Legacy SHA1" Hash="0123456789ABCDEF0123456789ABCDEF01234567" />
    <Deny ID="ID_DENY_SHA256_1" FriendlyName="Test Vulnerable Driver 1" FileName="TestVuln1.sys" Hash="` + strings.ToUpper(h1) + `" />
    <Deny ID="ID_DENY_SHA256_2" FriendlyName="Test Vulnerable Driver 2" Hash="` + h2 + `" />
    <Deny ID="ID_DENY_NAME_ONLY" FriendlyName="Named Driver" FileName="NamedVuln.sys" />
    <Deny ID="ID_DENY_WILDCARD" FriendlyName="Wildcard Ignored" FileName="*" />
  </FileRules>
</SiPolicy>`

	pf, err := ParseMicrosoftXML(strings.NewReader(xmlDoc))
	if err != nil {
		t.Fatalf("ParseMicrosoftXML: %v", err)
	}
	if len(pf.Entries) != 3 {
		t.Fatalf("got %d entries, want 3 (2 SHA-256 + 1 concrete name): %+v", len(pf.Entries), pf.Entries)
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, pf); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	pf2, err := ParseJSON(&buf)
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	if len(pf2.Entries) != 3 {
		t.Fatalf("round-trip entries = %d, want 3", len(pf2.Entries))
	}

	// Verify LoadFile auto-detects XML and JSON files on disk.
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "SiPolicy_Enforced.xml")
	if err := os.WriteFile(xmlPath, []byte(xmlDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := LoadFile(xmlPath)
	if err != nil {
		t.Fatalf("LoadFile XML: %v", err)
	}
	if r := m.Match("renamed.sys", h1, "", ""); !r.Matched || r.Kind != MatchHash {
		t.Fatalf("XML-loaded hash match failed: %+v", r)
	}
	if r := m.Match("namedvuln.sys", "", "", ""); !r.Matched || r.Kind != MatchName {
		t.Fatalf("XML-loaded name match failed: %+v", r)
	}
}
