// Package byovd implements a user-mode Bring Your Own Vulnerable Driver (BYOVD)
// denylist matcher over loaded kernel driver metadata reported by the Windows
// client or Windows' signed driver list.
//
// Matching distinguishes exact canonical SHA-256 hits (byovd_hash_match) loaded
// from an operator-supplied policy file (such as Microsoft's official
// Vulnerable Driver Blocklist SiPolicy XML or a converted Carthago JSON policy)
// from case-insensitive base-filename + optional signer/OEM family matches
// (byovd_name_match). Built-in defaults carry only documented driver family
// names and zero embedded hashes.
package byovd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MatchKind distinguishes exact SHA-256 matches from base-filename family matches.
type MatchKind string

const (
	MatchNone MatchKind = ""
	MatchHash MatchKind = "byovd_hash_match"
	MatchName MatchKind = "byovd_name_match"
)

// SchemaVersion is the current Carthago BYOVD JSON policy file format version.
const SchemaVersion = 1

// maxPolicyBytes caps policy file reads so a malformed or oversized file cannot
// exhaust gateway memory on startup or CLI import.
const maxPolicyBytes = 32 << 20

// DriverEntry describes one vulnerable driver rule in a BYOVD policy file.
type DriverEntry struct {
	// Name is the normalized base filename (for example "rtcore64.sys").
	Name string `json:"name,omitempty"`
	// SHA256 is an optional canonical lowercase 64-hex SHA-256 digest.
	SHA256 string `json:"sha256,omitempty"`
	// Signer is an optional case-insensitive signer thumbprint or publisher
	// substring required for a name match when populated.
	Signer string `json:"signer,omitempty"`
	// Family is an optional human-readable family or blocklist label.
	Family string `json:"family,omitempty"`
	// Source identifies where this entry came from (for example
	// "builtin-name-families" or "microsoft-wdac-blocklist").
	Source string `json:"source,omitempty"`
}

// PolicyFile is the structured JSON representation of a BYOVD blocklist.
type PolicyFile struct {
	SchemaVersion int           `json:"schema_version"`
	Source        string        `json:"source,omitempty"`
	Entries       []DriverEntry `json:"entries"`
}

// Result is the outcome of matching one driver observation against a Matcher.
type Result struct {
	Matched  bool
	Kind     MatchKind
	BaseName string
	SHA256   string
	Family   string
	Source   string
}

// BuiltinFamilies lists publicly documented vulnerable kernel driver families
// abused in BYOVD loaders. Several also ship with legitimate hardware utilities,
// so matches are treated as review/corroborating signals, never standalone bans.
var BuiltinFamilies = []string{
	"asio.sys",
	"asio2.sys",
	"asio64.sys",
	"asrdrv101.sys",
	"asrdrv102.sys",
	"asrdrv104.sys",
	"asrdrv106.sys",
	"asupio.sys",
	"aswarpot.sys",
	"atillk64.sys",
	"bs_def64.sys",
	"cpuz141_x64.sys",
	"dbk32.sys",
	"dbk64.sys",
	"dbutil_2_3.sys",
	"echo_driver.sys",
	"ene.sys",
	"gdrv.sys",
	"glckio2.sys",
	"inpoutx64.sys",
	"iqvw64e.sys",
	"kprocesshacker.sys",
	"mhyprot2.sys",
	"msio64.sys",
	"nicm.sys",
	"ntiolib_x64.sys",
	"phymemx64.sys",
	"procexp152.sys",
	"rtcore64.sys",
	"rwdrv.sys",
	"speedfan.sys",
	"truesight.sys",
	"winio64.sys",
	"winring0x64.sys",
	"zam64.sys",
	"zamguard64.sys",
}

// Matcher matches driver observations against exact SHA-256 digests and
// normalized base-filename (+ optional signer) rules. Safe for concurrent reads
// after construction.
type Matcher struct {
	byHash map[string]DriverEntry
	byName map[string][]DriverEntry
}

var defaultMatcher = newDefault()

// Default returns a Matcher preloaded with BuiltinFamilies (name-only; zero
// embedded SHA-256 hashes).
func Default() *Matcher {
	return defaultMatcher
}

func newDefault() *Matcher {
	m := &Matcher{
		byHash: map[string]DriverEntry{},
		byName: map[string][]DriverEntry{},
	}
	for _, name := range BuiltinFamilies {
		m.addEntry(DriverEntry{
			Name:   name,
			Family: strings.TrimSuffix(name, ".sys"),
			Source: "builtin-name-families",
		})
	}
	return m
}

// NewFromPolicy returns a Matcher combining BuiltinFamilies with entries from pf.
// If includeBuiltins is false, only entries in pf are loaded.
func NewFromPolicy(pf *PolicyFile, includeBuiltins bool) (*Matcher, error) {
	if pf == nil {
		if includeBuiltins {
			return Default(), nil
		}
		return &Matcher{byHash: map[string]DriverEntry{}, byName: map[string][]DriverEntry{}}, nil
	}
	var m *Matcher
	if includeBuiltins {
		m = newDefault()
	} else {
		m = &Matcher{
			byHash: map[string]DriverEntry{},
			byName: map[string][]DriverEntry{},
		}
	}
	for _, e := range pf.Entries {
		if e.Source == "" {
			e.Source = pf.Source
		}
		if err := m.addValidated(e); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// LoadFile loads a BYOVD blocklist from disk (either Microsoft WDAC SiPolicy XML
// or Carthago JSON) and merges it on top of BuiltinFamilies.
func LoadFile(path string) (*Matcher, error) {
	pf, err := ParseFile(path)
	if err != nil {
		return nil, err
	}
	return NewFromPolicy(pf, true)
}

// ParseFile reads a Microsoft Vulnerable Driver Blocklist XML file or a
// Carthago BYOVD JSON file from disk.
func ParseFile(path string) (*PolicyFile, error) {
	clean := filepath.Clean(path)
	f, err := os.Open(clean) // #nosec G304 -- operator-supplied blocklist path from CLI flag
	if err != nil {
		return nil, fmt.Errorf("open byovd blocklist %q: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read byovd blocklist %q: %w", path, err)
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("byovd blocklist %q exceeds %d bytes", path, maxPolicyBytes)
	}
	trimmed := bytes.TrimSpace(data)
	// Strip UTF-8 BOM if present.
	trimmed = bytes.TrimPrefix(trimmed, []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("byovd blocklist %q is empty", path)
	}
	if trimmed[0] == '<' || strings.EqualFold(filepath.Ext(clean), ".xml") {
		return ParseMicrosoftXML(bytes.NewReader(trimmed))
	}
	return ParseJSON(bytes.NewReader(trimmed))
}

// ParseJSON reads a Carthago BYOVD JSON policy file.
func ParseJSON(r io.Reader) (*PolicyFile, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("byovd json policy exceeds %d bytes", maxPolicyBytes)
	}
	var pf PolicyFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return nil, fmt.Errorf("parse byovd json: %w", err)
	}
	if pf.SchemaVersion == 0 {
		pf.SchemaVersion = SchemaVersion
	}
	if pf.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported byovd policy schema_version %d (want %d)", pf.SchemaVersion, SchemaVersion)
	}
	return &pf, nil
}

// WriteJSON serializes a PolicyFile in deterministic canonical JSON form.
func WriteJSON(w io.Writer, pf *PolicyFile) error {
	if pf == nil {
		return errors.New("nil policy file")
	}
	out := PolicyFile{
		SchemaVersion: pf.SchemaVersion,
		Source:        pf.Source,
		Entries:       make([]DriverEntry, len(pf.Entries)),
	}
	if out.SchemaVersion == 0 {
		out.SchemaVersion = SchemaVersion
	}
	copy(out.Entries, pf.Entries)
	sort.Slice(out.Entries, func(i, j int) bool {
		if out.Entries[i].SHA256 != out.Entries[j].SHA256 {
			return out.Entries[i].SHA256 < out.Entries[j].SHA256
		}
		if out.Entries[i].Name != out.Entries[j].Name {
			return out.Entries[i].Name < out.Entries[j].Name
		}
		return out.Entries[i].Family < out.Entries[j].Family
	})
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

type siPolicyXML struct {
	FileRules struct {
		Deny []siDenyRule `xml:"Deny"`
	} `xml:"FileRules"`
}

type siDenyRule struct {
	ID           string `xml:"ID,attr"`
	FriendlyName string `xml:"FriendlyName,attr"`
	Hash         string `xml:"Hash,attr"`
	FileName     string `xml:"FileName,attr"`
	FileAttrib   string `xml:"InternalName,attr"`
}

// ParseMicrosoftXML imports Deny rules from Microsoft's official Vulnerable
// Driver Blocklist SiPolicy XML (for example SiPolicy_Enforced.xml).
//
// Only canonical 64-hex SHA-256 hashes (non-SHA-1) and concrete non-wildcard
// .sys filenames are extracted.
func ParseMicrosoftXML(r io.Reader) (*PolicyFile, error) {
	var doc siPolicyXML
	dec := xml.NewDecoder(io.LimitReader(r, maxPolicyBytes))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse microsoft blocklist xml: %w", err)
	}
	pf := &PolicyFile{
		SchemaVersion: SchemaVersion,
		Source:        "microsoft-wdac-blocklist",
	}
	seenHash := map[string]bool{}
	seenName := map[string]bool{}
	for _, d := range doc.FileRules.Deny {
		family := sanitizeLabel(d.FriendlyName)
		if hash, ok := NormalizeSHA256(d.Hash); ok {
			if seenHash[hash] {
				continue
			}
			seenHash[hash] = true
			name := concreteDriverName(d.FileName)
			if name == "" {
				name = concreteDriverName(d.FileAttrib)
			}
			pf.Entries = append(pf.Entries, DriverEntry{
				Name:   name,
				SHA256: hash,
				Family: family,
				Source: "microsoft-wdac-blocklist",
			})
			continue
		}
		// Name-only Deny rule (skip wildcards like "*" and non-.sys rules).
		if d.Hash == "" {
			name := concreteDriverName(d.FileName)
			if name == "" {
				name = concreteDriverName(d.FileAttrib)
			}
			if name != "" && !seenName[name] {
				seenName[name] = true
				pf.Entries = append(pf.Entries, DriverEntry{
					Name:   name,
					Family: family,
					Source: "microsoft-wdac-blocklist",
				})
			}
		}
	}
	return pf, nil
}

func concreteDriverName(raw string) string {
	s := SanitizeBaseName(raw)
	if s == "" || strings.ContainsAny(s, "*?") {
		return ""
	}
	low := strings.ToLower(s)
	if !strings.HasSuffix(low, ".sys") {
		return ""
	}
	return low
}

func sanitizeLabel(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 96 {
			break
		}
	}
	return b.String()
}

// SanitizeBaseName returns only the base filename with any Windows or POSIX
// directory components and control characters removed. Never returns user paths.
func SanitizeBaseName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 64 {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "." || out == ".." {
		return ""
	}
	return out
}

// NormalizeSHA256 validates a 64-character hex SHA-256 digest and returns it
// in canonical lowercase form.
func NormalizeSHA256(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if len(s) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return strings.ToLower(s), true
}

func normalizedStem(baseName string) string {
	low := strings.ToLower(SanitizeBaseName(baseName))
	return strings.TrimSuffix(low, ".sys")
}

func (m *Matcher) addValidated(e DriverEntry) error {
	if e.SHA256 != "" {
		norm, ok := NormalizeSHA256(e.SHA256)
		if !ok {
			return fmt.Errorf("invalid sha256 %q in byovd policy", e.SHA256)
		}
		e.SHA256 = norm
	}
	if e.Name != "" {
		e.Name = strings.ToLower(SanitizeBaseName(e.Name))
	}
	if e.SHA256 == "" && e.Name == "" {
		return errors.New("byovd policy entry must specify sha256 or name")
	}
	e.Signer = strings.ToLower(strings.TrimSpace(e.Signer))
	e.Family = sanitizeLabel(e.Family)
	m.addEntry(e)
	return nil
}

func (m *Matcher) addEntry(e DriverEntry) {
	if e.SHA256 != "" {
		m.byHash[e.SHA256] = e
	}
	if e.Name != "" {
		stem := normalizedStem(e.Name)
		if stem != "" {
			// Avoid duplicating an identical (name, signer) rule.
			for i, existing := range m.byName[stem] {
				if existing.Signer == e.Signer {
					if e.Source != "" && existing.Source == "builtin-name-families" {
						m.byName[stem][i] = e
					}
					return
				}
			}
			m.byName[stem] = append(m.byName[stem], e)
		}
	}
}

// HashCount returns how many canonical SHA-256 hashes are loaded in the matcher.
func (m *Matcher) HashCount() int {
	if m == nil {
		return 0
	}
	return len(m.byHash)
}

// NameCount returns how many distinct normalized driver family names are loaded.
func (m *Matcher) NameCount() int {
	if m == nil {
		return 0
	}
	return len(m.byName)
}

// Match evaluates one loaded kernel driver against the denylist. Exact SHA-256
// matches always take precedence (byovd_hash_match) over base-filename family
// matches (byovd_name_match).
func (m *Matcher) Match(fileName, sha256Hex, signer, oem string) Result {
	if m == nil {
		m = Default()
	}
	base := SanitizeBaseName(fileName)
	normHash, hasHash := NormalizeSHA256(sha256Hex)
	if hasHash {
		if e, ok := m.byHash[normHash]; ok {
			outBase := base
			if outBase == "" {
				outBase = e.Name
			}
			return Result{
				Matched:  true,
				Kind:     MatchHash,
				BaseName: outBase,
				SHA256:   normHash,
				Family:   e.Family,
				Source:   e.Source,
			}
		}
	}
	stem := normalizedStem(base)
	if stem != "" {
		entries := m.byName[stem]
		lowSigner := strings.ToLower(strings.TrimSpace(signer))
		lowOEM := strings.ToLower(strings.TrimSpace(oem))
		for _, e := range entries {
			if e.Signer != "" {
				if !strings.Contains(lowSigner, e.Signer) && !strings.Contains(lowOEM, e.Signer) {
					continue
				}
			}
			return Result{
				Matched:  true,
				Kind:     MatchName,
				BaseName: base,
				SHA256:   normHash,
				Family:   e.Family,
				Source:   e.Source,
			}
		}
	}
	return Result{BaseName: base, SHA256: normHash}
}
