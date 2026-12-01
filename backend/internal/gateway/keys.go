package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"carthago/backend/internal/protocol"
)

// Keys are the gateway's long-term Ed25519 keys. Phase 0 keeps the seeds in files under
// the data directory; production moves them to KMS (plan §4 signer).
//
// Overlap files for zero-downtime rotation (BE-07):
//   - token.next.key    staged next token key; published in public-keys.json before signing
//   - token.prev.key    retiring token key; kept published until existing tokens expire
//   - identity.next.key staged next identity key; published as server_identity_backup so
//     studios can ship a game build carrying both pins before promote
//   - identity.prev.key previous identity key kept on disk for rollback until retire
type Keys struct {
	Identity        ed25519.PrivateKey // signs Challenges and Notices; pinned in the client
	IdentityKID     string
	NextIdentity    ed25519.PrivateKey // staged next identity key (nil when not rotating)
	NextIdentityKID string
	PrevIdentity    ed25519.PrivateKey // retiring identity key kept for rollback only
	PrevIdentityKID string
	Token           ed25519.PrivateKey // signs session tokens; game servers verify offline
	TokenKID        string
	NextToken       ed25519.PrivateKey // staged next token key (published, not yet signing)
	NextTokenKID    string
	PrevToken       ed25519.PrivateKey // retiring token key (still published, no longer signing)
	PrevTokenKID    string
	// Review signs community review links (internal/review). It is a key of its own, so
	// a review link says nothing about the keys clients and game servers trust.
	Review []byte
	// TLSPins are the hex SHA-256 SPKI pins of the gateway TLS keys (current, then
	// backups) that clients and game servers pin; empty when serving plaintext.
	TLSPins []string
}

type PublishedKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

// PublicKeys is the key set studios provision into game servers and clients.
type PublicKeys struct {
	ServerIdentity       PublishedKey   `json:"server_identity"`
	ServerIdentityBackup *PublishedKey  `json:"server_identity_backup,omitempty"`
	TokenKeys            []PublishedKey `json:"token_keys"`
	TLSPins              []string       `json:"tls_spki_sha256,omitempty"`
}

func loadSeedIfExists(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- a key file in the data directory the operator named
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: want a %d-byte hex seed", path, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func generateSeedFile(path string) (ed25519.PrivateKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func loadOrCreateSeed(path string) (ed25519.PrivateKey, error) {
	if k, err := loadSeedIfExists(path); err != nil || k != nil {
		return k, err
	}
	return generateSeedFile(path)
}

func LoadOrCreateKeys(dir string) (*Keys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	id, err := loadOrCreateSeed(filepath.Join(dir, "identity.key"))
	if err != nil {
		return nil, err
	}
	nextID, err := loadSeedIfExists(filepath.Join(dir, "identity.next.key"))
	if err != nil {
		return nil, err
	}
	prevID, err := loadSeedIfExists(filepath.Join(dir, "identity.prev.key"))
	if err != nil {
		return nil, err
	}
	tok, err := loadOrCreateSeed(filepath.Join(dir, "token.key"))
	if err != nil {
		return nil, err
	}
	nextTok, err := loadSeedIfExists(filepath.Join(dir, "token.next.key"))
	if err != nil {
		return nil, err
	}
	prevTok, err := loadSeedIfExists(filepath.Join(dir, "token.prev.key"))
	if err != nil {
		return nil, err
	}
	rev, err := loadOrCreateSeed(filepath.Join(dir, "review.key"))
	if err != nil {
		return nil, err
	}
	k := &Keys{
		Review:      rev.Seed(),
		Identity:    id,
		IdentityKID: protocol.KeyID(id.Public().(ed25519.PublicKey)),
		Token:       tok,
		TokenKID:    protocol.KeyID(tok.Public().(ed25519.PublicKey)),
	}
	if nextID != nil {
		k.NextIdentity = nextID
		k.NextIdentityKID = protocol.KeyID(nextID.Public().(ed25519.PublicKey))
	}
	if prevID != nil {
		k.PrevIdentity = prevID
		k.PrevIdentityKID = protocol.KeyID(prevID.Public().(ed25519.PublicKey))
	}
	if nextTok != nil {
		k.NextToken = nextTok
		k.NextTokenKID = protocol.KeyID(nextTok.Public().(ed25519.PublicKey))
	}
	if prevTok != nil {
		k.PrevToken = prevTok
		k.PrevTokenKID = protocol.KeyID(prevTok.Public().(ed25519.PublicKey))
	}
	return k, nil
}

func publishedKey(p ed25519.PrivateKey, kid string) PublishedKey {
	return PublishedKey{KID: kid, PublicKey: hex.EncodeToString(p.Public().(ed25519.PublicKey))}
}

func (k *Keys) Public() PublicKeys {
	toks := []PublishedKey{publishedKey(k.Token, k.TokenKID)}
	seen := map[string]bool{k.TokenKID: true}
	if k.NextToken != nil && !seen[k.NextTokenKID] {
		toks = append(toks, publishedKey(k.NextToken, k.NextTokenKID))
		seen[k.NextTokenKID] = true
	}
	if k.PrevToken != nil && !seen[k.PrevTokenKID] {
		toks = append(toks, publishedKey(k.PrevToken, k.PrevTokenKID))
	}
	pk := PublicKeys{
		ServerIdentity: publishedKey(k.Identity, k.IdentityKID),
		TokenKeys:      toks,
		TLSPins:        k.TLSPins,
	}
	if k.NextIdentity != nil {
		b := publishedKey(k.NextIdentity, k.NextIdentityKID)
		pk.ServerIdentityBackup = &b
	}
	return pk
}

func (k *Keys) WritePublic(path string) error {
	b, err := json.MarshalIndent(k.Public(), "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil { // #nosec G306 -- public-keys.json holds public keys only and is handed to studios
		return err
	}
	return os.Rename(tmp, path)
}
