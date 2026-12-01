package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// KeyRotationPhase selects one step of a zero-downtime key rotation (BE-07).
type KeyRotationPhase string

const (
	PhaseStage   KeyRotationPhase = "stage"
	PhasePromote KeyRotationPhase = "promote"
	PhaseRetire  KeyRotationPhase = "retire"
	PhaseForce   KeyRotationPhase = "force"
)

// ParseKeyRotationPhase parses stage, promote, retire, or force.
func ParseKeyRotationPhase(s string) (KeyRotationPhase, error) {
	switch KeyRotationPhase(s) {
	case PhaseStage, PhasePromote, PhaseRetire, PhaseForce:
		return KeyRotationPhase(s), nil
	default:
		return "", fmt.Errorf("unknown phase %q (want stage, promote, retire, or force)", s)
	}
}

// RotateTokenKey advances token-key rotation in dir and updates public-keys.json.
//
//   - stage:   creates token.next.key (0600); public-keys.json lists [active, next].
//     Distribute public-keys.json / restart so game servers accept both keys before promote.
//   - promote: moves token.key -> token.prev.key and token.next.key -> token.key;
//     public-keys.json lists [new-active, prev]. Gateway signs with new key while game
//     servers still accept tokens minted under prev until TokenTTL expires.
//   - retire:  removes token.prev.key; public-keys.json lists [new-active] only.
//   - force:   emergency replacement for a leaked key; replaces token.key immediately and
//     removes any staged/previous overlap files.
func RotateTokenKey(dir string, phase KeyRotationPhase) (*Keys, error) {
	return rotateKeyPair(dir, "token", phase)
}

// RotateIdentityKey advances identity-key rotation in dir and updates public-keys.json.
//
//   - stage:   creates identity.next.key (0600); public-keys.json publishes both
//     server_identity and server_identity_backup. Studios must ship a game build carrying
//     both pins ("<current>,<backup>") before promote.
//   - promote: moves identity.key -> identity.prev.key and identity.next.key -> identity.key.
//     Clients with both pins reconnect seamlessly; clients built with only the old single
//     pin fail verification until updated.
//   - retire:  removes identity.prev.key.
//   - force:   emergency replacement for a leaked key; replaces identity.key immediately and
//     removes any staged/previous overlap files.
func RotateIdentityKey(dir string, phase KeyRotationPhase) (*Keys, error) {
	return rotateKeyPair(dir, "identity", phase)
}

func rotateKeyPair(dir, base string, phase KeyRotationPhase) (*Keys, error) {
	active := filepath.Join(dir, base+".key")
	next := filepath.Join(dir, base+".next.key")
	prev := filepath.Join(dir, base+".prev.key")
	if _, err := os.Stat(active); err != nil {
		return nil, fmt.Errorf("%s not found in %s: initialize the gateway data directory first", base+".key", dir)
	}
	// Preserve any tls_spki_sha256 already recorded in public-keys.json.
	tlsPins := readExistingTLSPins(filepath.Join(dir, "public-keys.json"))

	switch phase {
	case PhaseStage:
		if _, err := os.Stat(next); err == nil {
			return nil, fmt.Errorf("%s already exists: promote or remove it before staging another key", base+".next.key")
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		if _, err := generateSeedFile(next); err != nil {
			return nil, err
		}

	case PhasePromote:
		if _, err := loadSeedIfExists(next); err != nil {
			return nil, err
		} else if _, err := os.Stat(next); os.IsNotExist(err) {
			return nil, fmt.Errorf("%s does not exist: run -phase stage first", base+".next.key")
		}
		if err := os.Rename(active, prev); err != nil {
			return nil, fmt.Errorf("move %s to %s: %w", base+".key", base+".prev.key", err)
		}
		if err := os.Rename(next, active); err != nil {
			// Best-effort rollback so active is never left missing.
			_ = os.Rename(prev, active)
			return nil, fmt.Errorf("promote %s to %s: %w", base+".next.key", base+".key", err)
		}

	case PhaseRetire:
		if _, err := os.Stat(prev); os.IsNotExist(err) {
			return nil, fmt.Errorf("%s does not exist: nothing to retire", base+".prev.key")
		} else if err != nil {
			return nil, err
		}
		if err := os.Remove(prev); err != nil {
			return nil, err
		}

	case PhaseForce:
		if _, err := generateSeedFile(active); err != nil {
			return nil, err
		}
		for _, p := range []string{next, prev} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
		}

	default:
		return nil, errors.New("invalid key rotation phase")
	}

	keys, err := LoadOrCreateKeys(dir)
	if err != nil {
		return nil, err
	}
	keys.TLSPins = tlsPins
	if err := keys.WritePublic(filepath.Join(dir, "public-keys.json")); err != nil {
		return nil, err
	}
	return keys, nil
}

func readExistingTLSPins(pubPath string) []string {
	b, err := os.ReadFile(pubPath) // #nosec G304 -- public-keys.json inside the operator-supplied data directory
	if err != nil {
		return nil
	}
	var pk PublicKeys
	if err := json.Unmarshal(b, &pk); err != nil {
		return nil
	}
	return pk.TLSPins
}
