package dashboard

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"unicode/utf8"

	"carthago/backend/internal/store"
)

// Passkeys are WebAuthn credentials (W3C Web Authentication, Level 2). This file is the
// server's half of the two ceremonies: taking a new credential's public key, and checking
// a signature made with one. It uses the standard library only. A WebAuthn package would
// bring a CBOR codec, a JWT library and TPM and metadata code along for attestation
// formats the dashboard does not ask for: it requests attestation "none", so what has to
// be read is one small CBOR map and one COSE key.
//
// What is checked, for both ceremonies: the browser's statement of what it did (the
// ceremony type, this server's one-time challenge, the origin the page was opened under),
// the authenticator's statement (the relying-party id it signed for, that the user was
// present and was verified by PIN or biometrics) and, for a sign-in, the signature over
// both with the stored public key. Which make of authenticator it is, is not checked.

// COSE algorithm identifiers the dashboard accepts.
const (
	coseES256 = -7   // ECDSA, P-256, SHA-256
	coseEdDSA = -8   // Ed25519
	coseRS256 = -257 // RSA PKCS#1 v1.5, SHA-256
)

// Authenticator data flags.
const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttested     = 0x40
	flagExtensions   = 0x80
)

var (
	errCBOR            = errors.New("malformed CBOR")
	errPasskey         = errors.New("the passkey's answer does not check out")
	errPasskeyUnknown  = errors.New("that passkey does not belong to this account")
	errPasskeyCounter  = errors.New("the passkey's use counter went backwards")
	errPasskeyUnverify = errors.New("the authenticator did not verify the user")
)

// cborItem reads one CBOR data item from b and returns it with the bytes after it. It
// reads what an authenticator writes and nothing more: integers come back as int64, byte
// and text strings, arrays as []any, maps with integer or text keys as map[any]any, and
// true, false and null. Indefinite lengths, tags, floats and duplicate keys are errors.
func cborItem(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 || depth > 6 {
		return nil, nil, errCBOR
	}
	major, info := b[0]>>5, b[0]&0x1f
	b = b[1:]
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		size := 1 << (info - 24)
		if len(b) < size {
			return nil, nil, errCBOR
		}
		for _, c := range b[:size] {
			n = n<<8 | uint64(c)
		}
		b = b[size:]
	default:
		return nil, nil, errCBOR
	}
	switch major {
	case 0:
		if n > math.MaxInt64 {
			return nil, nil, errCBOR
		}
		return int64(n), b, nil
	case 1:
		if n >= math.MaxInt64 {
			return nil, nil, errCBOR
		}
		return -1 - int64(n), b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		if major == 2 {
			return bytes.Clone(b[:n]), b[n:], nil
		}
		if !utf8.Valid(b[:n]) {
			return nil, nil, errCBOR
		}
		return string(b[:n]), b[n:], nil
	case 4:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		out := make([]any, 0, n)
		for range n {
			var v any
			var err error
			if v, b, err = cborItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		return out, b, nil
	case 5:
		if n > uint64(len(b))/2 {
			return nil, nil, errCBOR
		}
		out := make(map[any]any, n)
		for range n {
			var k, v any
			var err error
			if k, b, err = cborItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, nil, errCBOR
			}
			if _, dup := out[k]; dup {
				return nil, nil, errCBOR
			}
			if v, b, err = cborItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			out[k] = v
		}
		return out, b, nil
	case 7:
		switch info {
		case 20:
			return false, b, nil
		case 21:
			return true, b, nil
		case 22:
			return nil, b, nil
		}
	}
	return nil, nil, errCBOR
}

// coseKey turns a COSE_Key map into a public key of one of the accepted algorithms.
func coseKey(m map[any]any) (crypto.PublicKey, int, error) {
	num := func(label int64) (int64, bool) {
		v, ok := m[label].(int64)
		return v, ok
	}
	raw := func(label int64) []byte {
		v, _ := m[label].([]byte)
		return v
	}
	kty, _ := num(1)
	alg, _ := num(3)
	crv, _ := num(-1)
	switch {
	case kty == 2 && alg == coseES256 && crv == 1:
		x, y := raw(-2), raw(-3)
		if len(x) != 32 || len(y) != 32 {
			return nil, 0, errPasskey
		}
		// ParseUncompressedPublicKey refuses a point that is not on the curve.
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, 0, errPasskey
		}
		return pub, coseES256, nil
	case kty == 1 && alg == coseEdDSA && crv == 6:
		x := raw(-2)
		if len(x) != ed25519.PublicKeySize {
			return nil, 0, errPasskey
		}
		return ed25519.PublicKey(x), coseEdDSA, nil
	case kty == 3 && alg == coseRS256:
		n, e := raw(-1), raw(-2)
		if len(n) < 256 || len(n) > 1024 || len(e) == 0 || len(e) > 4 {
			return nil, 0, errPasskey
		}
		exp := 0
		for _, c := range e {
			exp = exp<<8 | int(c)
		}
		if exp < 3 || exp%2 == 0 {
			return nil, 0, errPasskey
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}, coseRS256, nil
	}
	return nil, 0, errors.New("the passkey uses a signature algorithm the dashboard does not accept")
}

// authenticatorData is what the authenticator itself states, and signs.
type authenticatorData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
	// credentialID, key and alg are set when the data carries a new credential.
	credentialID []byte
	key          crypto.PublicKey
	alg          int
}

func parseAuthenticatorData(b []byte) (*authenticatorData, error) {
	if len(b) < 37 {
		return nil, errPasskey
	}
	d := &authenticatorData{rpIDHash: b[:32], flags: b[32], signCount: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if d.flags&flagAttested != 0 {
		if len(rest) < 18 {
			return nil, errPasskey
		}
		idLen := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if idLen == 0 || idLen > 1023 || len(rest) < idLen {
			return nil, errPasskey
		}
		d.credentialID, rest = bytes.Clone(rest[:idLen]), rest[idLen:]
		v, after, err := cborItem(rest, 0)
		if err != nil {
			return nil, errPasskey
		}
		m, ok := v.(map[any]any)
		if !ok {
			return nil, errPasskey
		}
		if d.key, d.alg, err = coseKey(m); err != nil {
			return nil, err
		}
		rest = after
	}
	if d.flags&flagExtensions != 0 {
		v, after, err := cborItem(rest, 0)
		if _, ok := v.(map[any]any); err != nil || !ok {
			return nil, errPasskey
		}
		rest = after
	}
	if len(rest) != 0 {
		return nil, errPasskey
	}
	return d, nil
}

// relyingParty is the dashboard as a passkey knows it: the host name the credential is
// bound to, and the origin the browser must report.
type relyingParty struct {
	ID     string
	Origin string
}

// passkeyAnswer is what static/passkey.js posts back: the browser's credential, each
// binary field in unpadded base64url.
type passkeyAnswer struct {
	ID                string `json:"id"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AttestationObject string `json:"attestationObject"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

type passkeyParts struct {
	id, clientData, attestation, authData, signature []byte
}

func parsePasskeyAnswer(field string) (*passkeyParts, error) {
	var a passkeyAnswer
	if field == "" || json.Unmarshal([]byte(field), &a) != nil {
		return nil, errPasskey
	}
	var p passkeyParts
	for _, f := range []struct {
		dst *[]byte
		src string
	}{{&p.id, a.ID}, {&p.clientData, a.ClientDataJSON}, {&p.attestation, a.AttestationObject}, {&p.authData, a.AuthenticatorData}, {&p.signature, a.Signature}} {
		b, err := base64.RawURLEncoding.DecodeString(f.src)
		if err != nil {
			return nil, errPasskey
		}
		*f.dst = b
	}
	if len(p.id) == 0 || len(p.id) > 1023 || len(p.clientData) == 0 {
		return nil, errPasskey
	}
	return &p, nil
}

// checkClientData checks what the browser says it did: the ceremony, the challenge this
// server issued, and the origin of the page. The origin is what makes a passkey resist
// phishing: a look-alike site gets an answer that names the look-alike.
func checkClientData(raw []byte, ceremony, challenge string, rp relyingParty) error {
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return errPasskey
	}
	if c.Type != ceremony || challenge == "" || subtle.ConstantTimeCompare([]byte(c.Challenge), []byte(challenge)) != 1 ||
		c.Origin != rp.Origin || c.CrossOrigin {
		return errPasskey
	}
	return nil
}

func (d *authenticatorData) check(rp relyingParty) error {
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(d.rpIDHash, want[:]) != 1 || d.flags&flagUserPresent == 0 {
		return errPasskey
	}
	if d.flags&flagUserVerified == 0 {
		return errPasskeyUnverify
	}
	return nil
}

// verifyRegistration checks the answer to a "create a passkey" request and returns the
// new credential: its id, its public key and the authenticator's counter.
func verifyRegistration(rp relyingParty, challenge, field string) (*store.Passkey, error) {
	p, err := parsePasskeyAnswer(field)
	if err != nil {
		return nil, err
	}
	if err := checkClientData(p.clientData, "webauthn.create", challenge, rp); err != nil {
		return nil, err
	}
	v, rest, err := cborItem(p.attestation, 0)
	obj, ok := v.(map[any]any)
	if err != nil || !ok || len(rest) != 0 {
		return nil, errPasskey
	}
	raw, _ := obj["authData"].([]byte)
	d, err := parseAuthenticatorData(raw)
	if err != nil {
		return nil, err
	}
	if err := d.check(rp); err != nil {
		return nil, err
	}
	if d.key == nil || !bytes.Equal(d.credentialID, p.id) {
		return nil, errPasskey
	}
	der, err := x509.MarshalPKIXPublicKey(d.key)
	if err != nil {
		return nil, errPasskey
	}
	return &store.Passkey{CredentialID: d.credentialID, PublicKey: der, Alg: d.alg, SignCount: d.signCount, RPID: rp.ID}, nil
}

// verifyAssertion checks the answer to a "use a passkey" request against the account's
// passkeys and returns the one that signed, with the authenticator's new counter.
func verifyAssertion(rp relyingParty, challenge, field string, keys []store.Passkey) (*store.Passkey, uint32, error) {
	p, err := parsePasskeyAnswer(field)
	if err != nil {
		return nil, 0, err
	}
	var key *store.Passkey
	for i := range keys {
		if bytes.Equal(keys[i].CredentialID, p.id) {
			key = &keys[i]
		}
	}
	if key == nil || key.RPID != rp.ID {
		return nil, 0, errPasskeyUnknown
	}
	if err := checkClientData(p.clientData, "webauthn.get", challenge, rp); err != nil {
		return nil, 0, err
	}
	d, err := parseAuthenticatorData(p.authData)
	if err != nil {
		return nil, 0, err
	}
	if err := d.check(rp); err != nil {
		return nil, 0, err
	}
	pub, err := x509.ParsePKIXPublicKey(key.PublicKey)
	if err != nil {
		return nil, 0, errPasskey
	}
	clientHash := sha256.Sum256(p.clientData)
	signed := append(bytes.Clone(p.authData), clientHash[:]...)
	digest := sha256.Sum256(signed)
	ok := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		ok = key.Alg == coseES256 && ecdsa.VerifyASN1(k, digest[:], p.signature)
	case ed25519.PublicKey:
		ok = key.Alg == coseEdDSA && ed25519.Verify(k, signed, p.signature)
	case *rsa.PublicKey:
		ok = key.Alg == coseRS256 && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], p.signature) == nil
	}
	if !ok {
		return nil, 0, errPasskey
	}
	// An authenticator that counts its uses never repeats or lowers the number. One that
	// does was copied, or the answer is an old one. Synced passkeys keep no counter (0).
	if (d.signCount != 0 || key.SignCount != 0) && d.signCount <= key.SignCount {
		return nil, 0, errPasskeyCounter
	}
	return key, d.signCount, nil
}
