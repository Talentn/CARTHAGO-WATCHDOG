package dashboard

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	mrand "math/rand"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/store"
)

// softKey is an authenticator made of software, for the tests: it makes a credential and
// signs with it the way a security key or a phone does, and can be told to misbehave.
type softKey struct {
	alg    int
	id     []byte
	signer crypto.Signer
	count  uint32
	// What the "browser" reports and the authenticator signs for.
	origin, rpID string
	flags        byte
	crossOrigin  bool
}

func newSoftKey(t *testing.T, alg int, origin, rpID string) *softKey {
	t.Helper()
	k := &softKey{alg: alg, id: make([]byte, 32), origin: origin, rpID: rpID, flags: flagUserPresent | flagUserVerified}
	if _, err := rand.Read(k.id); err != nil {
		t.Fatal(err)
	}
	var err error
	switch alg {
	case coseES256:
		k.signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case coseEdDSA:
		_, k.signer, err = ed25519.GenerateKey(rand.Reader)
	case coseRS256:
		k.signer, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		t.Fatalf("no such algorithm: %d", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A CBOR encoder for what an authenticator sends: small maps of integers, text and bytes.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	return []byte{major<<5 | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

func cborInt(v int64) []byte {
	if v < 0 {
		return cborHead(1, uint64(-1-v))
	}
	return cborHead(0, uint64(v))
}
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }
func cborMap(pairs ...[]byte) []byte {
	out := cborHead(5, uint64(len(pairs)/2))
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

func (k *softKey) cose() []byte {
	switch pub := k.signer.Public().(type) {
	case *ecdsa.PublicKey:
		raw, _ := pub.Bytes()
		return cborMap(cborInt(1), cborInt(2), cborInt(3), cborInt(coseES256), cborInt(-1), cborInt(1), cborInt(-2), cborBytes(raw[1:33]), cborInt(-3), cborBytes(raw[33:]))
	case ed25519.PublicKey:
		return cborMap(cborInt(1), cborInt(1), cborInt(3), cborInt(coseEdDSA), cborInt(-1), cborInt(6), cborInt(-2), cborBytes(pub))
	case *rsa.PublicKey:
		e := []byte{byte(pub.E >> 16), byte(pub.E >> 8), byte(pub.E)}
		return cborMap(cborInt(1), cborInt(3), cborInt(3), cborInt(coseRS256), cborInt(-1), cborBytes(pub.N.Bytes()), cborInt(-2), cborBytes(e))
	}
	panic("unknown key")
}

func (k *softKey) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(k.rpID))
	out := append([]byte{}, h[:]...)
	flags := k.flags
	if attested {
		flags |= flagAttested
	}
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, k.count)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.id)))
		out = append(out, k.id...)
		out = append(out, k.cose()...)
	}
	return out
}

func (k *softKey) clientData(ceremony, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": ceremony, "challenge": challenge, "origin": k.origin, "crossOrigin": k.crossOrigin})
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// register answers a "create a passkey" request.
func (k *softKey) register(challenge string) string {
	att := cborMap(cborText("fmt"), cborText("none"), cborText("attStmt"), cborMap(), cborText("authData"), cborBytes(k.authData(true)))
	out, _ := json.Marshal(map[string]string{"id": b64(k.id), "clientDataJSON": b64(k.clientData("webauthn.create", challenge)), "attestationObject": b64(att)})
	return string(out)
}

// assert answers a "use a passkey" request. Authenticators that count raise the counter.
func (k *softKey) assert(t *testing.T, challenge string) string {
	t.Helper()
	return k.assertAs(t, "webauthn.get", challenge)
}

func (k *softKey) assertAs(t *testing.T, ceremony, challenge string) string {
	t.Helper()
	client, auth := k.clientData(ceremony, challenge), k.authData(false)
	ch := sha256.Sum256(client)
	signed := append(append([]byte{}, auth...), ch[:]...)
	digest := sha256.Sum256(signed)
	var sig []byte
	var err error
	switch k.alg {
	case coseEdDSA:
		sig, err = k.signer.Sign(rand.Reader, signed, crypto.Hash(0))
	default:
		sig, err = k.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]string{"id": b64(k.id), "clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(sig)})
	return string(out)
}

var testRP = relyingParty{ID: "watch.example", Origin: "https://watch.example"}

func registered(t *testing.T, k *softKey, rp relyingParty) store.Passkey {
	t.Helper()
	p, err := verifyRegistration(rp, "reg-challenge", k.register("reg-challenge"))
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	if !bytes.Equal(p.CredentialID, k.id) || p.Alg != k.alg || p.RPID != rp.ID || len(p.PublicKey) == 0 {
		t.Fatalf("credential: %+v", p)
	}
	p.ID = 1
	return *p
}

// Both ceremonies with each accepted algorithm.
func TestPasskeyCeremonies(t *testing.T) {
	for name, alg := range map[string]int{"ES256": coseES256, "EdDSA": coseEdDSA, "RS256": coseRS256} {
		t.Run(name, func(t *testing.T) {
			k := newSoftKey(t, alg, testRP.Origin, testRP.ID)
			p := registered(t, k, testRP)
			got, count, err := verifyAssertion(testRP, "c1", k.assert(t, "c1"), []store.Passkey{{ID: 9, CredentialID: []byte("another")}, p})
			if err != nil || got.ID != p.ID || count != 0 {
				t.Fatalf("assertion: %+v %d %v", got, count, err)
			}
			// A key of the same kind that is not the registered one signs for nothing.
			other := newSoftKey(t, alg, testRP.Origin, testRP.ID)
			other.id = k.id
			if _, _, err := verifyAssertion(testRP, "c1", other.assert(t, "c1"), []store.Passkey{p}); !errors.Is(err, errPasskey) {
				t.Fatalf("signature by another key: %v", err)
			}
		})
	}
}

// Everything that has to hold for a sign-in with a passkey, one failure at a time.
func TestPasskeyAssertionChecks(t *testing.T) {
	base := newSoftKey(t, coseES256, testRP.Origin, testRP.ID)
	p := registered(t, base, testRP)
	keys := []store.Passkey{p}
	cases := map[string]struct {
		change func(k *softKey)
		answer func(k *softKey) string
		keys   []store.Passkey
		want   error
	}{
		"a look-alike origin":            {change: func(k *softKey) { k.origin = "https://watch.example.evil.test" }, want: errPasskey},
		"plain http instead of https":    {change: func(k *softKey) { k.origin = "http://watch.example" }, want: errPasskey},
		"another port":                   {change: func(k *softKey) { k.origin = "https://watch.example:8443" }, want: errPasskey},
		"signed for another site":        {change: func(k *softKey) { k.rpID = "evil.test" }, want: errPasskey},
		"embedded by another site":       {change: func(k *softKey) { k.crossOrigin = true }, want: errPasskey},
		"user not verified":              {change: func(k *softKey) { k.flags = flagUserPresent }, want: errPasskeyUnverify},
		"user not present":               {change: func(k *softKey) { k.flags = flagUserVerified }, want: errPasskey},
		"an answer to another challenge": {answer: func(k *softKey) string { return k.assert(t, "c0") }, want: errPasskey},
		"a registration answer":          {answer: func(k *softKey) string { return k.assertAs(t, "webauthn.create", "c1") }, want: errPasskey},
		"a credential of another account": {keys: []store.Passkey{{ID: 2, CredentialID: []byte("someone else's"), PublicKey: p.PublicKey, Alg: p.Alg, RPID: testRP.ID}},
			want: errPasskeyUnknown},
		"a credential made for another address": {keys: []store.Passkey{{ID: 1, CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, RPID: "old.example"}}, want: errPasskeyUnknown},
		"no credentials":                        {keys: []store.Passkey{}, want: errPasskeyUnknown},
		"the stored algorithm does not match":   {keys: []store.Passkey{{ID: 1, CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: coseRS256, RPID: testRP.ID}}, want: errPasskey},
		"a counter that stands still":           {change: func(k *softKey) { k.count = 5 }, keys: []store.Passkey{{ID: 1, CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, RPID: testRP.ID, SignCount: 5}}, want: errPasskeyCounter},
		"a counter that goes back":              {change: func(k *softKey) { k.count = 3 }, keys: []store.Passkey{{ID: 1, CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, RPID: testRP.ID, SignCount: 5}}, want: errPasskeyCounter},
		"a counter reset to zero":               {keys: []store.Passkey{{ID: 1, CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, RPID: testRP.ID, SignCount: 5}}, want: errPasskeyCounter},
		"a changed signature": {answer: func(k *softKey) string {
			var a map[string]string
			_ = json.Unmarshal([]byte(k.assert(t, "c1")), &a)
			sig, _ := base64.RawURLEncoding.DecodeString(a["signature"])
			sig[len(sig)-1] ^= 1
			a["signature"] = b64(sig)
			out, _ := json.Marshal(a)
			return string(out)
		}, want: errPasskey},
		"authenticator data changed after signing": {answer: func(k *softKey) string {
			var a map[string]string
			_ = json.Unmarshal([]byte(k.assert(t, "c1")), &a)
			k.count = 77
			a["authenticatorData"] = b64(k.authData(false))
			out, _ := json.Marshal(a)
			return string(out)
		}, want: errPasskey},
		"bytes after the authenticator data": {answer: func(k *softKey) string {
			var a map[string]string
			_ = json.Unmarshal([]byte(k.assert(t, "c1")), &a)
			a["authenticatorData"] = b64(append(k.authData(false), 0))
			out, _ := json.Marshal(a)
			return string(out)
		}, want: errPasskey},
		"padded base64":  {answer: func(k *softKey) string { return strings.Replace(k.assert(t, "c1"), `"id":"`, `"id":"=`, 1) }, want: errPasskey},
		"not JSON":       {answer: func(*softKey) string { return "passkey" }, want: errPasskey},
		"an empty field": {answer: func(*softKey) string { return "" }, want: errPasskey},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			k := *base
			if c.change != nil {
				c.change(&k)
			}
			answer := ""
			if c.answer != nil {
				answer = c.answer(&k)
			} else {
				answer = k.assert(t, "c1")
			}
			use := keys
			if c.keys != nil {
				use = c.keys
			}
			if _, _, err := verifyAssertion(testRP, "c1", answer, use); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// A counter that rises is taken, and returned for the next time.
	k := *base
	k.count = 6
	stored := []store.Passkey{{ID: 1, CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, RPID: testRP.ID, SignCount: 5}}
	if _, count, err := verifyAssertion(testRP, "c1", k.assert(t, "c1"), stored); err != nil || count != 6 {
		t.Fatalf("rising counter: %d %v", count, err)
	}
	if _, _, err := verifyAssertion(testRP, "", base.assert(t, ""), keys); !errors.Is(err, errPasskey) {
		t.Fatalf("no challenge issued: %v", err)
	}
}

func TestPasskeyRegistrationChecks(t *testing.T) {
	cases := map[string]struct {
		change func(k *softKey)
		answer func(k *softKey) string
		want   error
	}{
		"a look-alike origin":            {change: func(k *softKey) { k.origin = "https://watch.example.evil.test" }, want: errPasskey},
		"made for another site":          {change: func(k *softKey) { k.rpID = "evil.test" }, want: errPasskey},
		"user not verified":              {change: func(k *softKey) { k.flags = flagUserPresent }, want: errPasskeyUnverify},
		"an answer to another challenge": {answer: func(k *softKey) string { return k.register("old") }, want: errPasskey},
		"a sign-in answer":               {answer: func(k *softKey) string { return k.assert(t, "reg-challenge") }, want: errPasskey},
		"the id is not the credential's": {answer: func(k *softKey) string {
			return strings.Replace(k.register("reg-challenge"), `"id":"`+b64(k.id), `"id":"`+b64([]byte("another credential id")), 1)
		}, want: errPasskey},
		"bytes after the attestation": {answer: func(k *softKey) string {
			var a map[string]string
			_ = json.Unmarshal([]byte(k.register("reg-challenge")), &a)
			raw, _ := base64.RawURLEncoding.DecodeString(a["attestationObject"])
			a["attestationObject"] = b64(append(raw, 0xf6))
			out, _ := json.Marshal(a)
			return string(out)
		}, want: errPasskey},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			k := newSoftKey(t, coseES256, testRP.Origin, testRP.ID)
			if c.change != nil {
				c.change(k)
			}
			answer := ""
			if c.answer != nil {
				answer = c.answer(k)
			} else {
				answer = k.register("reg-challenge")
			}
			if _, err := verifyRegistration(testRP, "reg-challenge", answer); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// Keys the dashboard does not accept: another curve, a point off the curve, a short
	// RSA modulus, an even exponent.
	x := bytes.Repeat([]byte{7}, 32)
	for name, key := range map[string][]byte{
		"P-384":            cborMap(cborInt(1), cborInt(2), cborInt(3), cborInt(-35), cborInt(-1), cborInt(2), cborInt(-2), cborBytes(make([]byte, 48)), cborInt(-3), cborBytes(make([]byte, 48))),
		"off the curve":    cborMap(cborInt(1), cborInt(2), cborInt(3), cborInt(coseES256), cborInt(-1), cborInt(1), cborInt(-2), cborBytes(x), cborInt(-3), cborBytes(x)),
		"RSA 1024":         cborMap(cborInt(1), cborInt(3), cborInt(3), cborInt(coseRS256), cborInt(-1), cborBytes(bytes.Repeat([]byte{0xc3}, 128)), cborInt(-2), cborBytes([]byte{1, 0, 1})),
		"RSA exponent 2":   cborMap(cborInt(1), cborInt(3), cborInt(3), cborInt(coseRS256), cborInt(-1), cborBytes(bytes.Repeat([]byte{0xc3}, 256)), cborInt(-2), cborBytes([]byte{2})),
		"no algorithm":     cborMap(cborInt(1), cborInt(2), cborInt(-1), cborInt(1), cborInt(-2), cborBytes(x), cborInt(-3), cborBytes(x)),
		"a symmetric key":  cborMap(cborInt(1), cborInt(4), cborInt(3), cborInt(5), cborInt(-1), cborBytes(x)),
		"Ed25519 too long": cborMap(cborInt(1), cborInt(1), cborInt(3), cborInt(coseEdDSA), cborInt(-1), cborInt(6), cborInt(-2), cborBytes(make([]byte, 33))),
	} {
		v, rest, err := cborItem(key, 0)
		if err != nil || len(rest) != 0 {
			t.Fatalf("%s: the test's own CBOR does not read: %v", name, err)
		}
		if pub, _, err := coseKey(v.(map[any]any)); err == nil {
			t.Errorf("%s: accepted as %T", name, pub)
		}
	}
}

// The CBOR reader takes what an authenticator sends and refuses the rest without
// panicking or reading past the end.
func TestCBORReader(t *testing.T) {
	v, rest, err := cborItem(cborMap(cborText("a"), cborInt(-300), cborInt(2), cborBytes([]byte{1, 2})), 0)
	m, _ := v.(map[any]any)
	if err != nil || len(rest) != 0 || m["a"] != int64(-300) || !bytes.Equal(m[int64(2)].([]byte), []byte{1, 2}) {
		t.Fatalf("map: %v %v", v, err)
	}
	deep := bytes.Repeat([]byte{0x81}, 64) // arrays in arrays
	for name, b := range map[string][]byte{
		"empty":                  {},
		"a cut-off length":       {0x59, 0x01},
		"bytes cut short":        {0x44, 1, 2},
		"a length of 2^64-1":     {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a map cut short":        {0xa2, 0x01, 0x02},
		"indefinite length":      {0x5f, 0x41, 0x00, 0xff},
		"nested too deep":        append(deep, 0x00),
		"a repeated map key":     {0xa2, 0x01, 0x02, 0x01, 0x03},
		"text that is not UTF-8": {0x62, 0xff, 0xfe},
	} {
		if v, _, err := cborItem(b, 0); err == nil {
			t.Errorf("%s: read as %v", name, v)
		}
	}
	rng := mrand.New(mrand.NewSource(4))
	buf := make([]byte, 64)
	for range 20000 {
		rng.Read(buf)
		_, _, _ = cborItem(buf[:rng.Intn(len(buf))], 0)
		_, _ = parseAuthenticatorData(buf[:rng.Intn(len(buf))])
	}
}

var passkeyOptionsRE = regexp.MustCompile(`data-passkey-options="([^"]+)"`)

// passkeyOptions reads the request for the browser off a page.
func passkeyOptions(t *testing.T, body string) map[string]any {
	t.Helper()
	m := passkeyOptionsRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the page carries no passkey request: %s", body)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(html.UnescapeString(m[1])), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// addPasskey registers k for the account behind c through the pages and returns the new
// session cookie.
func (f *fixture) addPasskey(t *testing.T, c *http.Cookie, k *softKey, name string) *http.Cookie {
	t.Helper()
	page := f.get(c, "/account/passkeys/new")
	if page.Code != 200 {
		t.Fatalf("add a passkey page: %d -> %q", page.Code, page.Header().Get("Location"))
	}
	opts := passkeyOptions(t, page.Body.String())
	w := f.post(c, "/account/passkeys", "name", name, "passkey", k.register(opts["challenge"].(string)))
	nc := cookieNamed(w, f.srv.cookie())
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account?ok=passkey" || nc == nil {
		t.Fatalf("add a passkey: %d %s", w.Code, w.Body.String())
	}
	return nc
}

// signInPasskey signs in with the password and then the passkey.
func (f *fixture) signInPasskey(t *testing.T, tenant, name, pw string, k *softKey) *http.Cookie {
	t.Helper()
	w := f.tryLogin(t, tenant, name, pw)
	step := cookieNamed(w, f.srv.cookie())
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login/code" || step == nil {
		t.Fatalf("password step for %s: %d -> %q", name, w.Code, w.Header().Get("Location"))
	}
	opts := passkeyOptions(t, f.get(step, "/login/code").Body.String())
	w = f.post(step, "/login/code", "passkey", k.assert(t, opts["challenge"].(string)))
	c := cookieNamed(w, f.srv.cookie())
	if w.Code != http.StatusSeeOther || c == nil {
		t.Fatalf("passkey step for %s: %d %s", name, w.Code, w.Body.String())
	}
	return c
}

const (
	localOrigin = "http://localhost:8751"
	localRP     = "localhost"
)

// A passkey through the pages: adding one, signing in with it, and what is refused.
func TestPasskeySignIn(t *testing.T) {
	f := newFixture(t)
	f.host = "localhost:8751"
	ctx := context.Background()
	ala := f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	sam := f.addUser(t, "demo", "sam", store.RoleReviewer, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	other := f.signIn(t, "demo", "ala", goodPW)

	page := f.get(c, "/account/passkeys/new")
	if csp := page.Header().Get("Content-Security-Policy"); csp != passkeyCSP || !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Fatalf("policy of the passkey page: %q", csp)
	}
	if !strings.Contains(page.Body.String(), `<script src="/static/passkey.js" defer></script>`) {
		t.Fatal("the passkey page does not load the passkey script")
	}
	if w := f.get(nil, "/static/passkey.js"); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "javascript") || strings.Contains(w.Body.String(), "eval(") {
		t.Fatalf("the passkey script: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	opts := passkeyOptions(t, page.Body.String())
	rp, user, sel := opts["rp"].(map[string]any), opts["user"].(map[string]any), opts["authenticatorSelection"].(map[string]any)
	if rp["id"] != localRP || opts["attestation"] != "none" || sel["userVerification"] != "required" || len(opts["challenge"].(string)) < 40 {
		t.Fatalf("creation options: %v", opts)
	}
	if id, _ := base64.RawURLEncoding.DecodeString(user["id"].(string)); len(id) != 32 || strings.Contains(string(id), "ala") {
		t.Fatalf("user handle: %q", id)
	}

	// A registration made for another origin (a look-alike page relaying the challenge)
	// is refused, and the challenge is spent with it.
	challenge := opts["challenge"].(string)
	phish := newSoftKey(t, coseES256, "http://localhost.evil.test:8751", localRP)
	if w := f.post(c, "/account/passkeys", "name", "phished", "passkey", phish.register(challenge)); w.Code != http.StatusBadRequest {
		t.Fatalf("registration from another origin: %d", w.Code)
	}
	f.wantAudit(t, "demo", "passkey.refused", "ala", "refused")
	k := newSoftKey(t, coseES256, localOrigin, localRP)
	if w := f.post(c, "/account/passkeys", "name", "laptop", "passkey", k.register(challenge)); w.Code != http.StatusBadRequest {
		t.Fatalf("a spent challenge was taken: %d", w.Code)
	}
	if keys, _ := f.srv.au.ListPasskeys(ctx, "demo", ala.ID); len(keys) != 0 {
		t.Fatalf("passkeys after refused registrations: %d", len(keys))
	}

	c2 := f.addPasskey(t, c, k, "  Work <laptop>  ")
	if f.alive(c) || f.alive(other) || !f.alive(c2) {
		t.Error("adding a passkey: the session keeps its id, or another browser stays signed in")
	}
	f.wantAudit(t, "demo", "passkey.add", "ala", `"Work <laptop>" added for localhost`)
	keys, _ := f.srv.au.ListPasskeys(ctx, "demo", ala.ID)
	if len(keys) != 1 || keys[0].Name != "Work <laptop>" || keys[0].RPID != localRP || keys[0].Alg != coseES256 {
		t.Fatalf("stored passkey: %+v", keys)
	}
	body := f.get(c2, "/account").Body.String()
	for _, want := range []string{"Work &lt;laptop&gt;", `action="/account/passkeys/remove"`, "Signing in takes your password and a passkey", `<span class="mark mark-on">On</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("account page lacks %q", want)
		}
	}
	// The same credential is not registered twice, by this account or another.
	samC := f.signIn(t, "demo", "sam", goodPW)
	samOpts := passkeyOptions(t, f.get(samC, "/account/passkeys/new").Body.String())
	if w := f.post(samC, "/account/passkeys", "name", "copy", "passkey", k.register(samOpts["challenge"].(string))); w.Code != http.StatusConflict {
		t.Fatalf("a credential registered for a second account: %d", w.Code)
	}

	// Signing in: the password alone no longer opens anything.
	w := f.tryLogin(t, "demo", "ala", goodPW)
	step := cookieNamed(w, f.srv.cookie())
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login/code" {
		t.Fatalf("password step: %d -> %q", w.Code, w.Header().Get("Location"))
	}
	if w := f.get(step, "/"); w.Code != http.StatusSeeOther {
		t.Fatalf("the password alone opens the overview: %d", w.Code)
	}
	codePage := f.get(step, "/login/code")
	if codePage.Header().Get("Content-Security-Policy") != passkeyCSP || !strings.Contains(codePage.Body.String(), "data-passkey-only") || strings.Contains(codePage.Body.String(), `name="code"`) {
		t.Fatalf("second step of an account with a passkey only: %s", codePage.Body.String())
	}
	req := passkeyOptions(t, codePage.Body.String())
	allow := req["allowCredentials"].([]any)
	if req["rpId"] != localRP || req["userVerification"] != "required" || len(allow) != 1 || allow[0].(map[string]any)["id"] != b64(k.id) {
		t.Fatalf("request options: %v", req)
	}
	// Refused: an answer for a look-alike origin, another account's passkey, an old answer.
	stale := k.assert(t, req["challenge"].(string))
	evil := *k
	evil.origin = "http://localhost.evil.test:8751"
	if w := f.post(step, "/login/code", "passkey", evil.assert(t, req["challenge"].(string))); w.Code != http.StatusUnauthorized || cookieNamed(w, f.srv.cookie()) != nil {
		t.Fatalf("answer from another origin: %d", w.Code)
	}
	f.wantAudit(t, "demo", "login.fail", "ala", "passkey refused")
	// The failed attempt spent the challenge: the right answer to it comes too late.
	if w := f.post(step, "/login/code", "passkey", stale); w.Code != http.StatusUnauthorized {
		t.Fatalf("answer to a spent challenge: %d", w.Code)
	}
	samKey := newSoftKey(t, coseES256, localOrigin, localRP)
	samC = f.addPasskey(t, samC, samKey, "sam's key")
	req = passkeyOptions(t, f.get(step, "/login/code").Body.String())
	if w := f.post(step, "/login/code", "passkey", samKey.assert(t, req["challenge"].(string))); w.Code != http.StatusUnauthorized {
		t.Fatalf("another account's passkey: %d", w.Code)
	}
	// A code is no way around it for an account without an authenticator app.
	if w := f.post(step, "/login/code", "code", "000000"); w.Code != http.StatusUnauthorized {
		t.Fatalf("a code for an account without an authenticator app: %d", w.Code)
	}
	f.srv.lim = limiter{}
	in := f.signInPasskey(t, "demo", "ala", goodPW, k)
	if !f.alive(in) {
		t.Fatal("signed in with a passkey, but the session does not open the overview")
	}
	f.wantAudit(t, "demo", "login.ok", "ala", "password and passkey")
	if keys, _ := f.srv.au.ListPasskeys(ctx, "demo", ala.ID); keys[0].LastUsedAt.IsZero() || !keys[0].LastUsedAt.Equal(f.now) {
		t.Errorf("last use not recorded: %+v", keys[0])
	}
	// The same answer twice: the second finds no challenge.
	w = f.tryLogin(t, "demo", "ala", goodPW)
	step = cookieNamed(w, f.srv.cookie())
	req = passkeyOptions(t, f.get(step, "/login/code").Body.String())
	answer := k.assert(t, req["challenge"].(string))
	if w := f.post(step, "/login/code", "passkey", answer); w.Code != http.StatusSeeOther {
		t.Fatalf("passkey step: %d", w.Code)
	}
	w = f.tryLogin(t, "demo", "ala", goodPW)
	if w := f.post(cookieNamed(w, f.srv.cookie()), "/login/code", "passkey", answer); w.Code != http.StatusUnauthorized {
		t.Fatalf("a replayed answer: %d", w.Code)
	}

	// An authenticator that counts: a counter that does not rise is a copy.
	f.srv.lim = limiter{}
	counting := newSoftKey(t, coseEdDSA, localOrigin, localRP)
	counting.count = 10
	in = f.addPasskey(t, in, counting, "security key")
	counting.count = 11
	in = f.signInPasskey(t, "demo", "ala", goodPW, counting)
	counting.count = 11
	w = f.tryLogin(t, "demo", "ala", goodPW)
	step = cookieNamed(w, f.srv.cookie())
	req = passkeyOptions(t, f.get(step, "/login/code").Body.String())
	if len(req["allowCredentials"].([]any)) != 2 {
		t.Fatalf("both passkeys are offered: %v", req["allowCredentials"])
	}
	if w := f.post(step, "/login/code", "passkey", counting.assert(t, req["challenge"].(string))); w.Code != http.StatusUnauthorized {
		t.Fatalf("a counter that stands still: %d", w.Code)
	}
	f.wantAudit(t, "demo", "passkey.counter", "ala", "copied")

	// Removing one; the list on the users page; an admin's reset takes them all.
	f.srv.lim = limiter{}
	keys, _ = f.srv.au.ListPasskeys(ctx, "demo", ala.ID)
	if w := f.post(samC, "/account/passkeys/remove", "id", fmt.Sprint(keys[0].ID)); w.Code != http.StatusNotFound {
		t.Fatalf("removing another account's passkey: %d", w.Code)
	}
	w = f.post(in, "/account/passkeys/remove", "id", fmt.Sprint(keys[0].ID))
	in2 := cookieNamed(w, f.srv.cookie())
	if w.Code != http.StatusSeeOther || in2 == nil || f.alive(in) {
		t.Fatalf("remove: %d", w.Code)
	}
	f.wantAudit(t, "demo", "passkey.remove", "ala", "Work <laptop>")
	if body := f.get(in2, "/users").Body.String(); strings.Count(body, `<span class="mark mark-on">On</span>`) < 2 {
		t.Error("the users page does not show passkey accounts as two-factor")
	}
	if body := f.get(in2, fmt.Sprintf("/users/%d", sam.ID)).Body.String(); !strings.Contains(body, "1 passkey") || !strings.Contains(body, `/reset-two-factor"`) {
		t.Error("the user page does not show the passkey or offer the reset")
	}
	if w := f.post(in2, fmt.Sprintf("/users/%d/reset-two-factor", sam.ID)); w.Code != http.StatusSeeOther {
		t.Fatalf("reset: %d", w.Code)
	}
	if keys, _ := f.srv.au.ListPasskeys(ctx, "demo", sam.ID); len(keys) != 0 {
		t.Fatalf("passkeys after an admin's reset: %d", len(keys))
	}
	if c := f.signIn(t, "demo", "sam", goodPW); !f.alive(c) {
		t.Error("after the reset the password alone does not sign in")
	}
	// The command line's reset does the same.
	if err := (Bootstrap{Store: f.srv.au, Now: func() time.Time { return f.now }}).ResetTwoFactor(ctx, "demo", "ala"); err != nil {
		t.Fatal(err)
	}
	if keys, _ := f.srv.au.ListPasskeys(ctx, "demo", ala.ID); len(keys) != 0 {
		t.Fatalf("passkeys after the command-line reset: %d", len(keys))
	}
}

// A passkey counts as the second factor a studio can require, and the last one cannot be
// removed while the rule stands. With an authenticator app as well, either works.
func TestPasskeyAndTheTwoFactorRule(t *testing.T) {
	f := newFixture(t)
	f.host = "localhost:8751"
	ctx := context.Background()
	ala := f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.addUser(t, "demo", "sam", store.RoleReviewer, goodPW)
	k := newSoftKey(t, coseES256, localOrigin, localRP)
	c := f.addPasskey(t, f.signIn(t, "demo", "ala", goodPW), k, "laptop")
	if w := f.post(c, "/users/require-two-factor", "require", "1"); w.Code != http.StatusSeeOther {
		t.Fatalf("an admin with a passkey turns the rule on: %d %s", w.Code, w.Body.String())
	}
	if !f.alive(c) {
		t.Fatal("an account with a passkey is sent to enrol an authenticator app")
	}
	if w := f.tryLogin(t, "demo", "sam", goodPW); w.Header().Get("Location") != "/account/two-factor/setup" {
		t.Fatalf("an account without a second factor under the rule: %d -> %q", w.Code, w.Header().Get("Location"))
	}
	keys, _ := f.srv.au.ListPasskeys(ctx, "demo", ala.ID)
	if w := f.post(c, "/account/passkeys/remove", "id", fmt.Sprint(keys[0].ID)); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "only second factor") {
		t.Fatalf("removing the only second factor under the rule: %d", w.Code)
	}
	if keys, _ := f.srv.au.ListPasskeys(ctx, "demo", ala.ID); len(keys) != 1 {
		t.Fatal("the passkey went anyway")
	}
	// With an authenticator app too, the second step takes either, and the passkey may go.
	c, secret, _ := f.enrol(t, c, goodPW)
	w := f.tryLogin(t, "demo", "ala", goodPW)
	step := cookieNamed(w, f.srv.cookie())
	body := f.get(step, "/login/code").Body.String()
	if !strings.Contains(body, `name="code"`) || !strings.Contains(body, "data-passkey-button") || strings.Contains(body, "data-passkey-only") {
		t.Fatalf("second step with both: %s", body)
	}
	if w := f.post(step, "/login/code", "code", totpCode(secret, totpStep(f.now))); w.Code != http.StatusSeeOther {
		t.Fatalf("code step: %d", w.Code)
	}
	f.now = f.now.Add(totpPeriod * time.Second)
	c = f.signInPasskey(t, "demo", "ala", goodPW, k)
	if w := f.post(c, "/account/passkeys/remove", "id", fmt.Sprint(keys[0].ID)); w.Code != http.StatusSeeOther {
		t.Fatalf("removing a passkey with an authenticator app left: %d", w.Code)
	}
	// At most maxPasskeys per account.
	c = f.signIn2(t, "demo", "ala", goodPW, secret)
	for i := range maxPasskeys {
		if err := f.srv.au.AddPasskey(ctx, &store.Passkey{TenantID: "demo", UserID: ala.ID, CredentialID: []byte{byte(i), 1}, PublicKey: []byte{1}, Alg: coseES256, RPID: localRP, Name: "k", CreatedAt: f.now}); err != nil {
			t.Fatal(err)
		}
	}
	if w := f.get(c, "/account/passkeys/new"); w.Code != http.StatusConflict {
		t.Fatalf("one passkey too many: %d", w.Code)
	}
}

// Passkeys need a host name: under an IP address, and over plain HTTP anywhere but
// localhost, a browser makes none, and the dashboard does not pretend otherwise.
func TestPasskeysNeedAHostName(t *testing.T) {
	f := newFixture(t)
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW) // under 127.0.0.1:8751
	if body := f.get(c, "/account").Body.String(); strings.Contains(body, `href="/account/passkeys/new"`) || !strings.Contains(body, "Passkeys need the dashboard opened over HTTPS under a host name") {
		t.Error("the account page offers a passkey under an IP address")
	}
	if w := f.get(c, "/account/passkeys/new"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account" {
		t.Errorf("add a passkey under an IP address: %d", w.Code)
	}
	if w := f.post(c, "/account/passkeys", "name", "x", "passkey", "{}"); w.Code != http.StatusSeeOther {
		t.Errorf("post a passkey under an IP address: %d", w.Code)
	}
	r := func(host string, secure bool) (relyingParty, bool) {
		was := f.srv.secureCookie
		f.srv.secureCookie = secure
		defer func() { f.srv.secureCookie = was }()
		req, _ := http.NewRequest("GET", "/", nil)
		req.Host = host
		return f.srv.relyingParty(req)
	}
	for _, c := range []struct {
		host   string
		secure bool
		want   relyingParty
		ok     bool
	}{
		{"localhost:8751", false, relyingParty{"localhost", "http://localhost:8751"}, true},
		{"Watch.Studio.Example", true, relyingParty{"watch.studio.example", "https://watch.studio.example"}, true},
		{"watch.studio.example:8443", true, relyingParty{"watch.studio.example", "https://watch.studio.example:8443"}, true},
		{"watch.studio.example", false, relyingParty{}, false},
		{"127.0.0.1:8751", false, relyingParty{}, false},
		{"192.168.1.5", true, relyingParty{}, false},
		{"[::1]:8751", false, relyingParty{}, false},
		{"", true, relyingParty{}, false},
	} {
		if got, ok := r(c.host, c.secure); got != c.want || ok != c.ok {
			t.Errorf("relying party for %q (https %v): %+v %v", c.host, c.secure, got, ok)
		}
	}
}

// An account whose passkey was made for another address is told so at the second step.
func TestPasskeyMadeForAnotherAddress(t *testing.T) {
	f := newFixture(t)
	f.host = "localhost:8751"
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	k := newSoftKey(t, coseES256, localOrigin, localRP)
	f.addPasskey(t, f.signIn(t, "demo", "ala", goodPW), k, "laptop")
	f.host = "127.0.0.1:8751"
	w := f.tryLogin(t, "demo", "ala", goodPW)
	step := cookieNamed(w, f.srv.cookie())
	page := f.get(step, "/login/code")
	if body := page.Body.String(); !strings.Contains(body, `made for <span class="mono">localhost</span>`) || strings.Contains(body, "data-passkey-options") {
		t.Fatalf("second step under another address: %s", body)
	}
	if csp := page.Header().Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
		t.Errorf("a page without a passkey request allows scripts: %q", csp)
	}
	if w := f.post(step, "/login/code", "passkey", k.assert(t, "anything")); w.Code != http.StatusUnauthorized {
		t.Fatalf("passkey under another address: %d", w.Code)
	}
}
