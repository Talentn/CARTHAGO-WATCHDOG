package dashboard

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"carthago/backend/internal/store"
)

// Passkeys as a second factor. An account signs in with its password and then proves it
// holds a passkey: a key pair made by the user's own device or security key, which signs
// a one-time challenge only for the address it was made for and only after the device
// has checked the user (PIN, fingerprint, face). The dashboard stores the public key.
//
// A passkey needs a script: the browser hands out no signature without one. The pages
// that offer it (the code step of a sign-in, the confirmation form, "add a passkey") load
// static/passkey.js, the dashboard's own file, under passkeyCSP. The script only moves
// the browser's answer into the form; every check is made here (webauthn.go).

// passkeyCSP is the policy of the pages that can use a passkey: the dashboard's own
// script file is added and nothing else. No inline script, no connection, nothing from
// another host.
// #nosec G101 -- a Content-Security-Policy header, not a credential
const passkeyCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

const (
	maxPasskeys      = 10
	passkeyTimeoutMS = 120_000
	passkeyNameLen   = 40
)

// relyingParty is the name a passkey made on this request is bound to. A browser only
// makes passkeys for a host name (not an IP address) on HTTPS, or on http://localhost.
func (s *Server) relyingParty(r *http.Request) (relyingParty, bool) {
	host := r.Host
	if hn, _, err := net.SplitHostPort(host); err == nil {
		host = hn
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if _, err := netip.ParseAddr(host); err == nil || host == "" {
		return relyingParty{}, false
	}
	scheme := "http"
	if s.secureCookie || r.TLS != nil {
		scheme = "https"
	} else if host != "localhost" {
		return relyingParty{}, false
	}
	return relyingParty{ID: host, Origin: scheme + "://" + strings.ToLower(r.Host)}, true
}

// newChallenge gives the session a new one-time challenge, replacing any other.
func (s *Server) newChallenge(r *http.Request, st *reqState) (string, error) {
	c, err := newToken()
	if err != nil {
		return "", err
	}
	if err := s.au.SetDashChallenge(r.Context(), st.sess.IDHash, c); err != nil {
		return "", err
	}
	st.sess.Challenge = c
	return c, nil
}

// takeChallenge uses the session's challenge up and returns it; empty when there is none
// or another request took it first. Every attempt, good or bad, spends it.
func (s *Server) takeChallenge(r *http.Request, st *reqState) string {
	c := st.sess.Challenge
	ok, err := s.au.TakeDashChallenge(r.Context(), st.sess.IDHash, c)
	st.sess.Challenge = ""
	if err != nil || !ok {
		return ""
	}
	return c
}

type credentialRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func credentialRefs(keys []store.Passkey, rpID string) []credentialRef {
	out := []credentialRef{}
	for _, k := range keys {
		if k.RPID == rpID {
			out = append(out, credentialRef{"public-key", base64.RawURLEncoding.EncodeToString(k.CredentialID)})
		}
	}
	return out
}

// passkeyRequest prepares "sign this challenge with one of the account's passkeys" for
// the page and returns it as JSON; empty when the account has no passkey that works
// under the address of this request.
func (s *Server) passkeyRequest(r *http.Request, st *reqState, f factors) (string, error) {
	rp, ok := s.relyingParty(r)
	if !ok {
		return "", nil
	}
	allow := credentialRefs(f.Passkeys, rp.ID)
	if len(allow) == 0 {
		return "", nil
	}
	c, err := s.newChallenge(r, st)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string]any{"challenge": c, "rpId": rp.ID, "timeout": passkeyTimeoutMS, "userVerification": "required", "allowCredentials": allow})
	return string(b), err
}

// usePasskey checks a passkey answer for u against the session's challenge and records
// the use. It returns the passkey's name.
func (s *Server) usePasskey(r *http.Request, st *reqState, u *store.DashUser, answer string) (string, error) {
	rp, ok := s.relyingParty(r)
	challenge := s.takeChallenge(r, st)
	if !ok || challenge == "" {
		return "", errPasskey
	}
	keys, err := s.au.ListPasskeys(r.Context(), u.TenantID, u.ID)
	if err != nil {
		return "", err
	}
	key, count, err := verifyAssertion(rp, challenge, answer, keys)
	if err != nil {
		if errors.Is(err, errPasskeyCounter) {
			s.auditAs(r, u.TenantID, u.ID, u.Name, "passkey.counter", u.Name, "a passkey's use counter went backwards: it may have been copied")
		}
		return "", err
	}
	if err := s.au.UsePasskey(r.Context(), u.TenantID, u.ID, key.ID, count, s.now()); err != nil {
		return "", err
	}
	return key.Name, nil
}

type passkeyData struct {
	Error   string
	User    string
	Name    string
	Options string
}

// renderNewPasskey shows the "add a passkey" page with a new challenge.
func (s *Server) renderNewPasskey(w http.ResponseWriter, r *http.Request, status int, name, errMsg string) {
	st := stateOf(r)
	u := st.user
	rp, ok := s.relyingParty(r)
	if u == nil || !ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	keys, err := s.au.ListPasskeys(r.Context(), u.TenantID, u.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(keys) >= maxPasskeys {
		s.renderAccount(w, r, http.StatusConflict, "", "An account holds at most "+strconv.Itoa(maxPasskeys)+" passkeys. Remove one first")
		return
	}
	c, err := s.newChallenge(r, st)
	if err != nil {
		s.fail(w, err)
		return
	}
	alg := func(n int) map[string]any { return map[string]any{"type": "public-key", "alg": n} }
	opts, err := json.Marshal(map[string]any{
		"rp":                     map[string]string{"name": totpIssuer, "id": rp.ID},
		"user":                   map[string]string{"id": base64.RawURLEncoding.EncodeToString(s.box.userHandle(u.TenantID, u.ID)), "name": u.Name + "@" + u.TenantID, "displayName": u.Name},
		"challenge":              c,
		"pubKeyCredParams":       []any{alg(coseES256), alg(coseEdDSA), alg(coseRS256)},
		"timeout":                passkeyTimeoutMS,
		"attestation":            "none",
		"authenticatorSelection": map[string]string{"residentKey": "preferred", "userVerification": "required"},
		"excludeCredentials":     credentialRefs(keys, rp.ID),
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Security-Policy", passkeyCSP)
	s.render(w, status, "passkey", page{Title: "Add a passkey", Nav: "account", Tenant: u.TenantID, Data: passkeyData{Error: errMsg, User: u.Name, Name: name, Options: string(opts)}})
}

// newPasskeyPage opens only for a session that proved its password recently: a passkey
// is a way in, so adding one is not for whoever finds a signed-in browser.
func (s *Server) newPasskeyPage(w http.ResponseWriter, r *http.Request, _ Viewer) {
	if st := stateOf(r); st.user != nil && !s.fresh(st) {
		http.Redirect(w, r, "/account/confirm?next=/account/passkeys/new", http.StatusSeeOther)
		return
	}
	s.renderNewPasskey(w, r, http.StatusOK, "", "")
}

func (s *Server) addPasskey(w http.ResponseWriter, r *http.Request, _ Viewer) {
	st := stateOf(r)
	u := st.user
	rp, ok := s.relyingParty(r)
	if u == nil || !ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	name := cleanLine(r.PostFormValue("name"), passkeyNameLen)
	if name == "" {
		name = "Passkey"
	}
	challenge := s.takeChallenge(r, st)
	if challenge == "" {
		s.renderNewPasskey(w, r, http.StatusBadRequest, name, "That page was open too long. Try again")
		return
	}
	key, err := verifyRegistration(rp, challenge, r.PostFormValue("passkey"))
	if err != nil {
		msg := "The passkey could not be added. Try again"
		if errors.Is(err, errPasskeyUnverify) {
			msg = "The device did not check that it is you (PIN, fingerprint or face). Set that up on the device, then try again"
		}
		s.Audit(r, "passkey.refused", u.Name, "a new passkey was refused: "+err.Error())
		s.renderNewPasskey(w, r, http.StatusBadRequest, name, msg)
		return
	}
	keys, err := s.au.ListPasskeys(ctx, u.TenantID, u.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(keys) >= maxPasskeys {
		s.renderAccount(w, r, http.StatusConflict, "", "An account holds at most "+strconv.Itoa(maxPasskeys)+" passkeys. Remove one first")
		return
	}
	key.TenantID, key.UserID, key.Name, key.CreatedAt = u.TenantID, u.ID, name, s.now()
	if err := s.au.AddPasskey(ctx, key); err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.renderNewPasskey(w, r, http.StatusConflict, name, "That passkey is already registered")
			return
		}
		s.fail(w, err)
		return
	}
	s.Audit(r, "passkey.add", u.Name, "passkey "+strconv.Quote(name)+" added for "+rp.ID)
	// How the account signs in changed: every other session ends and this one gets a new id.
	if _, err := s.au.DeleteDashSessions(ctx, u.TenantID, u.ID, st.sess.IDHash); err != nil {
		s.fail(w, err)
		return
	}
	if _, err := s.startSession(w, r, u.TenantID, u.ID, store.DashSessionFull); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/account?ok=passkey", http.StatusSeeOther)
}

func (s *Server) removePasskey(w http.ResponseWriter, r *http.Request, _ Viewer) {
	st := stateOf(r)
	u := st.user
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if u == nil || err != nil || id <= 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	ctx := r.Context()
	f, err := s.factorsOf(r, u)
	if err != nil {
		s.fail(w, err)
		return
	}
	var key *store.Passkey
	for i := range f.Passkeys {
		if f.Passkeys[i].ID == id {
			key = &f.Passkeys[i]
		}
	}
	if key == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !f.TOTP && len(f.Passkeys) == 1 {
		set, err := s.au.GetTenantSettings(ctx, u.TenantID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if set.RequireTOTP {
			s.renderAccount(w, r, http.StatusConflict, "", "This studio requires two-factor sign-in and this passkey is your only second factor. Add another passkey or an authenticator app first")
			return
		}
	}
	if err := s.au.DeletePasskey(ctx, u.TenantID, u.ID, id); err != nil {
		s.fail(w, err)
		return
	}
	s.Audit(r, "passkey.remove", u.Name, "passkey "+strconv.Quote(key.Name)+" removed")
	if _, err := s.au.DeleteDashSessions(ctx, u.TenantID, u.ID, st.sess.IDHash); err != nil {
		s.fail(w, err)
		return
	}
	if _, err := s.startSession(w, r, u.TenantID, u.ID, store.DashSessionFull); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/account?ok=passkey-removed", http.StatusSeeOther)
}
