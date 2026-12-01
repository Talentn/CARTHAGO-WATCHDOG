package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Player tickets. The gateway cannot know which account is behind a client: the player id
// in Hello is whatever the client sends. The studio can, because the player signed in to
// it. A ticket is the studio's word for one sign-in: this player id, on this device key
// when known, for the next few minutes. The studio's backend (or game server) makes it
// after authenticating the player, the game passes it to the SDK, the SDK puts it into
// Hello, and the gateway checks it before issuing a session (proto/README.md, "Whose
// session").
//
// The text is
//
//	cwt1.<base64url(body)>.<base64url(mac)>
//
// body is the JSON of Ticket, mac is HMAC-SHA256 under the ticket key over the bytes
// "cwt1.<base64url(body)>". The ticket key is HMAC-SHA256 with the studio's server key as
// the key and "carthago/v1/player-ticket" as the message, so a studio has no second
// secret to keep, and a service that only issues tickets can be given the ticket key
// without the server key. Nothing here needs this package: any backend that can compute
// an HMAC can issue a ticket.

const (
	ticketPrefix = "cwt1."
	dstTicketKey = "carthago/v1/player-ticket"

	// MaxTicketLen bounds the ticket text in Hello.
	MaxTicketLen = 1024
	// MaxTicketLifetime is the longest a ticket may be valid for (exp minus iat).
	MaxTicketLifetime = 15 * time.Minute
	// DefaultTicketLifetime is what IssueTicket's callers use when they have no reason
	// for another.
	DefaultTicketLifetime = 5 * time.Minute

	minTicketNonce = 16
	maxTicketNonce = 64
)

// UnboundPlayerPrefix starts the player name of a session that belongs to no account. No
// account can have a name that starts with it: Hello and tickets with one are refused.
const UnboundPlayerPrefix = "unbound:"

// UnboundPlayer is the player name of an unbound session on a device key: a name for
// the device, so what the session reports is on record under something, and under
// nobody's account.
func UnboundPlayer(deviceID string) string { return UnboundPlayerPrefix + deviceID }

// Ticket is the body of a player ticket. Times are Unix seconds.
type Ticket struct {
	Tenant     string `json:"tenant"`
	PlayerHash string `json:"player_hash"`
	// DeviceID is the id of the device key the ticket is for (DeviceID, as the SDK
	// reports it to the game). Empty: the studio did not know the device key when it
	// made the ticket, and whoever has the ticket first can use it.
	DeviceID string `json:"device_id,omitempty"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
	// Nonce makes two tickets for the same sign-in differ: 16 to 64 characters, random.
	Nonce string `json:"nonce"`
}

// Ticket error classes, also named in the golden vectors.
var (
	ErrTicketMalformed   = errors.New("malformed")
	ErrTicketMAC         = errors.New("bad_mac")
	ErrTicketExpired     = errors.New("expired")
	ErrTicketNotYetValid = errors.New("not_yet_valid")
	ErrTicketLifetime    = errors.New("lifetime")
)

// TicketKey derives a studio's ticket key from its server key.
func TicketKey(serverKey string) [32]byte {
	m := hmac.New(sha256.New, []byte(serverKey))
	m.Write([]byte(dstTicketKey))
	var out [32]byte
	m.Sum(out[:0])
	return out
}

func ticketMAC(key [32]byte, signed string) []byte {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte(signed))
	return m.Sum(nil)
}

// NewTicket fills in a ticket for a player and a device key (empty for any) that is
// valid from now for ttl, with a fresh nonce.
func NewTicket(tenant, playerHash, deviceID string, now time.Time, ttl time.Duration) Ticket {
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		panic(err)
	}
	return Ticket{Tenant: tenant, PlayerHash: playerHash, DeviceID: deviceID, Iat: now.Unix(), Exp: now.Add(ttl).Unix(), Nonce: b64.EncodeToString(n[:])}
}

// IssueTicket writes a ticket under a ticket key. It refuses a body the gateway would
// refuse.
func IssueTicket(key [32]byte, t Ticket) (string, error) {
	if err := t.check(); err != nil {
		return "", err
	}
	body, err := encodeJSON(t)
	if err != nil {
		return "", err
	}
	signed := ticketPrefix + b64.EncodeToString(body)
	text := signed + "." + b64.EncodeToString(ticketMAC(key, signed))
	if len(text) > MaxTicketLen {
		return "", fmt.Errorf("%w: longer than %d bytes", ErrTicketMalformed, MaxTicketLen)
	}
	return text, nil
}

// check is what does not depend on the clock or on who presents the ticket.
func (t *Ticket) check() error {
	switch {
	case t.Tenant == "" || t.PlayerHash == "":
		return fmt.Errorf("%w: no tenant or no player", ErrTicketMalformed)
	case strings.HasPrefix(t.PlayerHash, UnboundPlayerPrefix):
		return fmt.Errorf("%w: a player id cannot start with %q", ErrTicketMalformed, UnboundPlayerPrefix)
	case len(t.Nonce) < minTicketNonce || len(t.Nonce) > maxTicketNonce:
		return fmt.Errorf("%w: nonce must be %d to %d characters", ErrTicketMalformed, minTicketNonce, maxTicketNonce)
	case t.Exp <= t.Iat:
		return fmt.Errorf("%w: exp is not after iat", ErrTicketLifetime)
	case time.Duration(t.Exp-t.Iat)*time.Second > MaxTicketLifetime:
		return fmt.Errorf("%w: valid for longer than %s", ErrTicketLifetime, MaxTicketLifetime)
	}
	return nil
}

// VerifyTicket checks a ticket's form, its MAC under one of the keys, and its times. It
// does not decide whether the ticket is for the session at hand: the caller compares
// Tenant, PlayerHash and DeviceID with the Hello it came in, and keeps a ticket from
// being used twice.
func VerifyTicket(keys [][32]byte, text string, now time.Time, leeway time.Duration) (*Ticket, error) {
	if len(text) > MaxTicketLen || !strings.HasPrefix(text, ticketPrefix) {
		return nil, fmt.Errorf("%w: not a %s ticket", ErrTicketMalformed, strings.TrimSuffix(ticketPrefix, "."))
	}
	dot := strings.LastIndexByte(text, '.')
	signed, macText := text[:dot], text[dot+1:]
	if dot < len(ticketPrefix) || strings.Contains(signed[len(ticketPrefix):], ".") {
		return nil, fmt.Errorf("%w: want %sbody.mac", ErrTicketMalformed, ticketPrefix)
	}
	mac, err1 := b64.DecodeString(macText)
	body, err2 := b64.DecodeString(signed[len(ticketPrefix):])
	if err1 != nil || err2 != nil || len(mac) != sha256.Size {
		return nil, fmt.Errorf("%w: bad base64url or MAC length", ErrTicketMalformed)
	}
	// Every key is tried, so the time taken does not say which one matched.
	ok := false
	for _, k := range keys {
		if hmac.Equal(ticketMAC(k, signed), mac) {
			ok = true
		}
	}
	if !ok {
		return nil, ErrTicketMAC
	}
	var t Ticket
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, fmt.Errorf("%w: body: %v", ErrTicketMalformed, err)
	}
	if err := t.check(); err != nil {
		return nil, err
	}
	if !now.Before(time.Unix(t.Exp, 0).Add(leeway)) {
		return nil, fmt.Errorf("%w: at %s", ErrTicketExpired, FormatTime(time.Unix(t.Exp, 0)))
	}
	if now.Add(leeway).Before(time.Unix(t.Iat, 0)) {
		return nil, fmt.Errorf("%w: issued %s", ErrTicketNotYetValid, FormatTime(time.Unix(t.Iat, 0)))
	}
	return &t, nil
}
