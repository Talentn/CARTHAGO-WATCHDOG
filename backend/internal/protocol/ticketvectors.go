package protocol

import (
	"encoding/hex"
	"time"
)

type TicketCase struct {
	Name     string  `json:"name"`
	Ticket   *Ticket `json:"ticket,omitempty"`
	Text     string  `json:"text"`
	VerifyAt string  `json:"verify_at"`
	Error    string  `json:"error,omitempty"`
}

type TicketVectors struct {
	Description string       `json:"description"`
	ServerKey   string       `json:"server_key"`
	TicketKey   Hex          `json:"ticket_key"`
	LeewaySecs  int          `json:"leeway_secs"`
	Valid       []TicketCase `json:"valid"`
	Invalid     []TicketCase `json:"invalid"`
}

// BuildTicketVectors are the player tickets of proto/testvectors/ticket.json.
func BuildTicketVectors() (*TicketVectors, error) {
	serverKey := "vector-server-key-" + hex.EncodeToString(seed("server key")[:8])
	key := TicketKey(serverKey)
	v := &TicketVectors{
		Description: "Player tickets. ticket_key is HMAC-SHA256(key = server_key, message = \"carthago/v1/player-ticket\"). Issue `ticket` under it and compare the text byte-for-byte; verify each case at verify_at with leeway_secs.",
		ServerKey:   serverKey, TicketKey: key[:], LeewaySecs: int(DefaultLeeway / time.Second),
	}
	nonce := func(label string) string { return b64.EncodeToString(seed(label)[:16]) }
	bound := Ticket{Tenant: "tenant-demo", PlayerHash: "9f2c1e7a55d04b3c", DeviceID: "0123456789abcdef0123456789abcdef",
		Iat: vectorEpoch.Unix(), Exp: vectorEpoch.Add(5 * time.Minute).Unix(), Nonce: nonce("ticket a")}
	anyDevice := bound
	anyDevice.DeviceID, anyDevice.Nonce = "", nonce("ticket b")
	odd := bound
	odd.PlayerHash, odd.Nonce, odd.Exp = "player<&>\"quoted\"é", nonce("ticket c"), vectorEpoch.Add(MaxTicketLifetime).Unix()
	at := FormatTime(vectorEpoch.Add(time.Minute))
	var texts []string
	for _, c := range []struct {
		name string
		t    Ticket
		at   string
	}{
		{"bound_to_a_device", bound, at},
		{"any_device", anyDevice, at},
		{"unusual_chars_longest_lifetime", odd, at},
		{"within_exp_leeway", bound, FormatTime(vectorEpoch.Add(5*time.Minute + 29*time.Second))},
	} {
		t := c.t
		text, err := IssueTicket(key, t)
		if err != nil {
			return nil, err
		}
		texts = append(texts, text)
		v.Valid = append(v.Valid, TicketCase{Name: c.name, Ticket: &t, Text: text, VerifyAt: c.at})
	}
	text := texts[0]
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	write := func(k [32]byte, t Ticket) string {
		body, _ := encodeJSON(t)
		signed := ticketPrefix + b64.EncodeToString(body)
		return signed + "." + b64.EncodeToString(ticketMAC(k, signed))
	}
	long := bound
	long.Exp = bound.Iat + int64(MaxTicketLifetime/time.Second) + 1
	backwards := bound
	backwards.Exp = bound.Iat
	noNonce := bound
	noNonce.Nonce = "short"
	noPlayer := bound
	noPlayer.PlayerHash = ""
	reserved := bound
	reserved.PlayerHash = UnboundPlayer(bound.DeviceID)
	dot := len(text) - 43 - 1
	v.Invalid = []TicketCase{
		{Name: "tampered_body", Text: flip(text, len(ticketPrefix)+20), VerifyAt: at, Error: ErrTicketMAC.Error()},
		{Name: "tampered_mac", Text: flip(text, len(text)-5), VerifyAt: at, Error: ErrTicketMAC.Error()},
		{Name: "signed_with_the_server_key_itself", Text: write(sha256Key(serverKey), bound), VerifyAt: at, Error: ErrTicketMAC.Error()},
		{Name: "signed_with_another_studios_key", Text: write(TicketKey("another-studio-server-key"), bound), VerifyAt: at, Error: ErrTicketMAC.Error()},
		{Name: "expired", Text: text, VerifyAt: FormatTime(vectorEpoch.Add(5*time.Minute + 30*time.Second)), Error: ErrTicketExpired.Error()},
		{Name: "not_yet_valid", Text: text, VerifyAt: FormatTime(vectorEpoch.Add(-31 * time.Second)), Error: ErrTicketNotYetValid.Error()},
		{Name: "valid_for_too_long", Text: write(key, long), VerifyAt: at, Error: ErrTicketLifetime.Error()},
		{Name: "exp_not_after_iat", Text: write(key, backwards), VerifyAt: at, Error: ErrTicketLifetime.Error()},
		{Name: "short_nonce", Text: write(key, noNonce), VerifyAt: at, Error: ErrTicketMalformed.Error()},
		{Name: "no_player", Text: write(key, noPlayer), VerifyAt: at, Error: ErrTicketMalformed.Error()},
		{Name: "reserved_player_name", Text: write(key, reserved), VerifyAt: at, Error: ErrTicketMalformed.Error()},
		{Name: "wrong_version", Text: "cwt2" + text[4:], VerifyAt: at, Error: ErrTicketMalformed.Error()},
		{Name: "missing_mac", Text: text[:dot], VerifyAt: at, Error: ErrTicketMalformed.Error()},
		{Name: "a_session_token", Text: "v4.public." + text[len(ticketPrefix):], VerifyAt: at, Error: ErrTicketMalformed.Error()},
	}
	return v, nil
}

func sha256Key(serverKey string) [32]byte {
	var k [32]byte
	copy(k[:], seed("not the ticket key: "+serverKey))
	return k
}
