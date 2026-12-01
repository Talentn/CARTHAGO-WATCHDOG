package gateway

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

// Which account a session belongs to is the studio's word and nobody else's. The player
// id a client writes into Hello counts for nothing: a session is bound to an account
// only by
//
//   - a player ticket (protocol.Ticket): the studio's backend, or its game server, made
//     it for a player it authenticated, for one sign-in; or
//   - the session token of this device's earlier session that was bound: the gateway's
//     own word, a few minutes old, that the studio vouched for this account on this
//     device key. That is how a client comes back after a lost connection without the
//     studio's backend being asked again.
//
// A handshake with neither is refused, unless the studio has switched that off
// (TicketsOptional). Then the session is unbound: it belongs to no account. Its player
// is a name made from its device key (protocol.UnboundPlayer), which no account can
// have, so nothing that is recorded for it is recorded against anybody's account, and a
// game server that compares the token's player with the account it authenticated
// refuses it. The ban policy does not act for an unbound session.

// TicketMode is what a studio asks of a client handshake.
type TicketMode string

const (
	// TicketsRequired: no session without a player ticket, or the token of a bound
	// session of the same device. The default.
	TicketsRequired TicketMode = "required"
	// TicketsDevice: as TicketsRequired, and a ticket must name the device key.
	TicketsDevice TicketMode = "device"
	// TicketsOptional: a handshake with no ticket gets an unbound session. A ticket
	// that is presented must still be good.
	TicketsOptional TicketMode = "optional"
)

// ParseTicketMode reads a mode as an operator writes it.
func ParseTicketMode(s string) (TicketMode, error) {
	switch m := TicketMode(s); m {
	case TicketsOptional, TicketsRequired, TicketsDevice:
		return m, nil
	}
	return "", fmt.Errorf("player ticket mode %q: want required, device or optional", s)
}

func (g *Gateway) ticketMode(tenant string) TicketMode {
	if m := g.cfg.PlayerTickets[tenant]; m != "" {
		return m
	}
	return TicketsRequired
}

// ticketKeys are the ticket keys of a tenant: one for each of its server keys, so a
// studio that is changing its server key has tickets of both accepted meanwhile.
func (g *Gateway) ticketKeys(tenant string) [][32]byte {
	keys := make([][32]byte, 0, 1+len(g.cfg.MoreServerKeys[tenant]))
	if k := g.cfg.Tenants[tenant]; k != "" {
		keys = append(keys, protocol.TicketKey(k))
	}
	for _, k := range g.cfg.MoreServerKeys[tenant] {
		if k != "" {
			keys = append(keys, protocol.TicketKey(k))
		}
	}
	return keys
}

// binding is what a handshake established about the account of its session.
type binding struct {
	// player is the account the studio vouched for, or the name of an unbound session.
	player string
	bound  bool
	// ticket is the player ticket that carries the binding, to be spent once the client
	// has proved its device key; nil when the binding is carried over or there is none.
	ticket *protocol.Ticket
}

// bind decides whose session a Hello asks for, before anything is stored or computed
// for the handshake: where a ticket is required, a client without one costs the gateway
// one frame. A ticket or token that is presented and is not good is never treated as
// none: the handshake is refused.
func (g *Gateway) bind(ctx context.Context, hello *pb.Hello, deviceID string, now time.Time) (binding, error) {
	fail := func(code, format string, args ...any) (binding, error) {
		g.met.tickets.With(code).Inc()
		return binding{}, reject(code, format, args...)
	}
	mode := g.ticketMode(hello.TenantId)
	switch {
	case hello.PlayerTicket != "":
		t, err := protocol.VerifyTicket(g.ticketKeys(hello.TenantId), hello.PlayerTicket, now, protocol.DefaultLeeway)
		switch {
		case errors.Is(err, protocol.ErrTicketExpired):
			return fail("ticket_expired", "the player ticket has expired")
		case err != nil:
			g.log.Warn("player ticket refused", "tenant", hello.TenantId, "err", err)
			return fail("bad_ticket", "the player ticket is not valid")
		case t.Tenant != hello.TenantId:
			return fail("bad_ticket", "the player ticket is not valid")
		case t.PlayerHash != hello.PlayerIdHash:
			return fail("ticket_wrong_player", "the player ticket is for another player id")
		case t.DeviceID != "" && t.DeviceID != deviceID:
			return fail("ticket_wrong_device", "the player ticket is for another device key")
		case t.DeviceID == "" && mode == TicketsDevice:
			return fail("ticket_wrong_device", "this studio requires a player ticket that names the device key")
		}
		return binding{player: t.PlayerHash, bound: true, ticket: t}, nil
	case hello.ResumeToken != "":
		c, err := protocol.VerifyToken(map[string]ed25519.PublicKey{g.keys.TokenKID: g.keys.Token.Public().(ed25519.PublicKey)}, hello.ResumeToken, now, protocol.DefaultLeeway)
		switch {
		case errors.Is(err, protocol.ErrTokenExpired):
			return fail("resume_expired", "the earlier session's token has expired: sign in with a new player ticket")
		case err != nil || c.Iss != protocol.TokenIssuer || c.Tenant != hello.TenantId || !c.PlayerBound:
			return fail("resume_refused", "the earlier session's token is not one a session can be resumed from")
		case c.DeviceID != deviceID:
			return fail("resume_refused", "the earlier session was on another device key")
		case c.PlayerHash != hello.PlayerIdHash:
			return fail("ticket_wrong_player", "the earlier session was for another player id")
		}
		old, err := g.store.GetSession(ctx, c.SessionID)
		if errors.Is(err, store.ErrNotFound) {
			return fail("resume_refused", "the earlier session is not on record")
		} else if err != nil {
			return binding{}, err
		}
		if !old.Bound || old.PlayerHash != c.PlayerHash || old.DeviceID != deviceID ||
			(old.State != store.SessionActive && old.KickReason != reasonHeartbeatTimeout) {
			return fail("resume_refused", "the earlier session was ended: sign in with a new player ticket")
		}
		g.met.tickets.With("resumed").Inc()
		return binding{player: c.PlayerHash, bound: true}, nil
	case mode != TicketsOptional:
		return fail("ticket_required", "this studio issues a session only with a player ticket")
	}
	g.met.tickets.With("none").Inc()
	return binding{player: protocol.UnboundPlayer(deviceID)}, nil
}

// spendTicket is called once the client has proved it holds the device key: a ticket is
// good for one session, and this is where it is used up. The store remembers it until
// it expires, so a restart does not make a used ticket good again.
func (g *Gateway) spendTicket(ctx context.Context, b binding, now time.Time) error {
	if b.ticket == nil {
		return nil
	}
	fresh, err := g.tickets.SpendTicket(ctx, b.ticket.Tenant, b.ticket.Nonce, time.Unix(b.ticket.Exp, 0).Add(protocol.DefaultLeeway), now)
	if err != nil {
		return err
	}
	if !fresh {
		g.met.tickets.With("ticket_replayed").Inc()
		return reject("ticket_replayed", "the player ticket was used before")
	}
	g.met.tickets.With("ok").Inc()
	return nil
}
