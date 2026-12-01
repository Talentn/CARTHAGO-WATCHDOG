package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"carthago/backend/internal/gateway"
)

const keysUsage = `usage:
  carthago-gateway keys status -data DIR
      Show active, staged (next), and retiring (prev) key IDs and public keys for the
      session-token and server-identity keys. Never prints private seeds.

  carthago-gateway keys rotate-token -data DIR -phase stage|promote|retire|force
      Rotate the session-token signing key (token.key) with zero downtime and no game
      client update:
        stage    generate token.next.key; public-keys.json lists [active, next].
                 Restart the gateway and distribute public-keys.json to game servers.
        promote  move token.key -> token.prev.key and token.next.key -> token.key;
                 public-keys.json lists [new-active, prev]. Restart the gateway so new
                 tokens use the new key while old tokens stay valid until expiry.
        retire   after TokenTTL has elapsed, delete token.prev.key; public-keys.json
                 lists [new-active] only. Restart the gateway and refresh game servers.
        force    emergency compromise rotation: replace token.key immediately and drop
                 overlap files (requires -yes).

  carthago-gateway keys rotate-identity -data DIR -phase stage|promote|retire|force
      Rotate the server-identity signing key (identity.key):
        stage    generate identity.next.key; public-keys.json publishes server_identity
                 and server_identity_backup. Ship a game client update pinning both
                 keys ("<current>,<backup>") before promoting. Clients pinned only to
                 the old single key will fail the handshake after promote until updated.
        promote  move identity.key -> identity.prev.key and identity.next.key ->
                 identity.key. Restart the gateway. Clients with both pins reconnect
                 without downtime.
        retire   delete identity.prev.key once old-key rollback is no longer needed.
        force    emergency compromise rotation: replace identity.key immediately and
                 drop overlap files (requires -yes; breaks old single-pin clients).
`

func keysCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, keysUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return keysStatusCommand(args[1:], stdout, stderr)
	case "rotate-token":
		return keysRotateCommand("token", args[1:], stdout, stderr)
	case "rotate-identity":
		return keysRotateCommand("identity", args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "carthago-gateway keys: unknown subcommand %q\n%s", args[0], keysUsage)
		return 2
	}
}

func pubHex(k ed25519.PrivateKey) string {
	return hex.EncodeToString(k.Public().(ed25519.PublicKey))
}

func keysStatusCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("keys status", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.NArg() > 0 {
		fmt.Fprint(stderr, keysUsage)
		return 2
	}
	if _, err := os.Stat(filepath.Join(*dataDir, "identity.key")); err != nil {
		fmt.Fprintf(stderr, "carthago-gateway keys status: no keys found in %s\n", *dataDir)
		return 1
	}
	keys, err := gateway.LoadOrCreateKeys(*dataDir)
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway keys status:", err)
		return 1
	}
	fmt.Fprintf(stdout, "token    active:  kid=%s pub=%s\n", keys.TokenKID, pubHex(keys.Token))
	if keys.NextToken != nil {
		fmt.Fprintf(stdout, "token    staged:  kid=%s pub=%s (token.next.key)\n", keys.NextTokenKID, pubHex(keys.NextToken))
	}
	if keys.PrevToken != nil {
		fmt.Fprintf(stdout, "token    retire:  kid=%s pub=%s (token.prev.key)\n", keys.PrevTokenKID, pubHex(keys.PrevToken))
	}
	fmt.Fprintf(stdout, "identity active:  kid=%s pub=%s\n", keys.IdentityKID, pubHex(keys.Identity))
	if keys.NextIdentity != nil {
		fmt.Fprintf(stdout, "identity staged:  kid=%s pub=%s (identity.next.key)\n", keys.NextIdentityKID, pubHex(keys.NextIdentity))
		fmt.Fprintf(stdout, "identity client pin pair: %s,%s\n", pubHex(keys.Identity), pubHex(keys.NextIdentity))
	}
	if keys.PrevIdentity != nil {
		fmt.Fprintf(stdout, "identity prev:    kid=%s pub=%s (identity.prev.key; rollback only)\n", keys.PrevIdentityKID, pubHex(keys.PrevIdentity))
	}
	return 0
}

func keysRotateCommand(kind string, args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("keys rotate-"+kind, flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	phaseStr := fl.String("phase", "", "rotation phase: stage, promote, retire, or force")
	yes := fl.Bool("yes", false, "confirm immediate compromise rotation (-phase force)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *phaseStr == "" || fl.NArg() > 0 {
		fmt.Fprint(stderr, keysUsage)
		return 2
	}
	phase, err := gateway.ParseKeyRotationPhase(*phaseStr)
	if err != nil {
		fmt.Fprintf(stderr, "carthago-gateway keys rotate-%s: %v\n", kind, err)
		return 2
	}
	if phase == gateway.PhaseForce && !*yes {
		fmt.Fprintf(stderr, "carthago-gateway keys rotate-%s: -phase force revokes the active key immediately without overlap; pass -yes to confirm\n", kind)
		return 2
	}

	var keys *gateway.Keys
	if kind == "token" {
		keys, err = gateway.RotateTokenKey(*dataDir, phase)
	} else {
		keys, err = gateway.RotateIdentityKey(*dataDir, phase)
	}
	if err != nil {
		fmt.Fprintf(stderr, "carthago-gateway keys rotate-%s: %v\n", kind, err)
		return 1
	}

	if kind == "token" {
		switch phase {
		case gateway.PhaseStage:
			fmt.Fprintf(stdout, "staged next token key kid=%s (active remains kid=%s); public-keys.json now lists both.\nNext: restart the gateway and distribute public-keys.json to all game servers, then run -phase promote.\n",
				keys.NextTokenKID, keys.TokenKID)
		case gateway.PhasePromote:
			fmt.Fprintf(stdout, "promoted token key kid=%s (previous kid=%s kept in token.prev.key); public-keys.json lists both.\nNext: restart the gateway, wait at least one TokenTTL for old tokens to expire, then run -phase retire.\n",
				keys.TokenKID, keys.PrevTokenKID)
		case gateway.PhaseRetire:
			fmt.Fprintf(stdout, "retired previous token key; public-keys.json now lists only kid=%s.\nNext: restart the gateway and refresh public-keys.json on game servers.\n", keys.TokenKID)
		case gateway.PhaseForce:
			fmt.Fprintf(stdout, "forcibly replaced token key with kid=%s and removed overlap files.\nNext: restart the gateway and immediately distribute public-keys.json to all game servers.\n", keys.TokenKID)
		}
		return 0
	}

	switch phase {
	case gateway.PhaseStage:
		fmt.Fprintf(stdout, "staged next identity key kid=%s (active remains kid=%s); public-keys.json publishes server_identity_backup.\nClient pin pair for the game update: %s,%s\nNext: restart the gateway, ship a game build pinning both keys, wait until players upgrade, then run -phase promote. Clients pinned only to the old single key will fail after promote.\n",
			keys.NextIdentityKID, keys.IdentityKID, pubHex(keys.Identity), pubHex(keys.NextIdentity))
	case gateway.PhasePromote:
		fmt.Fprintf(stdout, "promoted identity key kid=%s (previous kid=%s kept in identity.prev.key for rollback).\nNext: restart the gateway; clients carrying both pins reconnect seamlessly. Once rollback is no longer needed, run -phase retire.\n",
			keys.IdentityKID, keys.PrevIdentityKID)
	case gateway.PhaseRetire:
		fmt.Fprintf(stdout, "retired previous identity key; active identity key is kid=%s.\n", keys.IdentityKID)
	case gateway.PhaseForce:
		fmt.Fprintf(stdout, "forcibly replaced identity key with kid=%s and removed overlap files.\nNext: restart the gateway and ship a game update carrying the new server_identity pin (%s); old single-pin clients cannot connect until updated.\n",
			keys.IdentityKID, pubHex(keys.Identity))
	}
	return 0
}
