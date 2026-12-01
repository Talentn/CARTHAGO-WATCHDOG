// carthago-econ-sim plays a studio's game server against the economy ledger of a
// Carthago gateway: four short scenarios over the real game-server API, each with its
// outcome. With no flags it starts a gateway of its own on this PC, with a dashboard to
// look at the result. It simulates reports only; there is no game and no cheat in it.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/dashboard"
	"carthago/backend/internal/economy"
	"carthago/backend/internal/gateway"
	"carthago/backend/internal/sim/econsim"
	"carthago/backend/internal/store"
)

const (
	demoTenant       = "demo"
	demoServerKey    = "demo-server-key"
	demoDashboardKey = "demo-dashboard-key"
	// The limit the farming scenario runs into.
	robberyPerHour, robberyPerDay = econsim.RobberyPerHour, econsim.RobberyPerDay
)

func main() {
	remote := flag.String("gateway", "", "URL of a gateway that is already running, e.g. https://127.0.0.1:8443 (default: start one inside this tool)")
	key := flag.String("key", demoServerKey, "the tenant's server key")
	listen := flag.String("listen", "127.0.0.1:8760", "where the tool's own gateway listens")
	dash := flag.String("dashboard-listen", "127.0.0.1:8761", "where the tool's own dashboard listens")
	exit := flag.Bool("exit", false, "stop after the scenarios instead of keeping the dashboard up")
	admin := flag.Bool("admin", false, "also print a one-time link that creates an admin account on the tool's own dashboard, to try changing the limits (the demo key is a reviewer, and stops signing in once an admin exists)")
	flag.Parse()
	os.Exit(run(*remote, *key, *listen, *dash, *exit, *admin, os.Stdout))
}

func run(remote, key, listen, dash string, exit, admin bool, out io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Fprintln(out, "Carthago economy ledger: simulated game server")
	base, dashURL, invite := remote, "", ""
	if remote == "" {
		dir, err := os.MkdirTemp("", "carthago-econ-sim-")
		if err != nil {
			fmt.Fprintln(out, "ERROR:", err)
			return 2
		}
		defer os.RemoveAll(dir)
		l, err := newLocal(dir)
		if err != nil {
			fmt.Fprintln(out, "ERROR:", err)
			return 2
		}
		defer l.close()
		for addr, h := range map[string]http.Handler{listen: l.api, dash: l.dash} {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				fmt.Fprintf(out, "ERROR: %v\nAnother run of this tool may still be open; close it, or pick other ports with -listen and -dashboard-listen.\n", err)
				return 2
			}
			srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
			go func() { _ = srv.Serve(ln) }()
			defer srv.Close()
		}
		base, dashURL, key = "http://"+listen, "http://"+dash, demoServerKey
		if admin {
			token, _, err := dashboard.Bootstrap{Store: l.st}.InviteAdmin(ctx, demoTenant, "admin")
			if err != nil {
				fmt.Fprintln(out, "ERROR:", err)
				return 2
			}
			invite = dashURL + "/invite/" + token
		}
		fmt.Fprintf(out, "gateway    %s, started by this tool (robbery limit: %s per hour, %s per day)\n", base, economy.Amount(robberyPerHour), economy.Amount(robberyPerDay))
	} else {
		fmt.Fprintf(out, "gateway    %s (set a limit for robbery of %s per hour on its Economy page first)\n", base, economy.Amount(robberyPerHour))
	}
	passed, total := scenarios(newGameServer(base, key), out)
	fmt.Fprintf(out, "\nRESULT: %d of %d scenarios passed\n", passed, total)
	code := 0
	if passed != total {
		code = 1
	}
	if dashURL != "" && !exit {
		if invite != "" {
			fmt.Fprintf(out, "\nDashboard: open this one-time link, choose a password, sign in as admin of studio %s, page Economy:\n  %s\n", demoTenant, invite)
		} else {
			fmt.Fprintf(out, "\nDashboard: %s  (studio %s, key %s), page Economy.\n", dashURL, demoTenant, demoDashboardKey)
		}
		fmt.Fprintln(out, "Press Ctrl+C to stop; nothing is kept.")
		<-ctx.Done()
	}
	return code
}

// local is a gateway inside this tool: the real ledger, ban service, game-server API and
// dashboard over an isolated PostgreSQL schema.
type local struct {
	api, dash http.Handler
	st        *store.Postgres
	drop      func()
}

func (l *local) close() {
	_ = l.st.Close()
	if l.drop != nil {
		l.drop()
	}
}

func newLocal(dir string) (*local, error) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	base, _, err := store.ResolveDatabaseURL("", "")
	if err != nil {
		return nil, err
	}
	if base == "" {
		base = store.DefaultDevDatabaseURL
	}
	dsn, _, dropErr, err := store.CreateTempSchema(ctx, base, "carthago_econ_sim_")
	if err != nil {
		return nil, err
	}
	drop := func() { _ = dropErr() }
	st, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		drop()
		return nil, err
	}
	keys, err := gateway.LoadOrCreateKeys(dir)
	if err != nil {
		return nil, err
	}
	if err := st.SetEconomyLimit(context.Background(), store.EconomyLimit{TenantID: demoTenant, Source: "robbery", Currency: economy.DefaultCurrency, PerHour: robberyPerHour, PerDay: robberyPerDay}); err != nil {
		return nil, err
	}
	banning := bans.New(st, log)
	// The simulator switches the ban policy on, on the ledger's word alone, which a real
	// gateway never does by itself: the bans it shows are temporary.
	if err := banning.SetPolicy(bans.Policy{Mode: bans.ModeEnforce, MinTier: analyzer.TierStrong, Duration: bans.DefaultDuration}); err != nil {
		return nil, err
	}
	ledger := economy.New(st, banning, log)
	banning.AddHook(ledger)
	gw := gateway.New(gateway.Config{Tenants: map[string]string{demoTenant: demoServerKey}, Bans: banning, Economy: ledger}, keys, st, log)
	banning.SetEnder(gw.Sessions())
	d, err := dashboard.New(dashboard.Config{Keys: map[string]string{demoTenant: demoDashboardKey}, Bans: banning}, st, log)
	if err != nil {
		return nil, err
	}
	if err := d.ConfigureAuth(dashboard.AuthConfig{Loopback: true}); err != nil {
		return nil, err
	}
	return &local{api: gw.Handler(), dash: d.Handler(), st: st, drop: drop}, nil
}

// The scenarios and the simulated game server are shared with carthago-demo.
var (
	newGameServer = econsim.NewGameServer
	scenarios     = econsim.Scenarios
)
