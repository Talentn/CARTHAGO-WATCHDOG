// Command carthago-gateway is the Carthago Gateway (plan §4): WebSocket handshake, TPM
// attestation, session tokens, heartbeat deadlines and game-server kicks.
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/attest/ekroots"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/byovd"
	"carthago/backend/internal/dashboard"
	"carthago/backend/internal/economy"
	"carthago/backend/internal/gateway"
	"carthago/backend/internal/hotstate"
	"carthago/backend/internal/jobs"
	"carthago/backend/internal/knowledge"
	"carthago/backend/internal/learning"
	"carthago/backend/internal/metrics"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/pipeline"
	"carthago/backend/internal/review"
	"carthago/backend/internal/store"
)

// evidenceStore is what the detection pipeline and the dashboard need from the store.
type evidenceStore interface {
	store.Store
	store.EvidenceStore
	store.OracleStore
	store.BanStore
	store.CheatStore
	store.EconomyStore
	store.DriverStore
	store.ReplayStore
	store.ToxicityStore
	store.ReportStore
	store.MapOutlineStore
	store.ReviewStore
	store.SDKStore
}

type tenantFlag map[string]string

func (t tenantFlag) String() string { return fmt.Sprint(map[string]string(t)) }
func (t tenantFlag) Set(v string) error {
	id, key, ok := strings.Cut(v, "=")
	if !ok || id == "" || key == "" {
		return errors.New("want tenant=server-key")
	}
	t[id] = key
	return nil
}

// ticketModes is -player-tickets: per studio, what a client handshake must present for
// its player id.
type ticketModes map[string]gateway.TicketMode

func (t ticketModes) String() string { return fmt.Sprint(map[string]gateway.TicketMode(t)) }
func (t ticketModes) Set(v string) error {
	id, mode, ok := strings.Cut(v, "=")
	if !ok || id == "" {
		return errors.New("want studio=required, studio=device or studio=optional")
	}
	m, err := gateway.ParseTicketMode(mode)
	if err != nil {
		return err
	}
	t[id] = m
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "bans" {
		os.Exit(bansCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "backup" {
		os.Exit(backupCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "prune" {
		os.Exit(pruneCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "player" {
		os.Exit(playerCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "keys" {
		os.Exit(keysCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "shadow" {
		os.Exit(shadowCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "toxicity" {
		os.Exit(toxicityCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "drivers" {
		os.Exit(driversCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "sdk" {
		os.Exit(sdkCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "cheats" {
		os.Exit(cheatsCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "trial" {
		os.Exit(trialCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "dashboard-user" {
		os.Exit(dashboardUserCommand(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "dashboard-audit" {
		os.Exit(dashboardAuditCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	tenants := tenantFlag{}
	listen := flag.String("listen", "127.0.0.1:8750", "listen address")
	dataDir := flag.String("data", "gateway-data", "directory for keys, public-keys.json, audit journal and Oracle bundle")
	storeKind := flag.String("store", "postgres", "postgres | memory")
	dbCfg := addDatabaseFlags(flag.CommandLine)
	valkeyCfg := addValkeyFlags(flag.CommandLine)
	banWebhookURL := flag.String("ban-webhook-url", "", "optional HTTP(S) endpoint notified via River durable jobs on ban.created and ban.lifted")
	banWebhookTokenFile := flag.String("ban-webhook-token-file", "", "optional bearer token file (mode 0600) sent with -ban-webhook-url requests")
	flag.Var(tenants, "tenant", "tenant=server-key (repeatable); default demo=demo-server-key. The key shows in the host's process list: use -tenant-keys or CARTHAGO_TENANT_KEYS outside a loopback demo")
	tenantFile := flag.String("tenant-keys", "", "file of studio=server-key lines (mode 0600, # comments); a studio may appear more than once while replacing a key")
	hbInterval := flag.Duration("hb-interval", 15*time.Second, "client heartbeat interval")
	hbTimeout := flag.Duration("hb-timeout", 45*time.Second, "heartbeat deadline before a kick")
	ttl := flag.Duration("token-ttl", 15*time.Minute, "session token lifetime")
	fetchEK := flag.Bool("fetch-ek", false, "fetch EK certificates from TPM manufacturer services when not in NV, and missing EK chain intermediates via AIA")
	ekRootsDir := flag.String("ek-roots-dir", "", "directory of extra trusted EK root CA certificates (PEM or DER), e.g. a development swtpm CA")
	requireDMA := flag.Bool("require-dma-protection", false, "require Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) for trust level 3 (Ranked boot)")
	byovdBlocklist := flag.String("byovd-blocklist", "", "path to a BYOVD blocklist policy file (Microsoft Vulnerable Driver Blocklist SiPolicy XML or Carthago JSON)")
	decoyMinInteractions := flag.Int("decoy-min-interactions", 3, "minimum corroborated server-side phantom decoy interactions before flagging decoy_interaction")
	decoyMinDistinct := flag.Int("decoy-min-distinct", 2, "minimum distinct invisible phantom decoy IDs before flagging decoy_interaction")
	tlsCert := flag.String("tls-cert", "", "TLS certificate chain (PEM); with -tls-key serves wss://")
	tlsKey := flag.String("tls-key", "", "TLS private key (PEM)")
	tlsDev := flag.Bool("tls-dev-cert", false, "serve wss:// with a self-signed certificate kept in -data (created on first use)")
	tlsBackup := flag.String("tls-backup-pin", "", "comma-separated hex SPKI SHA-256 pins of the next TLS keys, published for rotation")
	verbose := flag.Bool("v", false, "debug logging (per-heartbeat lines)")
	dashListen := flag.String("dashboard-listen", "127.0.0.1:8751", "Carthago Watchdog dashboard listen address (empty disables)")
	dashKeys := tenantFlag{}
	flag.Var(dashKeys, "dashboard-key", "tenant=shared-demo-key (repeatable): the demo login, for a loopback dashboard only and only until that tenant has a user account; default demo=demo-dashboard-key with the default tenant")
	dashSecure := flag.Bool("dashboard-secure-cookie", false, "the dashboard sits behind a TLS-terminating proxy: mark its cookies Secure and send HSTS")
	dashAuthOpts := dashAuthFlagSet(flag.CommandLine)
	maxHandshakes := flag.Int("max-handshakes", 0, "client handshakes allowed in progress at once (0 = default 1024)")
	maxHandshakesIP := flag.Int("max-handshakes-per-ip", 0, "client handshakes allowed in progress per remote address (0 = default 32; raise behind a proxy)")
	autoKick := flag.Bool("auto-kick", false, "kick sessions on critical client integrity evidence (behavioural evidence never kicks)")
	dashHosts := flag.String("dashboard-host", "", "comma-separated host names the dashboard answers to, besides localhost when it listens on loopback (e.g. the name a reverse proxy forwards)")
	clientNotices := flag.Bool("client-notices", false, "tell a client when its session is flagged by evidence that stands on its own (a signed notice with a category and a severity; it never kicks)")
	allowRendererLibrary := flag.Bool("allow-renderer-library", false, "for a game build that ships its own renderer library: an unsigned opengl32, d3d9, ddraw or glu32 loaded from outside the system directory is excused when the first recorded start of the game had it. By default it always counts as a replaced renderer (a wallhack) and raises the notice")
	clientNoticesStrict := flag.Bool("client-notices-strict", false, "with -client-notices: also send the notices that are held back by default because an honest, modified game build can produce the same evidence (things present since the first recorded start of a game, changed or new files of the game folder, read-only handles, engine code rewritten while server add-ons are loaded)")
	reviewURL := flag.String("review-url", "", "public address of this gateway as players reach it, e.g. https://ac.example.com; community review links start with it (default: the address the game server called the gateway by)")
	reviewTTL := flag.Duration("review-link-ttl", review.DefaultLinkTTL, "how long a community review link works")
	mapPins := flag.String("map-pins", "", "file of trusted map geometries, one `map_id sha256` per line (the line carthago-cs16-bridge map-hash prints); a geometry uploaded for a listed map with another hash is refused and that match is not scored for information leaks")
	mapPinsRequired := flag.Bool("map-pins-required", false, "with -map-pins: also refuse geometry for maps the file does not list")
	leakAlert := flag.Bool("leak-alert", false, "opt-in live wallhack rule: a player whose information-leak score is strong in two separate windows of one match gets information_leak_live evidence during the match and, with -client-notices, a notice of the visibility category when the slot is bound to a verified session. Off, information_leak is evidence for review at the end of a match and never tells the player")
	banPolicy := flag.String("ban-policy", "", "what the gateway does by itself when a player's evidence reaches -ban-min-tier: off (nothing, the default: every ban is a reviewer's), review (propose a ban on the dashboard's Bans page for a reviewer to decide) or enforce (a temporary ban of -ban-duration that a reviewer confirms, extends or lifts). The gateway never bans without an end by itself, and statistical, behavioural and advisory evidence is never counted")
	banMinTier := flag.String("ban-min-tier", "corroborated", "the evidence tier the ban policy acts on: corroborated (strong evidence from two independent mechanisms), conclusive (corroborated, one of them a file on the list of known cheats) or strong (one strong observation; more wrong bans, not recommended)")
	banDuration := flag.Duration("ban-duration", bans.DefaultDuration, "how long a ban the gateway makes by itself lasts under -ban-policy=enforce; at most 720h")
	banMaxPerHour := flag.Int("ban-max-per-hour", 0, fmt.Sprintf("how many bans the gateway makes by itself for one studio in an hour under -ban-policy=enforce, and how many proposals it writes under review; past it a ban becomes a proposal for a reviewer and an alert is logged (0 = default %d)", bans.DefaultMaxPerHour))
	playerTickets := ticketModes{}
	flag.Var(playerTickets, "player-tickets", "studio=MODE (repeatable): what a client must present for its player id. required (the default for every studio): a player ticket from the studio, or the token of the device's earlier session; device: the ticket must also name the device key; optional: a client without a ticket gets a session that belongs to no account")
	autoBan := flag.Bool("auto-ban", false, "kept for older scripts: -auto-ban is -ban-policy=enforce when -ban-policy is not given, and -auto-ban=false is the default")
	reattestFlag := flag.Duration("reattest-every", 5*time.Minute, "how often a session with a TPM device key is asked to sign a fresh nonce with it (0 = never)")
	attestMaxAge := flag.Duration("attest-max-age", 15*time.Minute, "how long a session keeps a trust level above 1 after its device key last answered (0 = for the whole session); at least twice -reattest-every")
	scanChallenge := flag.Duration("scan-challenge-every", time.Minute, "how often a client that answers scan challenges is asked for one (0 = never); what comes of them is shown as scan coverage and never counts toward a ban")
	testNotice := flag.Duration("test-notice-after", 0, "development: send every session a notice of category test this long after its client connected (0 = never)")
	oracleCfg := oracleFlagSet(flag.CommandLine)
	ops := opsFlagSet(flag.CommandLine)
	trialCfg := trialFlagSet(flag.CommandLine)
	flag.Parse()
	serverKeys, err := loadTenantKeys(tenants, *tenantFile, os.Getenv(envTenantKeys))
	if err != nil {
		fmt.Fprintln(os.Stderr, "carthago-gateway:", err)
		os.Exit(2)
	}
	if serverKeys.empty() {
		serverKeys.keys["demo"] = []string{demoServerKey}
		if len(dashKeys) == 0 && *dashListen != "" && gateway.IsLoopbackListen(*dashListen) {
			dashKeys["demo"] = demoDashboardKey
		}
	}
	if err := serverKeys.check(*listen); err != nil {
		fmt.Fprintln(os.Stderr, "carthago-gateway:", err)
		os.Exit(2)
	}
	// A dashboard that serves HTTPS itself is as good as one behind a TLS proxy.
	*dashSecure = *dashSecure || dashAuthOpts.tls()
	if *storeKind != "postgres" && *storeKind != "memory" {
		fmt.Fprintf(os.Stderr, "carthago-gateway: -store %q: want postgres or memory\n", *storeKind)
		os.Exit(2)
	}
	dashAuthOpts.dataDir, dashAuthOpts.memory = *dataDir, *storeKind != "postgres"
	if err := checkExposure(*listen, *dashListen, serverKeys.primary(), dashKeys, *dashSecure); err != nil {
		fmt.Fprintln(os.Stderr, "carthago-gateway:", err)
		os.Exit(2)
	}
	if err := ops.check(); err != nil {
		fmt.Fprintln(os.Stderr, "carthago-gateway:", err)
		os.Exit(2)
	}
	if err := checkDevCert(*tlsDev, *listen); err != nil {
		fmt.Fprintln(os.Stderr, "carthago-gateway:", err)
		os.Exit(2)
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := newLogger(*ops.logFormat, level, os.Stderr)
	if w := serverKeys.commandLineWarning(*listen); w != "" {
		log.Warn(w, "tenants", strings.Join(serverKeys.onCommandLine, ",")) // #nosec G706 -- w is a static string and tenants are operator-supplied startup flags
	}
	if w := dbCfg.commandLineWarning(*listen); w != "" {
		log.Warn(w) // #nosec G706 -- static warning string
	}
	if w := valkeyCfg.commandLineWarning(*listen); w != "" {
		log.Warn(w) // #nosec G706 -- static warning string
	}
	for studio, mode := range playerTickets {
		if _, known := serverKeys.primary()[studio]; !known {
			log.Error("-player-tickets names a studio that has no server key", "studio", studio) // #nosec G706 -- operator-supplied startup flag
			os.Exit(2)
		}
		if mode == gateway.TicketsOptional {
			log.Warn("player tickets are optional for this studio: a client without one gets a session that belongs to no account, and nothing it reports is evidence about a player", "studio", studio) // #nosec G706 -- operator-supplied startup flag
		}
	}

	keys, err := gateway.LoadOrCreateKeys(*dataDir)
	if err != nil {
		log.Error("keys", "err", err)
		os.Exit(1)
	}
	tlsCfg, err := loadTLS(*tlsCert, *tlsKey, *tlsDev, *dataDir)
	if err != nil {
		log.Error("tls", "err", err)
		os.Exit(1)
	}
	if tlsCfg != nil {
		pin, err := gateway.SPKIPin(tlsCfg.Certificates[0])
		if err != nil {
			log.Error("tls pin", "err", err)
			os.Exit(1)
		}
		backups, err := splitPins(*tlsBackup)
		if err != nil {
			log.Error("tls-backup-pin", "err", err)
			os.Exit(1)
		}
		keys.TLSPins = append([]string{pin}, backups...)
	} else if !gateway.IsLoopbackListen(*listen) {
		log.Error("refusing plaintext on a non-loopback address; use -tls-cert/-tls-key or -tls-dev-cert", "addr", *listen)
		os.Exit(1)
	}
	pubPath := filepath.Join(*dataDir, "public-keys.json")
	if err := keys.WritePublic(pubPath); err != nil {
		log.Error("write public keys", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reg := metrics.New()
	var st evidenceStore = store.NewMemory()
	var pgStore *store.Postgres
	var runner *jobs.Runner
	if *storeKind == "postgres" {
		dsn, err := dbCfg.resolve(gateway.IsLoopbackListen(*listen))
		if err != nil {
			log.Error("database", "err", err)
			os.Exit(2)
		}
		pgStore, err = store.OpenPostgres(ctx, dsn, store.WithKeyDir(*dataDir))
		if err != nil {
			log.Error("postgres", "url", store.RedactDSN(dsn), "err", err)
			os.Exit(1)
		}
		st = pgStore
		webhookFn, err := newBanWebhookHandler(*banWebhookURL, *banWebhookTokenFile)
		if err != nil {
			_ = pgStore.Close()
			log.Error("ban webhook", "err", err)
			os.Exit(2)
		}
		var onRetention jobs.RetentionFunc
		if *ops.retentionDays > 0 {
			log.Info("retention: ended sessions and what was kept with them are removed once they are older than the period", "days", *ops.retentionDays)
			onRetention = newRetentionJobFunc(pgStore, reg, log, time.Now)
		}
		var onHygiene jobs.HygieneFunc
		if *ops.pruneEmptyAfter > 0 {
			onHygiene = newHygieneJobFunc(pgStore, reg, log, time.Now)
		}
		runner, err = jobs.New(pgStore, jobs.Config{
			Logger:           log,
			SoftStopTimeout:  min(*ops.shutdownTimeout/2, 10*time.Second),
			ShadowSweepEvery: shadowSweepEvery,
			RetentionDays:    *ops.retentionDays,
			RetentionEvery:   retentionEvery,
			RetentionBatch:   retentionBatch,
			HygieneAge:       *ops.pruneEmptyAfter,
			HygieneEvery:     retentionEvery,
			HygieneBatch:     retentionBatch,
			OnRetention:      onRetention,
			OnHygiene:        onHygiene,
			OnBanWebhook:     webhookFn,
		})
		if err != nil {
			_ = pgStore.Close()
			log.Error("river jobs", "err", err)
			os.Exit(1)
		}
	} else if *ops.retentionDays > 0 {
		log.Warn("-retention-days has no effect on the memory store")
	}

	vkClient, err := valkeyCfg.open(ctx, reg, log)
	if err != nil {
		if pgStore != nil {
			_ = pgStore.Close()
		}
		log.Error("valkey", "err", err)
		os.Exit(2)
	}
	if vkClient != nil {
		dashAuthOpts.loginLimits = vkClient
	}

	roots, err := loadEKRoots(*ekRootsDir)
	if err != nil {
		log.Error("ek roots", "err", err)
		os.Exit(1)
	}
	anchors, inters := roots.Counts()
	log.Info("EK roots loaded", "bundle", roots.Version, "anchors", anchors, "intermediates", inters, "extra_dir", *ekRootsDir)
	if w := extraRootsWarning(*ekRootsDir, *listen); w != "" {
		log.Warn(w, "dir", *ekRootsDir)
	}

	var oracleEnq oracle.CaseEnqueuer
	if runner != nil {
		oracleEnq = runner
	}
	orc, err := startOracle(ctx, oracleCfg, *dataDir, st, oracleEnq, log)
	if err != nil {
		log.Error("oracle", "err", err)
		os.Exit(1)
	}
	if runner != nil && orc.engine != nil {
		runner.SetOracle(orc.engine)
	}

	var gw *gateway.Gateway
	kick := kickFunc(func(id, reason string) { gw.Sessions().Kick(id, reason) })
	pcfg := pipeline.Config{QueueSize: *ops.analysisQueue, AutoKick: *autoKick, Notices: *clientNotices, NoticesOptIn: *clientNoticesStrict, MapPinsRequired: *mapPinsRequired, Observer: orc.observer}
	pcfg.Rules = analyzer.Defaults()
	pcfg.Rules.AllowRendererLibrary = *allowRendererLibrary
	if pcfg.Rules.Trial, err = trialRules(*trialCfg.trial, *trialCfg.promote); err != nil {
		log.Error("trial rules", "err", err)
		os.Exit(2)
	}
	for r := range pcfg.Rules.Trial {
		log.Info("rule on trial: its evidence is recorded flag-only and counts for nothing", "rule", r)
	}
	byovdMatcher := byovd.Default()
	if *byovdBlocklist != "" {
		byovdMatcher, err = byovd.LoadFile(*byovdBlocklist)
		if err != nil {
			log.Error("byovd-blocklist", "err", err)
			os.Exit(1)
		}
		log.Info("byovd blocklist loaded", "file", *byovdBlocklist, "hashes", byovdMatcher.HashCount(), "names", byovdMatcher.NameCount())
	}
	pcfg.Rules.BYOVD = byovdMatcher
	if *decoyMinInteractions > 0 {
		pcfg.Rules.DecoyMinInteractions = *decoyMinInteractions
	}
	if *decoyMinDistinct > 0 {
		pcfg.Rules.DecoyMinDistinctDecoys = *decoyMinDistinct
	}
	if *mapPins != "" {
		if pcfg.MapPins, err = loadMapPins(*mapPins); err != nil {
			log.Error("map-pins", "err", err)
			os.Exit(1)
		}
		log.Info("map pins loaded", "file", *mapPins, "maps", len(pcfg.MapPins), "required", *mapPinsRequired)
	}
	if *leakAlert {
		a := knowledge.DefaultAlert()
		pcfg.LeakAlert = &a
		log.Info("live information-leak rule on (opt-in)", "window_s", a.WindowSec, "window_z", a.Z, "min_excess", a.MinExcess, "windows", a.Windows, "tells_the_player", *clientNotices)
	}
	policy, err := banPolicyOf(*banPolicy, *banMinTier, *banDuration, *autoBan)
	if err != nil {
		log.Error("ban policy", "err", err)
		os.Exit(2)
	}
	policy.MaxPerHour = *banMaxPerHour
	banning := bans.New(st, log)
	if runner != nil {
		banning.SetJobEnqueuer(runner)
		runner.SetBans(banning)
	}
	if vkClient != nil {
		banning.SetHourlyCapCounter(vkClient.HourlyCaps(st))
		banning.SetStandingBanLookup(vkClient.StandingBans(st))
	}
	if err := banning.SetPolicy(policy); err != nil {
		log.Error("ban policy", "err", err)
		os.Exit(2)
	}
	detections := pipeline.New(pcfg, st, st, kick, log)
	// Strong evidence is put before the ban policy, and the policy decides: off by
	// default, so that nothing the gateway finds bans anybody until the operator says so.
	detections.SetBanner(banning)
	detections.SetKnownCheats(st)
	// A player in a studio's shadow pool is told nothing about what is found.
	detections.SetPool(banning)
	log.Info("ban policy", "mode", policy.Mode.String(), "min_tier", policy.MinTier.String(), "duration", policy.Duration.String(), "policy", policy.String())
	// The economy ledger's findings go before the same policy, and the ledger hears of
	// every ban so it can mark what the banned player passed on.
	ledger := economy.New(st, banning, log)
	banning.AddHook(ledger)
	// A ban on corroborated evidence, or one a reviewer made or confirmed on strong
	// evidence, labels the account's recent sessions for the Oracle's training data;
	// lifting it takes the labels away.
	banning.AddHook(learning.NewLabeler(st, log))
	// The gateway's own zero means its default; on the command line 0 switches them off.
	reattestEvery, attestAge, err := attestRenewal(*reattestFlag, *attestMaxAge)
	if err != nil {
		log.Error(err.Error())
		os.Exit(2)
	}
	challengeEvery := *scanChallenge
	if challengeEvery <= 0 {
		challengeEvery = -1
	}
	gwCfg := gateway.Config{
		Tenants: serverKeys.primary(), MoreServerKeys: serverKeys.more(), PlayerTickets: playerTickets, HeartbeatInterval: *hbInterval, HeartbeatTimeout: *hbTimeout, TokenTTL: *ttl, FetchEKCerts: *fetchEK, EKRoots: roots, RequireDMAProtection: *requireDMA, BYOVD: byovdMatcher,
		Detections: detections, Bans: banning, Appeals: banning, Pool: banning, Drivers: st, Economy: ledger, Reports: reportService(st, *ops.reportsPerHour), Maps: st, Review: review.New(st, review.Config{Key: keys.Review, LinkTTL: *reviewTTL}), ReviewURL: *reviewURL, MaxHandshakes: *maxHandshakes, MaxHandshakesPerIP: *maxHandshakesIP, TestNoticeAfter: *testNotice,
		ScanChallengeEvery: challengeEvery, SDKBuilds: st,
		ReattestEvery: reattestEvery, AttestMaxAge: attestAge, Metrics: reg,
	}
	if vkClient != nil {
		gwCfg.Tickets = vkClient
		gwCfg.HandshakeLimiter = vkClient.HandshakeLimiter(hotstate.HandshakeConfig{Max: *maxHandshakes, MaxPerIP: *maxHandshakesIP})
		gwCfg.KickDispatcher = vkClient
		gwCfg.ReadyChecks = append(gwCfg.ReadyChecks, gateway.ReadyCheck{Name: "valkey", Check: vkClient.Ping})
	}
	gw = gateway.New(gwCfg, keys, st, log)
	detections.SetNotifier(gw)
	banning.SetEnder(gw.Sessions())
	registerQueue(gw.Metrics(), "carthago_pipeline", "Heartbeats and gameplay batches for analysis", detections)
	gw.Metrics().GaugeFunc("carthago_pipeline_findings_queue_depth", "Heartbeats carrying findings waiting in the priority queue.", func() float64 { return float64(detections.FindingsQueued()) })
	gw.Metrics().GaugeFunc("carthago_pipeline_findings_queue_capacity", "The most heartbeats carrying findings that may wait in the priority queue.", func() float64 { return float64(detections.FindingsQueueSize()) })
	gw.Metrics().CounterFunc("carthago_pipeline_findings_dropped_total", "Heartbeats carrying findings dropped because the priority queue stayed full past its wait limit.", func() float64 { return float64(detections.FindingsDropped()) })
	gw.Metrics().CounterFunc("carthago_bans_capped_total", "Automatic bans that became proposals for a reviewer because the studio's hourly cap (-ban-max-per-hour) was reached.", func() float64 {
		n, _ := banning.Capped()
		return float64(n)
	})
	gw.Metrics().CounterFunc("carthago_ban_proposals_capped_total", "Ban proposals that were not written because the studio's hourly cap was reached; the evidence stays on record.", func() float64 {
		_, n := banning.Capped()
		return float64(n)
	})
	if orc.queue != nil {
		registerQueue(gw.Metrics(), "carthago_oracle", "Scoring events for the Oracle", orc.queue)
	}
	// The sessions that were live when the last process stopped get a deadline again
	// before the first client or game server is answered.
	grace := *ops.grace
	if grace == 0 {
		grace = *hbTimeout
	}
	recovered, err := gw.Sessions().Recover(ctx, grace)
	if err != nil {
		log.Error("recover sessions", "err", err)
		os.Exit(1)
	}
	if recovered > 0 {
		log.Info("sessions recovered after a restart: each is kicked for a heartbeat timeout unless it ends otherwise first; its client signs in again", "sessions", recovered, "deadline", grace.String())
	}
	if n, err := banning.Rearm(ctx); err != nil {
		log.Error("pending bans", "err", err)
		os.Exit(1)
	} else if n > 0 {
		log.Info("bans that were waiting to take effect when the gateway stopped are armed again", "bans", n)
	}
	closers := []func(){orc.close}
	if runner != nil {
		if err := runner.Start(ctx); err != nil {
			log.Error("start river jobs", "err", err)
			_ = pgStore.Close()
			os.Exit(1)
		}
		closers = append(closers, func() {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), *ops.shutdownTimeout)
			defer stopCancel()
			if err := runner.Stop(stopCtx); err != nil {
				log.Warn("shutdown: river jobs did not drain cleanly", "err", err)
			}
		})
	}
	if vkClient != nil {
		closers = append(closers, vkClient.Close)
	}
	closers = append(closers, func() { _ = st.Close() })
	srv := newGatewayServer(*listen, gw.Handler(), tlsCfg)
	proc := &process{log: log, timeout: *ops.shutdownTimeout, gw: gw, timers: banning.Stop, drain: detections.Close, closers: closers}
	if vkClient != nil {
		proc.background.Add(1)
		go func() {
			defer proc.background.Done()
			if err := vkClient.Subscribe(ctx, func(ev gateway.KickEvent) {
				gw.Sessions().ApplyRemoteKick(ev)
			}); err != nil && !errors.Is(err, context.Canceled) {
				log.Warn("valkey kick subscriber stopped", "err", err)
			}
		}()
	}
	if runner == nil {
		// In-memory store has no River: keep the in-process shadow-pool sweep loop.
		proc.background.Add(1)
		go func() {
			defer proc.background.Done()
			banning.Run(ctx, shadowSweepEvery)
		}()
	}
	proc.background.Add(1)
	go func() {
		defer proc.background.Done()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				gw.Sessions().Prune(10 * time.Minute)
			case <-ctx.Done():
				return
			}
		}
	}()
	proc.servers = append(proc.servers, srv)
	if *dashListen != "" {
		ds, err := serveDashboard(*dashListen, dashKeys, *dashSecure, dashboardHosts(*dashListen, *dashHosts), orc.info, banning, st, log)
		if err != nil {
			log.Error("dashboard", "err", err)
			os.Exit(1)
		}
		proc.servers = append(proc.servers, ds)
	}
	opsSrv, err := serveOps(*ops.listen, ops.opsToken(), gw, log)
	if err != nil {
		log.Error("operations listener", "err", err)
		os.Exit(1)
	}
	proc.servers = append(proc.servers, opsSrv)
	scheme := "ws"
	if tlsCfg != nil {
		scheme = "wss"
	}
	log.Info("Carthago Gateway listening", "addr", *listen, "scheme", scheme, "tls_spki_sha256", strings.Join(keys.TLSPins, ","), "store", *storeKind, "valkey", vkClient != nil, "public_keys", pubPath,
		"identity_kid", keys.IdentityKID, "token_kid", keys.TokenKID, "tenants", len(serverKeys.keys), "hb_interval", *hbInterval, "hb_timeout", *hbTimeout)
	// ListenAndServe returns as soon as a shutdown begins, not when it is done: main
	// waits for the signal here and for the whole of process.stop after it.
	listenErr := make(chan error, 1)
	go func() {
		if tlsCfg != nil {
			listenErr <- srv.ListenAndServeTLS("", "")
		} else {
			listenErr <- srv.ListenAndServe()
		}
	}()
	code := 0
	select {
	case err := <-listenErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("listen", "err", err)
			code = 1
		}
	case <-ctx.Done():
		log.Info("signal received: shutting down", "time_limit", ops.shutdownTimeout.String())
	}
	stop()
	proc.stop()
	if code != 0 {
		os.Exit(code)
	}
}

// checkDevCert refuses -tls-dev-cert on an address other hosts reach. The certificate is
// self-signed, lasts ten years and names localhost only: a client that pins its key is
// safe with it, anything that does not pin (a browser opening a review link, a script, a
// game server's HTTP client) has nothing to verify and can be given any other
// certificate by someone in the path. On a public address the gateway needs a
// certificate a CA issued.
func checkDevCert(dev bool, listen string) error {
	if dev && !gateway.IsLoopbackListen(listen) {
		return fmt.Errorf("refusing -tls-dev-cert on %s: the development certificate is self-signed and for loopback only; give the gateway a certificate with -tls-cert and -tls-key", listen)
	}
	return nil
}

// extraRootsWarning: certificates in -ek-roots-dir are trusted exactly like the bundled
// manufacturer roots, so whoever holds one of their keys can give an emulated TPM trust
// level 2 and 3. That is what a development swtpm CA is for, and not something to leave
// configured on a gateway that players reach.
func extraRootsWarning(dir, listen string) string {
	if dir == "" || gateway.IsLoopbackListen(listen) {
		return ""
	}
	return "extra EK roots are trusted like manufacturer roots on a non-loopback gateway: a TPM certified by any of them reaches trust level 2 and 3"
}

func loadEKRoots(dir string) (*ekroots.Bundle, error) {
	b, err := ekroots.Default()
	if err != nil || dir == "" {
		return b, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- a certificate file of the -ek-roots directory the operator named
		if err != nil {
			return nil, err
		}
		files[e.Name()] = data
	}
	return b.WithExtraRoots(files)
}

func loadTLS(certFile, keyFile string, dev bool, dataDir string) (*tls.Config, error) {
	switch {
	case certFile != "" || keyFile != "":
		if certFile == "" || keyFile == "" || dev {
			return nil, errors.New("use -tls-cert with -tls-key, or -tls-dev-cert alone")
		}
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		return gateway.TLSConfig(c), nil
	case dev:
		c, err := gateway.LoadOrCreateDevCert(dataDir)
		if err != nil {
			return nil, err
		}
		return gateway.TLSConfig(c), nil
	}
	return nil, nil
}

// loadMapPins reads `map_id sha256` lines; '#' starts a comment.
func loadMapPins(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the map pins file the operator names on the command line
	if err != nil {
		return nil, err
	}
	pins := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("%s line %d: want `map_id sha256`", path, i+1)
		}
		if b, err := hex.DecodeString(f[1]); err != nil || len(b) != 32 {
			return nil, fmt.Errorf("%s line %d: %q is not a SHA-256 in hex", path, i+1, f[1])
		}
		if old, dup := pins[f[0]]; dup && !strings.EqualFold(old, f[1]) {
			return nil, fmt.Errorf("%s line %d: %s is pinned twice with different hashes", path, i+1, f[0])
		}
		pins[f[0]] = strings.ToLower(f[1])
	}
	return pins, nil
}

func splitPins(s string) ([]string, error) {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if b, err := hex.DecodeString(p); err != nil || len(b) != 32 {
			return nil, fmt.Errorf("pin %q: want 64 hex characters (SHA-256 of the SPKI)", p)
		}
		out = append(out, strings.ToLower(p))
	}
	return out, nil
}

const (
	demoServerKey    = "demo-server-key"
	demoDashboardKey = "demo-dashboard-key"
	// minExposedKeyLen is the shortest key accepted on a listener that is not loopback.
	minExposedKeyLen = 16
)

// checkExposure refuses configurations that are only acceptable on a developer machine:
// the built-in demo keys or short keys on a listener reachable from other hosts, a
// dashboard served in plaintext to other hosts or given a shared login key there, and
// tenants sharing a server key (the key is what selects the tenant). dashSecure means the
// dashboard is reached over TLS: its own, or a proxy's in front of it.
func checkExposure(listen, dashListen string, tenants, dashKeys map[string]string, dashSecure bool) error {
	byKey := map[string]string{}
	for tenant, key := range tenants {
		if other, dup := byKey[key]; dup {
			return fmt.Errorf("tenants %q and %q share a server key; each tenant needs its own", other, tenant)
		}
		byKey[key] = tenant
	}
	if !gateway.IsLoopbackListen(listen) {
		for tenant, key := range tenants {
			if key == demoServerKey || len(key) < minExposedKeyLen {
				return fmt.Errorf("refusing to listen on %s with the demo or a short server key for tenant %q; set -tenant %s=<at least %d random characters>", listen, tenant, tenant, minExposedKeyLen)
			}
		}
	}
	if dashListen != "" && !gateway.IsLoopbackListen(dashListen) {
		if !dashSecure {
			return fmt.Errorf("refusing to serve the dashboard on %s in plain HTTP: give it -dashboard-tls-cert and -dashboard-tls-key, or put it behind a TLS-terminating proxy and say so with -dashboard-secure-cookie", dashListen)
		}
		for tenant := range dashKeys {
			return fmt.Errorf("refusing to serve the dashboard on %s with a shared login key for tenant %q: -dashboard-key is the demo login and works on loopback only; remove it and create an admin with: carthago-gateway dashboard-user add-admin -tenant %s -name <name>", dashListen, tenant, tenant)
		}
	}
	return nil
}

// dashboardHosts returns the Host names the dashboard answers to: the loopback names for a
// loopback listener plus any configured ones. An empty result (a non-loopback listener
// without -dashboard-host) is refused when the dashboard is configured.
func dashboardHosts(dashListen, extra string) []string {
	var hosts []string
	if gateway.IsLoopbackListen(dashListen) {
		hosts = append(hosts, "localhost", "127.0.0.1", "::1")
	}
	for _, h := range strings.FieldsFunc(extra, func(r rune) bool { return r == ',' || r == ' ' }) {
		hosts = append(hosts, h)
	}
	return hosts
}

type kickFunc func(id, reason string)

func (f kickFunc) Kick(id, reason string) { f(id, reason) }

// serveDashboard runs the Carthago Watchdog dashboard on its own listener, so it can stay on
// loopback (or behind a VPN or proxy) while the client gateway faces the internet.
// shadowSweepEvery is how often the gateway looks for bans of the shadow pool that came
// due without a timer of this process: after a restart, or changed from the command line.
const shadowSweepEvery = 15 * time.Second

// banPolicyOf reads the ban policy from the flags. mode empty: the older -auto-ban
// decides between enforce and off.
func banPolicyOf(mode, minTier string, duration time.Duration, autoBan bool) (bans.Policy, error) {
	p := bans.DefaultPolicy()
	if mode == "" && autoBan {
		mode = "enforce"
	}
	if mode != "" {
		m, ok := bans.ParseMode(mode)
		if !ok {
			return p, fmt.Errorf("-ban-policy %q: want off, review or enforce", mode)
		}
		p.Mode = m
	}
	t, ok := analyzer.ParseTier(minTier)
	if !ok {
		return p, fmt.Errorf("-ban-min-tier %q: want strong, corroborated or conclusive", minTier)
	}
	p.MinTier, p.Duration = t, duration
	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, nil
}

// It returns the server, for the process to shut down in order with the others.
func serveDashboard(addr string, keys map[string]string, secure bool, hosts []string, orc *dashboard.OracleInfo, banning *bans.Service, st evidenceStore, log *slog.Logger) (*http.Server, error) {
	if len(keys) == 0 {
		log.Info("dashboard has no shared demo key: people sign in with accounts; the first admin of a studio is created with: carthago-gateway dashboard-user add-admin")
	}
	d, err := dashboard.New(dashboard.Config{Keys: keys, SecureCookie: secure, AllowedHosts: hosts, Oracle: orc, Bans: banning}, st, log)
	if err != nil {
		return nil, err
	}
	if err := dashAuth.configure(d, addr); err != nil {
		return nil, err
	}
	dashTLS, err := dashAuth.tlsConfig()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	ds := &http.Server{Addr: addr, Handler: d.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, TLSConfig: dashTLS}
	go func() {
		var err error
		if dashTLS != nil {
			log.Info("Carthago Watchdog dashboard listening", "addr", "https://"+addr, "demo_keys", len(keys))
			err = ds.ServeTLS(ln, "", "")
		} else {
			log.Info("Carthago Watchdog dashboard listening", "addr", "http://"+addr, "demo_keys", len(keys))
			err = ds.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("dashboard listen", "err", err)
		}
	}()
	return ds, nil
}

// attestRenewal checks -reattest-every and -attest-max-age and turns them into the
// gateway's settings, where zero means the default and a negative value means off.
func attestRenewal(every, maxAge time.Duration) (time.Duration, time.Duration, error) {
	switch {
	case every < 0 || maxAge < 0:
		return 0, 0, errors.New("-reattest-every and -attest-max-age cannot be negative")
	case maxAge > 0 && every == 0:
		return 0, 0, errors.New("-attest-max-age needs -reattest-every: without requests every attested session would expire")
	case maxAge > 0 && maxAge < 2*every:
		return 0, 0, errors.New("-attest-max-age must be at least twice -reattest-every, so that one slow answer does not lower a session")
	}
	if every == 0 {
		every = -1
	}
	if maxAge == 0 {
		maxAge = -1
	}
	return every, maxAge, nil
}
