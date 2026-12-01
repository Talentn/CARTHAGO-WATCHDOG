package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"carthago/backend/internal/store"
)

const playerUsage = `usage:
  carthago-gateway player export -data DIR -tenant ID -player HASH [-out FILE]
      Write everything stored for one player in one studio as JSON (stdout if -out is
      omitted; when -out is given the file is created mode 0600).

  carthago-gateway player erase -data DIR -tenant ID -player HASH [-dry-run] [-yes] [-include-active]
      Erase one player's data for one studio in one atomic transaction. Pass -dry-run to
      preview counts without deleting, or -yes to perform the erasure.
      Preserved on purpose: bans, ban_appeals, session_label_audit (carries no player
      hash), and dashboard_audit (hash-chained and sealed; never rewritten).
`

func playerCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, playerUsage)
		return 2
	}
	switch args[0] {
	case "export":
		return playerExportCommand(args[1:], stdout, stderr)
	case "erase":
		return playerEraseCommand(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "carthago-gateway player: unknown subcommand %q\n%s", args[0], playerUsage)
		return 2
	}
}

func openDataSQLite(dataDir string) (*store.SQLite, error) {
	dbPath := filepath.Join(dataDir, "gateway.db")
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("no gateway database at %s: give -data the data directory the gateway runs with", dbPath)
	}
	return store.OpenSQLite(dbPath)
}

func playerExportCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("player export", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	tenant := fl.String("tenant", "", "studio id")
	player := fl.String("player", "", "player_id_hash to export")
	outPath := fl.String("out", "", "write JSON to this new file (mode 0600) instead of stdout")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *tenant == "" || *player == "" || fl.NArg() > 0 {
		fmt.Fprint(stderr, playerUsage)
		return 2
	}
	st, err := openDataSQLite(*dataDir)
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway player export:", err)
		return 1
	}
	defer st.Close()

	exp, err := st.ExportPlayer(context.Background(), *tenant, *player)
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway player export:", err)
		return 1
	}
	raw, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway player export:", err)
		return 1
	}
	raw = append(raw, '\n')
	if *outPath == "" {
		_, _ = stdout.Write(raw)
		return 0
	}
	f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-supplied output path for player export
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway player export:", err)
		return 1
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		fmt.Fprintln(stderr, "carthago-gateway player export:", err)
		return 1
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		fmt.Fprintln(stderr, "carthago-gateway player export:", err)
		return 1
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(stderr, "carthago-gateway player export:", err)
		return 1
	}
	fmt.Fprintf(stdout, "exported player %s (tenant %s) to %s (%d bytes)\n", *player, *tenant, *outPath, len(raw))
	return 0
}

func playerEraseCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("player erase", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dataDir := fl.String("data", "gateway-data", "the gateway's data directory")
	tenant := fl.String("tenant", "", "studio id")
	player := fl.String("player", "", "player_id_hash to erase")
	dry := fl.Bool("dry-run", false, "count what would be erased or preserved without modifying the database")
	yes := fl.Bool("yes", false, "confirm permanent erasure (required unless -dry-run is set)")
	includeActive := fl.Bool("include-active", false, "also erase if the player currently has active session rows")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *tenant == "" || *player == "" || fl.NArg() > 0 {
		fmt.Fprint(stderr, playerUsage)
		return 2
	}
	if !*dry && !*yes {
		fmt.Fprintln(stderr, "carthago-gateway player erase: refusing without -yes (pass -dry-run to preview first)")
		return 2
	}
	st, err := openDataSQLite(*dataDir)
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway player erase:", err)
		return 1
	}
	defer st.Close()

	rep, err := st.ErasePlayer(context.Background(), *tenant, *player, store.EraseOptions{
		DryRun:        *dry,
		IncludeActive: *includeActive,
	})
	if err != nil {
		fmt.Fprintln(stderr, "carthago-gateway player erase:", err)
		return 1
	}
	verb := "erased"
	if *dry {
		verb = "would erase"
	}
	erasedList := "none"
	if t := rep.ErasedTables(); len(t) > 0 {
		erasedList = strings.Join(t, " ")
	}
	preservedList := "none"
	if t := rep.PreservedTables(); len(t) > 0 {
		preservedList = strings.Join(t, " ")
	}
	fmt.Fprintf(stdout, "%s %d rows for player %s (tenant %s): %s\n", verb, rep.TotalErased(), *player, *tenant, erasedList)
	if len(rep.Scrubbed) > 0 {
		var parts []string
		for k, v := range rep.Scrubbed {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		fmt.Fprintf(stdout, "scrubbed cross-player references: %s\n", strings.Join(parts, " "))
	}
	fmt.Fprintf(stdout, "preserved on purpose (bans, appeals, sealed audit log): %s\n", preservedList)
	return 0
}
