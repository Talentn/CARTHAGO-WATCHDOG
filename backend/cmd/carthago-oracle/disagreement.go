package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"

	"carthago/backend/internal/oracle/tune"
	"carthago/backend/internal/store"
)

func init() {
	commands["disagreement"] = command{runDisagreement, "report how often reviewers disagreed with the Oracle score band and opinions"}
}

func runDisagreement(args []string) error {
	fs := flag.NewFlagSet("disagreement", flag.ExitOnError)
	dbURL := fs.String("database-url", "", "PostgreSQL connection URL (prefer CARTHAGO_DATABASE_URL or -database-url-file)")
	dbURLFile := fs.String("database-url-file", "", "file containing the PostgreSQL connection URL (mode 0600)")
	tenant := fs.String("tenant", "demo", "tenant id")
	asJSON := fs.Bool("json", false, "write the report as JSON")
	fs.Parse(args) // #nosec G104 -- this flag set exits the process on a parse error (flag.ExitOnError)
	dsn, _, err := store.ResolveDatabaseURL(*dbURL, *dbURLFile)
	if err != nil {
		return err
	}
	if dsn == "" {
		return errors.New("PostgreSQL connection URL required (-database-url, -database-url-file, or CARTHAGO_DATABASE_URL)")
	}
	ctx := context.Background()
	st, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	rep, err := tune.Disagreement(ctx, st, *tenant)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	rep.Write(os.Stdout)
	return nil
}
