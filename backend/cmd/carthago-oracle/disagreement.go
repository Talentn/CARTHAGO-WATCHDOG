package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"

	"carthago/backend/internal/oracle/tune"
	"carthago/backend/internal/store"
)

func init() {
	commands["disagreement"] = command{runDisagreement, "report how often reviewers disagreed with the Oracle score band and opinions"}
}

func runDisagreement(args []string) error {
	fs := flag.NewFlagSet("disagreement", flag.ExitOnError)
	data := fs.String("data", "", "gateway data directory (holds gateway.db)")
	tenant := fs.String("tenant", "demo", "tenant id")
	asJSON := fs.Bool("json", false, "write the report as JSON")
	fs.Parse(args) // #nosec G104 -- this flag set exits the process on a parse error (flag.ExitOnError)
	if *data == "" {
		return errors.New("-data is required")
	}
	st, err := store.OpenSQLite(filepath.Join(*data, "gateway.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	rep, err := tune.Disagreement(context.Background(), st, *tenant)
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
