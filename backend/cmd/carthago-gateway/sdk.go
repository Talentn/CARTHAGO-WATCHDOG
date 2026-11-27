package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"carthago/backend/internal/sdkref"
	"carthago/backend/internal/store"
)

const sdkUsage = `usage:
  carthago-gateway sdk list -tenant ID [-data DIR]
  carthago-gateway sdk add -tenant ID -file PATH -name NAME [-data DIR]
  carthago-gateway sdk remove -tenant ID (-file PATH | -id HEX) [-data DIR]

The SDK builds a studio ships, registered from the SDK's file (the game's carthago DLL, or
the game program when the SDK is linked into it). With a build registered the gateway
asks clients that run it for keyed digests of random ranges of the SDK's own code and
compares the answers with the file. Works on the gateway's database directly, running or
not; a build applies to sessions that start after it was added.

What this is worth: it makes leaving the SDK's code changed, or the scan worker switched
off, something that has to be hidden from the gateway too. A cheat with the privilege of
the game can still answer from an untouched copy. A wrong, late or missing answer is
shown on the session's page as lower scan coverage and never counts toward a ban.
`

// sdkCommand runs "carthago-gateway sdk ...".
func sdkCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, sdkUsage)
		return 2
	}
	cmd := args[0]
	fs := flag.NewFlagSet("sdk "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data", "gateway-data", "the gateway's data directory")
	tenant := fs.String("tenant", "", "tenant id of the studio")
	file := fs.String("file", "", "the SDK's file")
	id := fs.String("id", "", "remove: the build id, 64 hex digits")
	name := fs.String("name", "", "add: what the build is called, such as its version")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "carthago-gateway sdk:", err)
		return 1
	}
	if (cmd != "list" && cmd != "add" && cmd != "remove") || fs.NArg() > 0 {
		fmt.Fprint(stderr, sdkUsage)
		return 2
	}
	if *tenant == "" {
		return fail(errors.New("-tenant is required"))
	}
	var ref *sdkref.Ref
	codeID := ""
	switch {
	case cmd == "list":
	case *file != "" && *id != "":
		return fail(errors.New("give -file or -id, not both"))
	case *file != "":
		info, err := os.Stat(*file) // #nosec G703 -- the SDK file the operator names on the command line
		if err != nil {
			return fail(err)
		}
		if info.Size() > sdkref.MaxFile {
			return fail(fmt.Errorf("%s is larger than %d MB: not an SDK file", *file, sdkref.MaxFile>>20))
		}
		b, err := os.ReadFile(*file) // #nosec G703 -- the SDK file the operator names on the command line
		if err != nil {
			return fail(err)
		}
		if ref, err = sdkref.Parse(b); err != nil {
			return fail(fmt.Errorf("%s: %w", *file, err))
		}
		codeID = hex.EncodeToString(ref.CodeID[:])
	case cmd == "add":
		return fail(errors.New("add needs -file: the SDK's file"))
	case *id != "":
		h, ok := store.CleanSHA256(*id)
		if !ok {
			return fail(errors.New("-id is 64 hex digits"))
		}
		codeID = h
	default:
		return fail(errors.New("which build: give -file or -id"))
	}
	if cmd == "add" && strings.TrimSpace(*name) == "" {
		return fail(errors.New("add needs -name: what the build is called"))
	}
	dbPath := filepath.Join(*dataDir, "gateway.db")
	if _, err := os.Stat(dbPath); err != nil && cmd != "add" { // #nosec G703 -- the data directory the operator names on the command line
		if cmd == "list" {
			fmt.Fprintln(stdout, "no gateway database yet: no build is registered")
			return 0
		}
		return fail(fmt.Errorf("no gateway database at %s: give -data the data directory the gateway runs with", dbPath))
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil { // #nosec G703 -- the data directory the operator names on the command line
		return fail(err)
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return fail(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now()
	audit := func(action, name string) error {
		return st.AppendAudit(ctx, &store.AuditEntry{TenantID: *tenant, At: now, Actor: "command line", Action: action, Target: "SDK build " + name, Detail: "build id " + codeID})
	}
	switch cmd {
	case "add":
		b := store.SDKBuild{TenantID: *tenant, CodeID: codeID, Name: strings.TrimSpace(*name), AddedBy: "command line", AddedAt: now, Code: ref.Encode()}
		err := st.PutSDKBuild(ctx, &b)
		switch {
		case errors.Is(err, store.ErrDuplicate):
			have, err := st.SDKBuild(ctx, *tenant, codeID)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "already registered as %q: %s\n", have.Name, codeID)
			return 0
		case errors.Is(err, store.ErrLimit):
			return fail(fmt.Errorf("%d builds are registered, which is the most a studio keeps: remove one that is no longer shipped", store.MaxSDKBuilds))
		case err != nil:
			return fail(err)
		}
		if err := audit("sdk.add", b.Name); err != nil {
			return fail(err)
		}
		code := 0
		for _, s := range ref.Sections {
			code += len(s.Data)
		}
		fmt.Fprintf(stdout, "registered %q: %s (%d bytes of code in %d %s)\n", b.Name, codeID, code, len(ref.Sections), plural(len(ref.Sections), "section", "sections"))
		return 0
	case "list":
		list, err := st.ListSDKBuilds(ctx, *tenant)
		if err != nil {
			return fail(err)
		}
		for _, b := range list {
			fmt.Fprintf(stdout, "%s  %s  added %s by %s\n", b.CodeID, b.Name, b.AddedAt.Local().Format("2006-01-02 15:04"), b.AddedBy)
		}
		if len(list) == 0 {
			fmt.Fprintln(stdout, "no build is registered: clients are asked for passes of their scan jobs only")
		}
		return 0
	}
	have, err := st.SDKBuild(ctx, *tenant, codeID)
	if errors.Is(err, store.ErrNotFound) {
		return fail(fmt.Errorf("no registered build %s", codeID))
	}
	if err != nil {
		return fail(err)
	}
	if err := st.RemoveSDKBuild(ctx, *tenant, codeID); err != nil {
		return fail(err)
	}
	if err := audit("sdk.remove", have.Name); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "removed %q: %s\n", have.Name, codeID)
	return 0
}
