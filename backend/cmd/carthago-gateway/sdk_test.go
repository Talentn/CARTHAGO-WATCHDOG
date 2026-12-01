package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"carthago/backend/internal/sdkref"
	"carthago/backend/internal/store/pgtest"
)

func TestSDKCommand(t *testing.T) {
	dsn := pgtest.Schema(t)
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	code := make([]byte, 0x3000)
	for i := range code {
		code[i] = byte(i * 5)
	}
	file := filepath.Join(dir, "carthago.dll")
	if err := os.WriteFile(file, sdkref.TestImage(code, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	notSDK := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notSDK, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		var out, errs bytes.Buffer
		return sdkCommand(append(args, "-data", data, "-database-url", dsn), &out, &errs), out.String(), errs.String()
	}
	if code, out, _ := run("list", "-tenant", "t1"); code != 0 || !strings.Contains(out, "no build is registered") {
		t.Fatalf("list before anything: %d %q", code, out)
	}
	for name, args := range map[string][]string{
		"no tenant":   {"add", "-file", file, "-name", "1.0"},
		"no file":     {"add", "-tenant", "t1", "-name", "1.0"},
		"no name":     {"add", "-tenant", "t1", "-file", file},
		"not a DLL":   {"add", "-tenant", "t1", "-file", notSDK, "-name", "1.0"},
		"both":        {"remove", "-tenant", "t1", "-file", file, "-id", strings.Repeat("a", 64)},
		"bad id":      {"remove", "-tenant", "t1", "-id", "xyz"},
		"which build": {"remove", "-tenant", "t1"},
	} {
		if code, _, errs := run(args...); code != 1 || errs == "" {
			t.Errorf("%s: exit %d, %q", name, code, errs)
		}
	}
	if code, _, _ := run("frobnicate", "-tenant", "t1"); code != 2 {
		t.Errorf("unknown subcommand: exit %d", code)
	}
	code1, out, errs := run("add", "-tenant", "t1", "-file", file, "-name", "1.0")
	if code1 != 0 || !strings.Contains(out, `registered "1.0"`) {
		t.Fatalf("add: %d %q %q", code1, out, errs)
	}
	if code, out, _ := run("add", "-tenant", "t1", "-file", file, "-name", "again"); code != 0 || !strings.Contains(out, `already registered as "1.0"`) {
		t.Fatalf("add twice: %d %q", code, out)
	}
	_, out, _ = run("list", "-tenant", "t1")
	if !strings.Contains(out, "1.0") || len(strings.Fields(out)[0]) != 64 {
		t.Fatalf("list: %q", out)
	}
	id := strings.Fields(out)[0]
	if _, out, _ := run("list", "-tenant", "t2"); !strings.Contains(out, "no build is registered") {
		t.Fatalf("another tenant lists: %q", out)
	}
	if code, _, _ := run("remove", "-tenant", "t2", "-id", id); code != 1 {
		t.Fatalf("another tenant removes: exit %d", code)
	}
	if code, out, _ := run("remove", "-tenant", "t1", "-id", id); code != 0 || !strings.Contains(out, "removed") {
		t.Fatalf("remove: %d %q", code, out)
	}
	if _, out, _ := run("list", "-tenant", "t1"); !strings.Contains(out, "no build is registered") {
		t.Fatalf("list after removal: %q", out)
	}
}
