package main

import (
	"bytes"
	"strings"
	"testing"

	"carthago/backend/internal/gateway"
)

func TestKeysCLICommands(t *testing.T) {
	dir := t.TempDir()
	if _, err := gateway.LoadOrCreateKeys(dir); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := keysCommand([]string{"status", "-data", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("keys status failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "token    active:") || !strings.Contains(out.String(), "identity active:") {
		t.Fatalf("unexpected status output: %s", out.String())
	}

	// Token rotation: stage -> promote -> retire.
	for _, phase := range []string{"stage", "promote", "retire"} {
		out.Reset()
		errBuf.Reset()
		if code := keysCommand([]string{"rotate-token", "-data", dir, "-phase", phase}, &out, &errBuf); code != 0 {
			t.Fatalf("rotate-token %s failed (%d): %s", phase, code, errBuf.String())
		}
	}

	// Identity rotation: stage -> status shows pin pair -> promote -> retire.
	out.Reset()
	errBuf.Reset()
	if code := keysCommand([]string{"rotate-identity", "-data", dir, "-phase", "stage"}, &out, &errBuf); code != 0 {
		t.Fatalf("rotate-identity stage failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Client pin pair") {
		t.Fatalf("expected client pin pair in stage output: %s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := keysCommand([]string{"status", "-data", dir}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "identity client pin pair:") {
		t.Fatalf("status during identity stage: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	for _, phase := range []string{"promote", "retire"} {
		out.Reset()
		errBuf.Reset()
		if code := keysCommand([]string{"rotate-identity", "-data", dir, "-phase", phase}, &out, &errBuf); code != 0 {
			t.Fatalf("rotate-identity %s failed (%d): %s", phase, code, errBuf.String())
		}
	}

	// -phase force requires -yes.
	out.Reset()
	errBuf.Reset()
	if code := keysCommand([]string{"rotate-token", "-data", dir, "-phase", "force"}, &out, &errBuf); code != 2 {
		t.Fatalf("force without -yes returned %d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := keysCommand([]string{"rotate-token", "-data", dir, "-phase", "force", "-yes"}, &out, &errBuf); code != 0 {
		t.Fatalf("force with -yes failed (%d): %s", code, errBuf.String())
	}
}
