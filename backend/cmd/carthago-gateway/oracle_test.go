package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"carthago/backend/internal/oracle"
	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/oracle/runtime"
)

// Even when a local language model and llama-server binary are installed on disk, the
// default analyst (and "auto" / "") is the deterministic rule stub. The local model is
// opt-in (-oracle-analyst local).
func TestOracleDefaultAnalystIsStubEvenWhenLocalModelIsInstalled(t *testing.T) {
	rtDir := t.TempDir()
	modelsDir := filepath.Join(rtDir, "models")
	if err := os.MkdirAll(modelsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	modelBytes := []byte("fake gguf model bytes for provider selection test")
	modelFile := "test.gguf"
	if err := os.WriteFile(filepath.Join(modelsDir, modelFile), modelBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(modelBytes)
	// Fake llama-server binary so runtime.New sees the runtime as installed.
	if err := os.WriteFile(filepath.Join(rtDir, "llama-server"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	b := &oracle.Bundle{}
	b.Manifest.Analyst.LocalModel = oracle.LocalModelRef{
		ID:            "test-local",
		File:          modelFile,
		SHA256:        hex.EncodeToString(sum[:]),
		ContextTokens: 2048,
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Setenv("CARTHAGO_ORACLE_ANALYST", "")
	pick := func(args ...string) (analyst.Provider, string) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		f := oracleFlagSet(fs)
		if err := fs.Parse(append([]string{"-oracle-runtime-dir", rtDir}, args...)); err != nil {
			t.Fatal(err)
		}
		p, closeFn, why := oracleProvider(f, b, log)
		if closeFn != nil {
			defer closeFn()
		}
		return p, why
	}

	for name, args := range map[string][]string{
		"default": nil,
		"stub":    {"-oracle-analyst", "stub"},
		"auto":    {"-oracle-analyst", "auto"},
		"empty":   {"-oracle-analyst", ""},
	} {
		p, why := pick(args...)
		if p == nil || p.Name() != "stub" {
			t.Errorf("%s: got provider %v (why=%q), want stub", name, p, why)
		}
	}

	p, why := pick("-oracle-analyst", "local")
	if p == nil || p.Name() != "local" {
		t.Fatalf("local opt-in: got provider %v (why=%q), want local", p, why)
	}
	if _, ok := p.(*runtime.Runtime); !ok {
		t.Fatalf("local opt-in: got %T, want *runtime.Runtime", p)
	}

	if p, _ := pick("-oracle-analyst", "off"); p != nil {
		t.Errorf("off: got provider %v, want nil", p)
	}
}
