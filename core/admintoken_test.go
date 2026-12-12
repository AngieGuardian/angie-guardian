// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestAdminTokenPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "admin.token")

	tok1, err := LoadOrCreateAdminToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok1) < 32 {
		t.Fatalf("generated token too short: %q", tok1)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %v (%v), want 0600", fi.Mode().Perm(), err)
	}

	// Loading again must return the same token, never regenerate: a rotating
	// token would silently log the operator's dashboard/scripts out.
	tok2, err := LoadOrCreateAdminToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if tok1 != tok2 {
		t.Fatalf("token regenerated on reload: %q vs %q", tok1, tok2)
	}
}

func TestAdminTokenConcurrentFirstStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.token")
	const workers = 128
	start := make(chan struct{})
	tokens := make(chan string, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			token, err := LoadOrCreateAdminToken(path)
			tokens <- token
			errs <- err
		})
	}
	close(start)
	wg.Wait()
	close(tokens)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := ""
	for token := range tokens {
		if want == "" {
			want = token
		}
		if token != want {
			t.Fatalf("concurrent creators observed different tokens: %q and %q", want, token)
		}
	}
}

func TestAdminTokenRespectsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.token")
	if err := os.WriteFile(path, []byte("  operator-chosen-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := LoadOrCreateAdminToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "operator-chosen-token" {
		t.Fatalf("token = %q, want trimmed file content", tok)
	}
}

func TestAdminTokenEmptyFileRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.token")
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateAdminToken(path); err == nil {
		t.Fatal("empty token file should be an error, not an empty bearer token")
	}
}

func TestAdminTokenDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.token")
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if token, err := LoadOrCreateAdminToken(path); err == nil || token != "" {
		t.Fatal("expected an error and no token")
	}
	if target, err := os.Readlink(path); err != nil || target != "missing" {
		t.Fatalf("symlink changed: %q, %v", target, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files: %v, %v", entries, err)
	}
}
