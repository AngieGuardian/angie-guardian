// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise capture through the real CLI and daemon. CI supplies the binaries
// from the build job, and local runs can build them in an isolated directory.
func TestDiagnosticsDaemon(t *testing.T) {
	if os.Getenv("GUARDIANCTL_SKIP_DIAGNOSTICS_SMOKE") == "1" {
		t.Skip("the build job tests the shipped binaries")
	}
	dir := t.TempDir()
	daemon := diagnosticsTestBinary(t, "GUARDIANCTL_TEST_DAEMON", filepath.Join(dir, "guardiand"), "../guardiand")
	ctl := diagnosticsTestBinary(t, "GUARDIANCTL_TEST_CLI", filepath.Join(dir, "guardianctl"), ".")
	runtimeDir := t.TempDir()
	var listeners [2]net.Listener
	for i := range listeners {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = ln
		t.Cleanup(func() { _ = ln.Close() })
	}
	listenAddr, adminAddr := listeners[0].Addr().String(), listeners[1].Addr().String()
	config := filepath.Join(runtimeDir, "guardian.yaml")
	tokenFile := filepath.Join(runtimeDir, "admin.token")
	raw := fmt.Sprintf("listen: %s\nstore: {backend: memory}\nsigning_key_file: %s\nadmin:\n  listen: %s\n  token_file: %s\n  diagnostics_enabled: true\n", listenAddr, filepath.Join(runtimeDir, "key"), adminAddr, tokenFile)
	if err := os.WriteFile(config, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(runtimeDir, "daemon.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	proc := exec.Command(daemon, "-config", config)
	proc.Dir = runtimeDir
	proc.Stdout = log
	proc.Stderr = log
	// Do not inherit an operator's bearer token into the throwaway instance.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "ADMIN_TOKEN=") {
			proc.Env = append(proc.Env, entry)
		}
	}
	for _, ln := range listeners {
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	t.Cleanup(func() {
		proc.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			proc.Process.Kill()
			<-done
		}
	})
	probe := &http.Client{Timeout: 100 * time.Millisecond}
	ready := false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		resp, err := probe.Get("http://" + adminAddr + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		data, _ := os.ReadFile(logPath)
		t.Fatalf("daemon not ready: %s", data)
	}

	dst := filepath.Join(runtimeDir, "profiles.tar")
	cmd := exec.CommandContext(t.Context(), ctl, "--config", config, "diagnostics", "capture", "--out", dst, "--json")
	cmd.Env = proc.Env
	output, err := cmd.CombinedOutput()
	token, tokenErr := os.ReadFile(tokenFile)
	if tokenErr != nil || len(bytes.TrimSpace(token)) == 0 {
		t.Fatalf("read generated admin token: %v", tokenErr)
	}
	if bytes.Contains(output, bytes.TrimSpace(token)) {
		t.Fatal("credential exposed")
	}
	if err != nil {
		t.Fatalf("capture: %v\n%s", err, output)
	}
	var saved struct {
		Path  string `json:"path"`
		Bytes int64  `json:"bytes"`
	}
	if err := json.Unmarshal(output, &saved); err != nil || saved.Path != dst {
		t.Fatalf("metadata %s: %v", output, err)
	}
	f, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode().Perm() != 0600 || saved.Bytes != info.Size() {
		t.Fatalf("saved archive %v: %v", info, err)
	}
	tr := tar.NewReader(f)
	for _, name := range []string{"goroutineleak.pprof", "goroutine.pprof"} {
		h, err := tr.Next()
		if err != nil || h.Name != name {
			t.Fatalf("entry %v: %v", h, err)
		}
		if n, err := io.Copy(io.Discard, tr); err != nil || n == 0 {
			t.Fatalf("profile %s has %d bytes: %v", name, n, err)
		}
	}
}

func diagnosticsTestBinary(t *testing.T, override, output, pkg string) string {
	t.Helper()
	if path := os.Getenv(override); path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			t.Fatal(err)
		}
		return abs
	}
	if log, err := exec.CommandContext(t.Context(), "go", "build", "-o", output, pkg).CombinedOutput(); err != nil {
		t.Fatalf("build %s: %s %v", pkg, log, err)
	}
	return output
}
