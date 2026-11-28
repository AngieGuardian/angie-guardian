// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package httptransport

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/melroy89/angie-guardian/core/pow"
	"github.com/melroy89/angie-guardian/web"
)

func TestDefaultChallengePageMatchesPreviousOutput(t *testing.T) {
	renderer := web.DefaultChallengePage()
	payload := []byte(`{"challenge_id":"parity-id"}`)
	for _, tc := range []struct {
		noScript bool
		hash     string
	}{
		{false, "889d414b6373902fa57be25382373429646ad862bea4d70dc74e469815ce2003"},
		{true, "6d53dd4bbe5dd2fdf95ef8f5e19c36ce2c4b729468e8e96daf73d24476352c32"},
	} {
		var page bytes.Buffer
		if err := renderer.Render(&page, payload, tc.noScript, "6", "parity-id"); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(page.Bytes())); got != tc.hash {
			t.Errorf("noScript=%t: default HTML changed, got %s", tc.noScript, got)
		}
	}
}

func TestChallengeRendererMatchesTemplate(t *testing.T) {
	tmpl := template.Must(template.ParseFS(web.FS, "challenge.html.tmpl"))
	renderer := web.DefaultChallengePage()
	ids := []string{
		"01234567-89ab-4def-8123-456789abcdef",
		"s1." + strings.Repeat("Ab0_-", 180) + ".Ab0_-",
	}
	for _, id := range ids {
		for _, noScript := range []bool{false, true} {
			name := "js"
			if noScript {
				name = "nojs"
			}
			t.Run(name+"/id-length="+strconv.Itoa(len(id)), func(t *testing.T) {
				payload, err := json.Marshal(&challengePayload{
					ChallengeID: id,
					Challenge:   strings.Repeat("a", 64),
					Difficulty:  32,
					PassURL:     PassPath,
				}, jsontext.EscapeForHTML(true))
				if err != nil {
					t.Fatal(err)
				}
				refresh := 6
				data := &web.ChallengeTemplateData{
					JSON:           template.JS(payload),
					NoScript:       noScript,
					RefreshSeconds: refresh,
					NoJSURL:        PassPath + "?cid=" + id + "&nojs=1",
				}
				var want bytes.Buffer
				if err := tmpl.Execute(&want, data); err != nil {
					t.Fatal(err)
				}
				var got bytes.Buffer
				if err := renderer.Render(&got, payload, noScript, "6", id); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.Bytes(), want.Bytes()) {
					t.Fatalf("compiled renderer differs from template\nwant %q\n got %q", want.Bytes(), got.Bytes())
				}
				got.Reset()
				if err := renderer.RenderJSON(&got, &challengePayload{
					ChallengeID: id,
					Challenge:   strings.Repeat("a", 64),
					Difficulty:  32,
					PassURL:     PassPath,
				}, noScript, "6", id); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.Bytes(), want.Bytes()) {
					t.Fatalf("streaming renderer differs from template\nwant %q\n got %q", want.Bytes(), got.Bytes())
				}
			})
		}
	}
}

func TestChallengeRendererStreamingJSONMatchesMarshal(t *testing.T) {
	renderer := web.DefaultChallengePage()
	data := &challengePayload{
		ChallengeID: "id\"<>&\u2028\u2029",
		Challenge:   "challenge\n\t\x00\"<>&\u2028\u2029",
		Difficulty:  16,
		PassURL:     "/pass?next=\"<>&",
	}
	payload, err := json.Marshal(data, jsontext.EscapeForHTML(true))
	if err != nil {
		t.Fatal(err)
	}
	for _, noScript := range []bool{false, true} {
		var want bytes.Buffer
		if err := renderer.Render(&want, payload, noScript, "6", data.ChallengeID); err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := renderer.RenderJSON(&got, data, noScript, "6", data.ChallengeID); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatalf("noScript=%t: streamed output differs from Marshal renderer\nwant %q\n got %q", noScript, want.Bytes(), got.Bytes())
		}
		embedded := dataRe.FindSubmatch(got.Bytes())
		if embedded == nil {
			t.Fatalf("noScript=%t: embedded JSON missing", noScript)
		}
		if bytes.Contains(embedded[1], []byte(`<`)) || bytes.Contains(embedded[1], []byte(`>`)) || bytes.Contains(embedded[1], []byte(`&`)) {
			t.Fatalf("noScript=%t: HTML-special JSON was emitted raw: %q", noScript, embedded[1])
		}
		if !bytes.Contains(embedded[1], []byte(`\u003c`)) || !bytes.Contains(embedded[1], []byte(`\u0026`)) {
			t.Fatalf("noScript=%t: HTML-safe escapes missing: %q", noScript, embedded[1])
		}
	}
}

func TestCustomSHA256StatusIsInitializedBeforeWorkersStart(t *testing.T) {
	renderer, err := web.CompileChallengePage(web.ChallengePresentation{
		Text:            web.ChallengeText{ComputingSHA256: "Checked {hashes} hashes"},
		HideProgressBar: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var page bytes.Buffer
	if err := renderer.Render(&page, []byte(`{}`), false, "", "id"); err != nil {
		t.Fatal(err)
	}
	beforeWorkers, workers, ok := strings.Cut(page.String(), "new Worker(blobURL)")
	if !ok || !strings.Contains(beforeWorkers, "let total = 0;") ||
		!strings.Contains(beforeWorkers, "  updateHashStatus();") {
		t.Fatal("custom SHA-256 status must be set using the initial count before starting workers")
	}
	if !strings.Contains(workers, "total += e.data.tried;\n      updateHashStatus();") {
		t.Fatal("worker progress must update the custom SHA-256 status")
	}
	if strings.Contains(page.String(), ".replaceAll(") {
		t.Fatal("custom SHA-256 status requires String.prototype.replaceAll")
	}
}

func TestChallengePageContainsBoundedArgonRetryAndFallbackLogic(t *testing.T) {
	renderer := web.DefaultChallengePage()
	data := &challengePayload{
		ChallengeID: "id", Challenge: "challenge", Algorithm: pow.AlgorithmArgon2ID,
		MemoryKiB: 8192, Iterations: 1, Salt: strings.Repeat("a", 32),
		PassURL: PassPath, WorkerURL: argonWorkerURL, WASMURL: argonWASMURL,
		NoScriptFallback: true, NoScriptURL: PassPath + "?cid=id&nojs=1", NoScriptWaitSeconds: 5,
	}
	var page bytes.Buffer
	if err := renderer.RenderJSON(&page, data, true, "6", data.ChallengeID); err != nil {
		t.Fatal(err)
	}
	for _, contract := range []string{
		`resp.status !== 429 && resp.status !== 503`, `Math.random() * 1500`, `body[solution.kind]`,
		`resp.status === 409`, `result.reason === "network_handover"`, `location.replace(result.retry_url)`,
		`new Worker(data.worker_url)`, `data.noscript_wait_seconds * 1000`,
	} {
		if !strings.Contains(page.String(), contract) {
			t.Errorf("challenge page missing %q", contract)
		}
	}
}

func TestChallengeRendererConcurrent(t *testing.T) {
	renderer := web.DefaultChallengePage()
	data := &challengePayload{ChallengeID: "id", Challenge: "challenge", Difficulty: 16, PassURL: PassPath}
	var want bytes.Buffer
	if err := renderer.RenderJSON(&want, data, true, "6", data.ChallengeID); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Go(func() {
			for range 100 {
				var got bytes.Buffer
				if err := renderer.RenderJSON(&got, data, true, "6", data.ChallengeID); err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(got.Bytes(), want.Bytes()) {
					errs <- errors.New("concurrent render differed")
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestChallengeRendererPropagatesWriteFailures(t *testing.T) {
	renderer := web.DefaultChallengePage()
	want := errors.New("connection closed")
	if err := renderer.Render(errorWriter{err: want}, []byte(`{}`), false, "", "id"); !errors.Is(err, want) {
		t.Fatalf("write error = %v, want %v", err, want)
	}
	if err := renderer.Render(shortWriter{}, []byte(`{}`), false, "", "id"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v, want %v", err, io.ErrShortWrite)
	}
	data := &challengePayload{ChallengeID: "id", Challenge: "challenge", Difficulty: 16, PassURL: PassPath}
	if err := renderer.RenderJSON(errorWriter{err: want}, data, false, "", data.ChallengeID); !errors.Is(err, want) {
		t.Fatalf("streaming write error = %v, want %v", err, want)
	}
	jsonFailure := &failOnWrite{at: 2, err: want}
	if err := renderer.RenderJSON(jsonFailure, data, false, "", data.ChallengeID); !errors.Is(err, want) {
		t.Fatalf("streaming JSON write error = %v, want %v", err, want)
	}
	// A failed stream must not affect the next request.
	var got bytes.Buffer
	if err := renderer.RenderJSON(&got, data, false, "", data.ChallengeID); err != nil {
		t.Fatalf("render after streaming failure: %v", err)
	}
}

type errorWriter struct{ err error }

func (w errorWriter) Write([]byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

type failOnWrite struct {
	writes int
	at     int
	err    error
}

func (w *failOnWrite) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.at {
		return 0, w.err
	}
	return len(p), nil
}
