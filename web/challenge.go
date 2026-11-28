// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"html"
	"html/template"
	"io"
	"strconv"
)

// ChallengePassPath is the public endpoint where the browser submits its proof.
const ChallengePassPath = "/__guardian/pass"

const (
	challengeJSONMarker    = "__guardian_dynamic_json_7f3c9d__"
	challengeURLMarker     = "__guardian_dynamic_url_8a4e2b__"
	challengeRefreshMarker = 987654321
)

var (
	challengeJSONOptions = jsontext.EscapeForHTML(true)
	challengeTemplate    = template.Must(template.ParseFS(FS, "challenge.html.tmpl"))
)

// ChallengeText contains optional plain-text replacements for the main challenge flow.
type ChallengeText struct {
	Heading           string `yaml:"heading,omitempty"`
	Description       string `yaml:"description,omitempty"`
	Starting          string `yaml:"starting,omitempty"`
	ComputingSHA256   string `yaml:"computing_sha256,omitempty"`
	ComputingArgon2ID string `yaml:"computing_argon2id,omitempty"`
	Verifying         string `yaml:"verifying,omitempty"`
	RetryButton       string `yaml:"retry_button,omitempty"`
}

// ChallengePresentation is the effective page appearance and can be shared by sites.
type ChallengePresentation struct {
	Text            ChallengeText
	HideProgressBar bool
}

// ChallengeTemplateData is the build-time input to the audited HTML template. The
// production hot path does not execute the template: CompileChallengePage
// executes both branches once and splits the result at these dynamic fields.
type ChallengeTemplateData struct {
	ChallengePresentation
	JSON           template.JS
	NoScript       bool
	RefreshSeconds int
	NoJSURL        string
}

// ChallengePage holds the two immutable compiled forms of the challenge
// page. js is prefix/JSON/suffix. noJS additionally has two refresh values and
// the challenge-specific fallback URL, in the order they occur in the source.
// Every byte still comes from web/challenge.html.tmpl; only its few dynamic
// values are streamed into the gaps per request.
type ChallengePage struct {
	js   [2][]byte
	noJS [5][]byte
}

// CompileChallengePage prepares both variants before a configuration is published.
func CompileChallengePage(presentation ChallengePresentation) (*ChallengePage, error) {
	js, err := compileChallengeJS(presentation)
	if err != nil {
		return nil, err
	}
	noJS, err := compileChallengeNoJS(presentation)
	if err != nil {
		return nil, err
	}
	return &ChallengePage{js: js, noJS: noJS}, nil
}

var defaultChallengePage = func() *ChallengePage {
	page, err := CompileChallengePage(ChallengePresentation{})
	if err != nil {
		panic(err)
	}
	return page
}()

// DefaultChallengePage returns the immutable built-in page.
func DefaultChallengePage() *ChallengePage { return defaultChallengePage }

func executeChallengeTemplate(data *ChallengeTemplateData) ([]byte, error) {
	var out bytes.Buffer
	if err := challengeTemplate.Execute(&out, data); err != nil {
		return nil, fmt.Errorf("compile challenge template: %w", err)
	}
	return out.Bytes(), nil
}

func compileChallengeJS(presentation ChallengePresentation) ([2][]byte, error) {
	body, err := executeChallengeTemplate(&ChallengeTemplateData{
		ChallengePresentation: presentation,
		JSON:                  template.JS(challengeJSONMarker),
	})
	if err != nil {
		return [2][]byte{}, err
	}
	// The marker is inside the fixed JSON script element. The element's
	// opening markup cannot be introduced by escaped configuration text.
	marker := []byte(`<script id="guardian-data" type="application/json">` + challengeJSONMarker)
	before, after, ok := bytes.Cut(body, marker)
	if !ok {
		return [2][]byte{}, fmt.Errorf("compile challenge template: JSON marker missing")
	}
	return [2][]byte{bytes.Clone(body[:len(before)+len(marker)-len(challengeJSONMarker)]), bytes.Clone(after)}, nil
}

func compileChallengeNoJS(presentation ChallengePresentation) ([5][]byte, error) {
	body, err := executeChallengeTemplate(&ChallengeTemplateData{
		ChallengePresentation: presentation,
		JSON:                  template.JS(challengeJSONMarker),
		NoScript:              true,
		RefreshSeconds:        challengeRefreshMarker,
		NoJSURL:               challengeURLMarker,
	})
	if err != nil {
		return [5][]byte{}, err
	}
	refreshMarker := strconv.Itoa(challengeRefreshMarker)
	// Match each marker in its fixed template context. Custom copy can
	// contain a literal marker value without affecting how the page splits.
	markers := [...]struct{ before, value, after string }{
		{`<noscript><meta http-equiv="refresh" content="`, refreshMarker, ";url="},
		{";url=", challengeURLMarker, `"></noscript>`},
		{"about ", refreshMarker, " seconds.</p>"},
		{`<script id="guardian-data" type="application/json">`, challengeJSONMarker, "</script>"},
	}
	var chunks [5][]byte
	rest := body
	for i, marker := range markers {
		index := bytes.Index(rest, []byte(marker.before+marker.value+marker.after))
		if index < 0 {
			return [5][]byte{}, fmt.Errorf("compile challenge template: dynamic marker %d missing", i)
		}
		start := index + len(marker.before)
		chunks[i] = bytes.Clone(rest[:start])
		rest = rest[start+len(marker.value):]
	}
	chunks[len(chunks)-1] = bytes.Clone(rest)
	return chunks, nil
}

// Render streams a challenge page around an already-encoded JSON payload.
// payload must be HTML-escaped JSON and therefore safe for the
// application/json script element.
func (r *ChallengePage) Render(w io.Writer, payload []byte, noScript bool, refreshSeconds, id string) error {
	if err := r.renderPrefix(w, noScript, refreshSeconds, id); err != nil {
		return err
	}
	if err := writeChallengeBytes(w, payload); err != nil {
		return err
	}
	return r.renderSuffix(w, noScript)
}

// RenderJSON streams the production payload through encoding/json/v2
// directly into the compiled page gap. EscapeForHTML is required because the
// JSON is embedded in an application/json script element.
func (r *ChallengePage) RenderJSON(w io.Writer, data any, noScript bool, refreshSeconds, id string) error {
	if err := r.renderPrefix(w, noScript, refreshSeconds, id); err != nil {
		return err
	}
	if err := json.MarshalWrite(w, data, challengeJSONOptions); err != nil {
		return err
	}
	return r.renderSuffix(w, noScript)
}

// renderPrefix writes every compiled chunk before the JSON gap. id is
// generated by Guardian; EscapeString is a zero-allocation no-op for both
// supported alphabets and remains safe if a future format introduces an
// HTML-special character.
func (r *ChallengePage) renderPrefix(w io.Writer, noScript bool, refreshSeconds, id string) error {
	if !noScript {
		return writeChallengeBytes(w, r.js[0])
	}

	writes := []struct {
		b []byte
		s string
	}{
		{b: r.noJS[0]},
		{s: refreshSeconds},
		{b: r.noJS[1]},
		{s: ChallengePassPath + "?cid="},
		{s: html.EscapeString(id)},
		{s: "&amp;nojs=1"},
		{b: r.noJS[2]},
		{s: refreshSeconds},
		{b: r.noJS[3]},
	}
	for _, write := range writes {
		var err error
		if write.b != nil {
			err = writeChallengeBytes(w, write.b)
		} else {
			err = writeChallengeString(w, write.s)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *ChallengePage) renderSuffix(w io.Writer, noScript bool) error {
	if noScript {
		return writeChallengeBytes(w, r.noJS[4])
	}
	return writeChallengeBytes(w, r.js[1])
}

func writeChallengeBytes(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

func writeChallengeString(w io.Writer, s string) error {
	n, err := io.WriteString(w, s)
	if err == nil && n != len(s) {
		return io.ErrShortWrite
	}
	return err
}
