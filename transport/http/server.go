// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package httptransport is the Path A transport: a thin HTTP wrapper around
// core.Engine.Evaluate, driven by Angie's auth_request subrequests, plus the
// challenge/pass/denied endpoints the Angie glue diverts to.
package httptransport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/melroy89/angie-guardian/core"
	"github.com/melroy89/angie-guardian/core/attackmode"
	"github.com/melroy89/angie-guardian/core/metrics"
	"github.com/melroy89/angie-guardian/core/pow"
	"github.com/melroy89/angie-guardian/core/store"
	"github.com/melroy89/angie-guardian/web"
)

// PassPath is the public URL of the solution endpoint as exposed by the
// Angie glue; the challenge page posts here.
const PassPath = web.ChallengePassPath

const (
	argonWorkerURL = "/__guardian/assets/argon2id-worker-7f29b3775dcc35b0.js"
	argonWASMURL   = "/__guardian/assets/argon2id-cb989261df1c305d.wasm"
)

// The X-Guardian-* header names the glue sets, spelled in canonical MIME form
// ("Uri", not "URI"). That casing is not cosmetic. Header.Get canonicalizes its
// argument, and it can only do so allocation-free when the string is ALREADY
// canonical. "X-Guardian-URI", "X-Guardian-IP" and "X-Guardian-UA" are not, so
// every read of them allocated a rewritten key. Header names are
// case-insensitive and net/http canonicalizes both what Angie sends and what we
// look up, so this changes nothing on the wire.
const (
	hdrHost       = "X-Guardian-Host"
	hdrMethod     = "X-Guardian-Method"
	hdrURI        = "X-Guardian-Uri"
	hdrIP         = "X-Guardian-Ip"
	hdrUA         = "X-Guardian-Ua"
	hdrCookie     = "X-Guardian-Cookie"
	hdrProto      = "X-Guardian-Proto"
	hdrDifficulty = "X-Guardian-Difficulty"
	hdrRefusal    = "X-Guardian-Refusal"
)

type Server struct {
	engine   *core.Engine
	pow      *pow.Manager // nil = PoW unavailable (no signing key configured)
	store    store.Store
	counters *store.CounterCache // issuance rate limit, off the write hot path
	metrics  *metrics.Metrics    // nil = no-op
	log      *slog.Logger
	mux      *http.ServeMux

	// inflight counts auth evaluations currently in Evaluate (Part C
	// load-shedding). It is compared per request against the LIVE
	// attack_mode.effects.max_inflight bound read from the engine config, so a
	// hot reload of that bound takes effect immediately. When over the bound,
	// token holders still pass (a cheap stateless check) and everyone else
	// gets a fast 503; the backend sees only vouched traffic under saturation.
	inflight      atomic.Int64
	argonInflight atomic.Int64

	deniedHTML []byte
}

// New builds the auth-path server. Domain config is read through the engine
// per request (never cached here), so a hot reload takes effect immediately.
func New(engine *core.Engine, mgr *pow.Manager, st store.Store, m *metrics.Metrics, log *slog.Logger) *Server {
	s := &Server{
		engine: engine, pow: mgr, store: st, metrics: m, log: log,
		counters: store.NewCounterCache(st),
		mux:      http.NewServeMux(),
	}
	s.deniedHTML, _ = web.FS.ReadFile("denied.html")

	// The endpoints that trust X-Guardian-* identity headers sit behind the
	// require_proxied gate; /healthz (probed headerless by the systemd
	// healthcheck) and /denied (static page, the glue sets no headers on it)
	// never are.
	s.mux.HandleFunc("GET /auth", s.proxiedOnly(s.handleAuth))
	s.mux.HandleFunc("GET /challenge", s.proxiedOnly(s.handleChallenge))
	s.mux.HandleFunc("/denied", s.handleDenied)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	// The pass endpoint under both its internal name and its public path, so
	// Guardian also works probed directly (tests, dev without Angie).
	for _, p := range []string{"/pass", PassPath} {
		s.mux.HandleFunc("POST "+p, s.proxiedOnly(s.handlePassSolve))
		s.mux.HandleFunc("GET "+p, s.proxiedOnly(s.handlePassNoJS))
	}
	return s
}

// proxiedOnly enforces require_proxied: when enabled, a guard request without
// the X-Guardian-IP header the Angie glue always sets is rejected instead of
// falling back to the socket address. Behind a correctly wired glue this gate
// only ever fires on traffic that bypassed Angie, which is exactly what it
// exists to surface. It is a tripwire, not a spoofing defense: a direct
// client that sends a forged X-Guardian-IP passes it, and only listener
// isolation prevents that. Read live from the config so a hot reload can
// toggle it.
func (s *Server) proxiedOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.engine.Config().RequireProxied && r.Header.Get(hdrIP) == "" {
			s.metrics.UnproxiedReject()
			http.Error(w, "direct access rejected: proxied requests required", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// FlushCounters drains the issuance rate-limit counter cache's unpushed
// deltas to the store, bounded by ctx. Call at shutdown, after the HTTP
// server has drained and before the store closes.
func (s *Server) FlushCounters(ctx context.Context) error {
	return s.counters.Flush(ctx)
}

// An auth context is borrowed only for the synchronous auth handler. Neither
// the pipeline nor decision recording retains it. Clear all fields and header
// references before returning it, including the core's normalization memos.
type authContext struct {
	request core.RequestContext
	headers http.Header
	values  func(string) []string
}

func newAuthContext() *authContext {
	c := &authContext{}
	c.values = func(name string) []string {
		if strings.EqualFold(name, "host") {
			return []string{c.request.Host}
		}
		return c.headers.Values(name)
	}
	return c
}

var authContexts = sync.Pool{New: func() any { return newAuthContext() }}

func resetAuthContext(c *authContext) {
	c.request = core.RequestContext{}
	c.headers = nil
}

func releaseAuthContext(c *authContext) {
	resetAuthContext(c)
	authContexts.Put(c)
}

// requestContext builds the core request from the X-Guardian-* headers the
// Angie snippets set on the subrequest, falling back to the subrequest's own
// fields so Guardian also behaves sanely when probed directly.
func (s *Server) requestContext(r *http.Request) *core.RequestContext {
	c := newAuthContext()
	c.headers = r.Header
	s.fillRequestContext(r, &c.request, c.values)
	return &c.request
}

func (s *Server) fillRequestContext(r *http.Request, req *core.RequestContext, header func(string) []string) {
	host := headerOr(r, hdrHost, r.Host)
	// The fallbacks exist for a direct probe with no glue in front. Behind Angie
	// every header is present, so the two that cost something must not be
	// computed eagerly: Go evaluates a function argument whether or not the
	// branch uses it, and RequestURI formats a fresh string on every call while
	// stripPort allocates an error for an address without a port.
	uri := r.Header.Get(hdrURI)
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	ip := r.Header.Get(hdrIP)
	if ip == "" {
		ip = stripPort(r.RemoteAddr)
	}
	*req = core.RequestContext{
		Host:       host,
		Method:     headerOr(r, hdrMethod, r.Method),
		URI:        uri,
		RemoteAddr: ip,
		UserAgent:  headerOr(r, hdrUA, r.UserAgent()),
		Cookie:     headerOr(r, hdrCookie, r.Header.Get("Cookie")),
		// The auth subrequest inherits the client's request headers. Host is
		// special in net/http: it lives in Request.Host, not Header, so expose
		// the effective Guardian host explicitly to header:host WAF targets.
		Header: header,
		// Answered here rather than in the engine because it is protocol
		// knowledge: which Fetch destinations can render a document, and what an
		// Accept header implies about a request's intent. The engine only needs
		// the verdict, and turns a challenge it cannot be satisfied by into
		// core.ActionRefuse.
		Unchallengeable: refusalKind(r.Header) != "",
	}
}

const hdrRequestID = "X-Guardian-Request-Id"

func normalizedRequestID(values []string) string {
	if len(values) != 1 || len(values[0]) != 32 {
		return ""
	}
	for _, c := range values[0] {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return strings.ToLower(values[0])
}

// handleAuth answers Angie's auth_request subrequest: 2xx lets the request
// through, 401 diverts to @guardian_challenge, 403 to @guardian_denied.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	borrowed := authContexts.Get().(*authContext)
	borrowed.headers = r.Header
	s.fillRequestContext(r, &borrowed.request, borrowed.values)
	defer releaseAuthContext(borrowed)
	req := &borrowed.request
	req.RequestID = normalizedRequestID(r.Header.Values(hdrRequestID))
	if req.RequestID == "" {
		var id [16]byte
		rand.Read(id[:])
		req.RequestID = hex.EncodeToString(id[:])
	}
	w.Header().Set(hdrRequestID, req.RequestID)

	// Load-shedding: when the daemon is saturated, admit a bounded number of
	// full evaluations. Over the bound, a client holding a valid token still
	// passes (a cheap stateless WAF rule check, no store I/O), and everyone
	// else gets a fast 503 with Retry-After instead of a full evaluation that
	// would only add to the pileup. This keeps the backend seeing vouched
	// traffic under overload rather than fail-open dumping the whole flood.
	// The bound is read live from the config, so a hot reload of
	// attack_mode.effects.max_inflight (including toggling it on or off) takes
	// effect immediately.
	current := s.inflight.Add(1)
	if bound := s.engine.Config().AttackMode.Effects.MaxInflight; bound > 0 {
		if current > int64(bound) {
			s.inflight.Add(-1)
			// Saturated: run only the cheap store-free terminal checks. A
			// blocked or denylisted IP is still denied (never fast-passed on a
			// token); a clean token holder or explicit WAF allow can pass;
			// anyone else is shed with a 503 rather than a full evaluation.
			verdict, reason := s.engine.ShedDecisionWithReason(req)
			w.Header().Set("X-Guardian-Reason", reason)
			switch verdict {
			case core.ShedPass:
				s.metrics.Shed("pass_token")
				w.Header().Set("X-Guardian-Action", string(core.ActionAllow))
				w.WriteHeader(http.StatusOK)
				return
			case core.ShedDeny:
				s.metrics.Shed("deny")
				w.Header().Set("X-Guardian-Action", string(core.ActionDeny))
				w.WriteHeader(http.StatusForbidden)
				return
			default:
				// Shed. This is an auth subrequest, and Angie's auth_request
				// module only forwards 2xx/401/403 from it; any other status
				// (a bare 503) becomes a 500 for the main request, which the
				// fail-open error_page then routes to the backend, defeating
				// the shed. So return 403 with a distinguishing action header:
				// the Angie glue maps action=shed to a real 503 + Retry-After
				// (see deploy/angie-guardian.conf @guardian_denied).
				s.metrics.Shed("shed")
				w.Header().Set("X-Guardian-Action", "shed")
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
	}
	// Count every evaluation, even while the bound is disabled, so enabling
	// max_inflight by hot reload immediately accounts for work already running.
	defer s.inflight.Add(-1)

	d := s.engine.Evaluate(r.Context(), req)

	w.Header().Set("X-Guardian-Action", string(d.Action))
	w.Header().Set("X-Guardian-Reason", d.Reason)
	if d.PoWExemption != "" {
		w.Header().Set("X-Guardian-PoW-Exemption", d.PoWExemption)
	}
	switch d.Action {
	case core.ActionAllow:
		// Routine/default allows stay silent; explicit WAF allows and PoW
		// exemptions carry policy diagnostics worth logging. Keep them out of the
		// bounded recent ring while preserving the structured decision log.
		if strings.HasPrefix(d.Reason, "waf:") || d.PoWExemption != "" {
			s.logDecision(req, d)
		}
		w.WriteHeader(http.StatusOK)
	case core.ActionChallenge:
		w.Header().Set(hdrDifficulty, strconv.Itoa(d.Difficulty))
		// Says "a challenge was recorded, do not refuse this", so a reload
		// landing between the two subrequests cannot make the next hop refuse
		// what this one just recorded as a challenge. See relayedRefusal.
		w.Header().Set(hdrRefusal, refusalNone)
		s.logDecision(req, d)
		w.WriteHeader(http.StatusUnauthorized)
	case core.ActionRefuse:
		// The same 401 a challenge gets, deliberately. Angie routes on the
		// status, so the request still reaches @guardian_challenge, which
		// refuses it with the terse 403 it already served today: no operator
		// config changes, no new named location, no wire-visible difference.
		// Only the recorded action and reason differ. No difficulty header,
		// because no challenge is being issued to carry one.
		//
		// The kind is recomputed rather than threaded out of requestContext,
		// which leaves that WAF rule (and the allocation benchmark measuring
		// the whole per-request setup through it) alone. refusalKind is two
		// switches over short tokens and an allocation-free Accept scan, on a
		// branch that is about to cost a whole second subrequest anyway.
		w.Header().Set(hdrRefusal, refusalKind(r.Header))
		s.logDecision(req, d)
		w.WriteHeader(http.StatusUnauthorized)
	case core.ActionDeny:
		s.logDecision(req, d)
		w.WriteHeader(http.StatusForbidden)
	default:
		// An action the transport does not recognize fails open by contract,
		// but explicitly and logged — never as an accidental implicit 200.
		s.logDecision(req, d)
		w.WriteHeader(http.StatusOK)
	}
}

func (s *Server) logDecision(req *core.RequestContext, d core.Decision) {
	s.log.Info("decision",
		"request_id", req.RequestID,
		"action", d.Action,
		"reason", d.Reason,
		"pow_exemption", d.PoWExemption,
		"host", req.Host,
		"ip", req.RemoteAddr,
		"method", req.Method,
		"uri", req.URI,
		"ua", req.UserAgent,
	)
}

// challengePayload is the JSON embedded in the interstitial for the solver.
// Field names are the page's contract (web/challenge.html.tmpl reads them).
type challengePayload struct {
	ChallengeID         string        `json:"challenge_id"`
	Challenge           string        `json:"challenge"`
	Algorithm           pow.Algorithm `json:"algorithm"`
	Difficulty          int           `json:"difficulty_bits"`
	MemoryKiB           uint32        `json:"memory_kib,omitzero"`
	Iterations          uint32        `json:"iterations,omitzero"`
	Salt                string        `json:"salt,omitempty"`
	PassURL             string        `json:"pass_url"`
	WorkerURL           string        `json:"worker_url,omitempty"`
	WASMURL             string        `json:"wasm_url,omitempty"`
	NoScriptFallback    bool          `json:"noscript_fallback,omitzero"`
	NoScriptURL         string        `json:"noscript_url,omitempty"`
	NoScriptWaitSeconds int           `json:"noscript_wait_seconds,omitzero"`
}

// refuseChallenge writes a challenge refusal: a plain 403 with an explanation,
// no page policy since this is not a document response, and no-store.
//
// A 403 is not cacheable by default, but say so anyway: a cached refusal would
// keep failing after the client earns a token.
//
// A short max-age here was tried and measured, on the theory that a client
// which never sends a cookie cannot be harmed by a cached refusal and would
// stop re-asking on every page render. It bought nothing on the path it was
// aimed at. Serving the refusal with private, max-age=30, must-revalidate
// produced the same request rate as no-store (Floorp 153 favicon loads against
// a local origin: 38 requests over 1.7 minutes against 40 over 2.1), while the
// identical policy on a 200 collapsed the same repetition from 46 requests to
// 5, so the instrument could see storage working.
//
// Scope that result honestly: it says this Floorp 153 favicon path did not
// reuse a cacheable 403. It is NOT a general claim that error statuses are
// unstorable, and RFC 9111 does not say so either, since explicit freshness
// makes a final status storable whatever it is. Another client, another status
// or another fetch path could behave differently. It was enough to drop the
// header here, because a cache directive that changes nothing still has to be
// reasoned about forever. Re-measure before re-adding it.
func refuseChallenge(w http.ResponseWriter, msg string) {
	w.Header()["Cache-Control"] = hdrValNoStore
	securityHeaders(w, "", "")
	http.Error(w, msg, http.StatusForbidden)
}

// handleChallenge issues a PoW challenge and serves the interstitial. Angie
// diverts 401s here via error_page, preserving the client's original URL.
func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	host := headerOr(r, hdrHost, r.Host)
	ip := clientIP(r)
	uri := headerOr(r, hdrURI, "/")
	// Path-resolved config: a paths: overlay may scope PoW (enabled,
	// difficulty, TTLs) to a URI prefix within the host.
	dcfg := s.engine.Config().ConfigFor(host, uri)

	// A subresource cannot run the interstitial, so it is refused one rather
	// than issued one it will silently drop. The page renders markup, runs
	// inline script and spawns a blob: Web Worker to search for the nonce;
	// handing all that to an <img>, a stylesheet or an XHR produces nothing but
	// a decode failure. Two things follow from issuing anyway, and both are
	// fixed by not issuing:
	//
	//   - The issuance counts against the host+IP escalation counter as an
	//     abandoned challenge. Difficulty climbs, pins at the ceiling, and
	//     challenge_farm is reported against a client that never abandoned
	//     anything. An ordinary browser polling /favicon.ico blocks itself this
	//     way in under an hour.
	//   - Refusing the challenge, rather than merely skipping the escalation
	//     bump, is also what keeps the farming defence intact. Skipping the
	//     bump alone would let a farmer collect unlimited cheap base-difficulty
	//     challenges just by claiming Sec-Fetch-Dest: image. A client that
	//     says it cannot use a challenge is simply not given one, so there is
	//     nothing left to farm.
	//
	// The client sees what it saw before: a subresource that fails to load.
	// Nothing that could have succeeded is refused; see isSubresourceDest for
	// why an absent or unrecognized destination keeps the ordinary path, and
	// unscorableFrame for why a frame is never refused, only left unscored.
	//
	// The second branch extends the same argument to a request that sends no
	// Fetch metadata at all, which is not a hypothetical: the browser's favicon
	// service refreshes an icon URL it already knows on a system principal, and
	// that request arrives with no cookie, no Sec-Fetch-* even over HTTPS, and
	// Accept: */*. It reads as unknown to everything above, so it is issued and
	// escalated on every render until the visitor's own workstation is reported
	// as a challenge farmer. Accept is only a heuristic and is consulted only
	// once the two unforgeable signals have come up empty; see
	// acceptLooksNonNavigational for what that does and does not establish, and
	// isDocumentDest for the exemption it yields to.
	// Whether to refuse is the auth hop's call, not this one's: it is the hop
	// that recorded the decision, and re-deciding here is what let the record
	// and the response disagree. Angie relays its verdict, so this hop obeys
	// rather than re-derives, and the two cannot drift across a config reload
	// or a header cleared in one location. See relayedRefusal.
	//
	// Deciding locally is the fallback for an Angie config too old to relay
	// (the auth_request_set line is new), which is exactly the behaviour that
	// config had before, so upgrading the daemon alone changes nothing. Only
	// that fallback reads the key here; when a verdict was relayed the auth hop
	// has already applied it, and applying it twice is what would let a reload
	// between the hops undo it. See PoWConfig.RefuseUnchallengeable for why the
	// key replaced a per-location proxy_set_header lever.
	kind, relayed := relayedRefusal(r.Header)
	if !relayed && dcfg.PoW.RefusesUnchallengeable() {
		kind = refusalKind(r.Header)
	}
	switch kind {
	case outcomeSubresourceRefused:
		s.metrics.Challenge(kind)
		// "relayed" answers the question an operator has right after adding the
		// auth_request_set line: did it take effect? false here means this hop
		// decided for itself, i.e. Angie is not relaying yet.
		s.log.Debug("challenge refused: request cannot run the interstitial",
			"host", host, "ip", ip, "uri", uri, "relayed", relayed,
			"dest", r.Header.Get(hdrSecFetchDest))
		refuseChallenge(w, "proof-of-work challenge requires a same-origin document request")
		return

	case outcomeAcceptRefused:
		s.metrics.Challenge(kind)
		s.log.Debug("challenge refused: request does not look like a navigation",
			"host", host, "ip", ip, "uri", uri, "relayed", relayed,
			"accept", r.Header.Get(hdrAccept))
		// Worded as the behavioural requirement, not as a claim about what the
		// client accepts: this branch fires for Accept: */*, which formally
		// accepts HTML, so telling that client it does not accept HTML would
		// be untrue and would contradict the predicate's own reasoning.
		refuseChallenge(w, "proof-of-work challenge requires a document navigation: Accept must list text/html or text/*")
		return
	}

	h := w.Header()
	h["Content-Type"] = hdrValHTML
	h["Cache-Control"] = hdrValNoStore
	securityHeaders(w, cspChallenge, frameSameOrigin)

	if s.pow == nil || !dcfg.PoW.Enabled {
		http.Error(w, "challenge unavailable", http.StatusServiceUnavailable)
		return
	}

	// Cheap per-host+IP issuance rate limit. Counted through
	// the CounterCache so the request never blocks on a store write round:
	// the local count enforces immediately (and keeps enforcing if the store
	// is down), the shared counter syncs in the background. The limit is
	// config-driven (pow.issuance_rate_limit) so operators can tighten it.
	limit := dcfg.PoW.IssuanceRateLimit
	if s.rateLimitExceeded("chrl", host, ip, limit) {
		s.log.Warn("challenge issuance rate limit", "ip", ip, "host", host)
		http.Error(w, "too many challenge requests, slow down", http.StatusTooManyRequests)
		return
	}

	// The attack posture shifts the whole difficulty window up (a no-op when
	// Normal), so the base and ceiling here already reflect the fleet raise.
	attack := s.engine.AttackDetector().State()
	base, maxBits := attackmode.EffectiveBits(attack,
		dcfg.PoW.BaseBits(), dcfg.PoW.MaxBits(), attack.Cap(dcfg.PoW.MaxBits()))

	// The auth decision may have escalated the difficulty (WAF rule hit,
	// anomaly score); Angie relays it via X-Guardian-Difficulty (see the
	// auth_request_set lines in deploy/angie-guardian.conf). Clamp it to the
	// (possibly attack-shifted) [base, max] so a client forging the header can
	// only raise its own difficulty within policy, never lower it.
	difficulty := base
	if v := r.Header.Get(hdrDifficulty); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			difficulty = min(max(n, difficulty), maxBits)
		}
	}

	// A framed navigation that may not be able to render the interstitial is
	// escalated on its own counter and never reported as a farmer. The
	// interstitial's own frame-ancestors 'self' may stop the browser showing
	// it, so "unsolved" here says nothing about the client, and blocking on it
	// lets any page drive an arbitrary visitor into a challenge_farm block by
	// framing a protected URL in a loop. It is still issued, and still
	// escalated: Sec-Fetch-Site cannot tell a hostile frame apart from a
	// same-origin one reached through a cross-site redirect (an SSO callback),
	// which renders and solves fine, so refusing would break those logins, and
	// dropping the difficulty ramp as well would turn two forgeable header
	// values into a cheap-challenge exemption. See unscorableFrame.
	if unscorableFrame(r.Header.Get(hdrSecFetchDest), r.Header.Get(hdrSecFetchSite)) {
		s.metrics.Challenge("frame_unscored")
		s.log.Debug("challenge issued unscored: framed navigation may not render",
			"host", host, "ip", ip, "uri", uri,
			"dest", r.Header.Get(hdrSecFetchDest), "site", r.Header.Get(hdrSecFetchSite))
		if extra := s.pow.BumpFrameEscalation(r.Context(), host, ip, dcfg.PoW.ChallengeTTL.Std()); extra > 0 {
			difficulty = min(difficulty+extra, maxBits)
			s.metrics.Challenge("escalated")
			s.log.Info("challenge difficulty escalated",
				"ip", ip, "host", host, "extra_bits", extra, "difficulty", difficulty, "framed", true)
		}
	} else if extra := s.pow.BumpEscalation(r.Context(), host, ip, dcfg.PoW.ChallengeTTL.Std()); extra > 0 {
		// Escalate for clients that keep requesting challenges without solving
		// them: within the rate limit above, a challenge farmer would otherwise
		// pay base difficulty forever. Each unsolved issuance past a small
		// allowance raises the work, capped at the ceiling; a successful
		// redemption resets this host+IP counter (core/pow/escalation.go).
		//
		// Escalation alone pinned at the ceiling means this client has
		// abandoned enough challenges that no amount of extra work can be
		// demanded anymore: a challenge farmer. Report it as a scoreboard
		// event, blocked past the waf.ip_behaviour.thresholds challenge_farm
		// rate (ReportEvent resolves host-level config, like pow_fail, not
		// paths: overlays). The predicate compares against base, not the
		// possibly WAF/anomaly-elevated difficulty, so only abandonment
		// itself triggers.
		if base+extra >= maxBits {
			s.metrics.Challenge("farm_detected")
			s.engine.ReportEvent(r.Context(), host, ip, core.EventChallengeFarm,
				fmt.Sprintf("extra_bits=%d", extra))
		}
		difficulty = min(difficulty+extra, maxBits)
		s.metrics.Challenge("escalated")
		s.log.Info("challenge difficulty escalated",
			"ip", ip, "host", host, "extra_bits", extra, "difficulty", difficulty)
	}

	// Under attack, issue store-free (stateless) challenges so a flood of new
	// clients stops writing an issuance record per request. Redemption accepts
	// both formats, so this can flip per request with no coordination.
	var ch *pow.Challenge
	var err error
	spec := pow.ProofSpec{Algorithm: pow.AlgorithmSHA256, Difficulty: difficulty}
	if dcfg.PoW.UsesArgon2ID() {
		iterations := dcfg.PoW.Argon2ID.BaseIterations
		if difficulty > base || attack.Level == attackmode.Elevated {
			iterations = dcfg.PoW.Argon2ID.MaxIterations
		}
		if attack.Level == attackmode.Attack {
			iterations = dcfg.PoW.Argon2ID.AttackIterationsCap
		}
		spec = pow.ProofSpec{Algorithm: pow.AlgorithmArgon2ID,
			MemoryKiB: dcfg.PoW.Argon2ID.MemoryKiB, Iterations: iterations}
	}
	issuedStateless := attack.Stateless
	if attack.Stateless {
		ch, err = s.pow.IssueStatelessWithSpec(host, ip, uri, spec, dcfg.PoW.NoScriptFallback)
	} else {
		ch, err = s.pow.IssueWithSpec(r.Context(), host, ip, uri,
			spec, dcfg.PoW.ChallengeTTL.Std(), dcfg.PoW.NoScriptFallback)
		if err != nil {
			// Stateful issuance is the only challenge-page operation that needs a
			// store write. If the store is unavailable, falling back to the
			// authenticated stateless format preserves the shipped fail-open
			// availability contract for new visitors instead of trapping every
			// unvouched client on a 503 until Redis/the store backend recovers.
			s.log.Warn("stateful challenge issuance failed; falling back to stateless",
				"host", host, "ip", ip, "err", err)
			ch, err = s.pow.IssueStatelessWithSpec(host, ip, uri, spec, dcfg.PoW.NoScriptFallback)
			if err == nil {
				issuedStateless = true
				s.metrics.Challenge("issued_stateless_fallback")
			}
		}
	}
	if errors.Is(err, pow.ErrStatelessURITooLong) {
		http.Error(w, "URI too long for challenge", http.StatusRequestURITooLong)
		return
	}
	if err != nil {
		s.log.Error("challenge issuance failed", "host", host, "ip", ip, "err", err)
		http.Error(w, "challenge unavailable", http.StatusServiceUnavailable)
		return
	}
	s.engine.AttackDetector().ChallengeIssued()
	// Always count "issued" so pre-existing dashboards/alerts keep seeing the
	// full issuance rate; additionally count "issued_stateless" so the split
	// between the two paths is visible during an attack.
	s.metrics.Challenge("issued")
	if issuedStateless {
		s.metrics.Challenge("issued_stateless")
	}

	// A struct, not map[string]any: the map encoder sorts keys and boxes every
	// value through interfaces on each of the many issuances per second this
	// path serves under load; the struct encoder does none of that. The renderer
	// streams Encoder output directly into the page, avoiding Marshal's returned
	// payload allocation.
	payload := &challengePayload{
		ChallengeID: ch.ID,
		Challenge:   ch.Challenge,
		Algorithm:   ch.Algorithm,
		Difficulty:  ch.Difficulty,
		MemoryKiB:   ch.MemoryKiB,
		Iterations:  ch.Iterations,
		Salt:        ch.Salt,
		PassURL:     PassPath,
	}
	if ch.Algorithm == pow.AlgorithmArgon2ID {
		payload.WorkerURL, payload.WASMURL = argonWorkerURL, argonWASMURL
	}
	refreshSeconds := ""
	if dcfg.PoW.NoScriptFallback {
		refreshSeconds = strconv.Itoa(int(s.pow.NoJSMinDelay/time.Second) + 1)
		payload.NoScriptFallback = true
		payload.NoScriptURL = PassPath + "?cid=" + ch.ID + "&nojs=1"
		payload.NoScriptWaitSeconds = int(s.pow.NoJSMinDelay / time.Second)
	}
	err = dcfg.PoW.CompiledChallengePage().RenderJSON(w, payload, dcfg.PoW.NoScriptFallback, refreshSeconds, ch.ID)
	if err != nil {
		s.log.Error("challenge render failed", "err", err)
	}
}

// handlePassSolve verifies a solved challenge posted by the page's JS and
// sets the signed token cookie.
func (s *Server) handlePassSolve(w http.ResponseWriter, r *http.Request) {
	// Only the challenge page's JSON request may reach redemption. A browser
	// can submit cross-site forms with simple content types, including text/plain
	// bodies shaped like JSON; letting those failures score would let another
	// site poison the visitor's IP reputation.
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"ok": false, "error": "Content-Type must be application/json"})
		return
	}
	var body struct {
		ChallengeID string `json:"challenge_id"`
		Nonce       string `json:"nonce"`
		Proof       string `json:"proof"`
		ElapsedMS   int64  `json:"elapsed_ms"`
	}
	if err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 4096), &body, json.RejectUnknownMembers(true)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "malformed request"})
		return
	}
	s.redeem(w, r, &pow.RedeemRequest{ChallengeID: body.ChallengeID, Nonce: body.Nonce, Proof: body.Proof}, body.ElapsedMS)
}

// handlePassNoJS is the meta-refresh fallback: no work was done, but the
// client demonstrably waited, which the domain opted into accepting.
func (s *Server) handlePassNoJS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("nojs") != "1" {
		http.Error(w, "missing solution", http.StatusBadRequest)
		return
	}
	s.redeem(w, r, &pow.RedeemRequest{ChallengeID: r.URL.Query().Get("cid"), NoJS: true}, 0)
}

// redeemFailReason maps a Redeem error onto the ring's failure vocabulary,
// one branch per exported pow error. The catch-all is ReasonRedeemInternal:
// everything unexported (store, key refresh) is Guardian failing rather than
// the client, which is exactly the set the handler answers with a 500.
func redeemFailReason(err error) string {
	switch {
	case errors.Is(err, pow.ErrBadSolution):
		return core.ReasonBadSolution
	case errors.Is(err, pow.ErrHostMismatch):
		return core.ReasonBindingMismatch
	case errors.Is(err, pow.ErrClientAddressMismatch):
		return core.ReasonBindingMismatch
	case errors.Is(err, pow.ErrChallengeUnknown):
		return core.ReasonChallengeGone
	case errors.Is(err, pow.ErrTooFast):
		return core.ReasonTooFast
	case errors.Is(err, pow.ErrNoJSDisabled):
		return core.ReasonNoJSDisabled
	default:
		return core.ReasonRedeemInternal
	}
}

func (s *Server) redeem(w http.ResponseWriter, r *http.Request, req *pow.RedeemRequest, elapsedMS int64) {
	host := headerOr(r, hdrHost, r.Host)
	ip := clientIP(r)
	cfg := s.engine.Config()
	dcfg := cfg.DomainFor(host)

	// Gate on PoWAnywhere, not PoW.Enabled: a domain may disable PoW at the
	// top level and enable it only for some paths, and those solves must
	// still redeem. The path itself is not in the solve request; the TTLs
	// callback below resolves it from the challenge record's stored URI.
	if s.pow == nil || !dcfg.PoWAnywhere() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "unavailable"})
		return
	}

	req.Host = host
	req.IP = ip
	req.UserAgent = headerOr(r, hdrUA, r.UserAgent())
	req.TokenTTL = dcfg.PoW.TokenTTL.Std()
	req.ChallengeTTL = dcfg.PoW.ChallengeTTL.Std()
	req.TTLs = func(uri string) (time.Duration, time.Duration) {
		pc := cfg.ConfigFor(host, uri)
		return pc.PoW.TokenTTL.Std(), pc.PoW.ChallengeTTL.Std()
	}
	asn := s.engine.OriginASN(ip)
	noJSRetryAfter := time.Second
	req.AcquireNoJS = func(uri string) error {
		limit := cfg.ConfigFor(host, uri).PoW.NoScriptRedemptionRateLimit
		exceeded, retryAfter := s.redemptionRateLimitExceeded("njsrl", host, ip, asn, limit)
		if exceeded {
			noJSRetryAfter = retryAfter
			return pow.ErrNoJSRateLimited
		}
		return nil
	}
	var argonStarted time.Time
	argonRetryAfter := time.Second
	req.AcquireArgon = func() error {
		live := s.engine.Config().Argon2Verifier
		for {
			current := s.argonInflight.Load()
			if current >= int64(live.MaxConcurrent) {
				s.metrics.ArgonVerifier("saturated", 0, current)
				return pow.ErrVerifierBusy
			}
			if s.argonInflight.CompareAndSwap(current, current+1) {
				break
			}
		}
		exceeded, retryAfter := s.redemptionRateLimitExceeded("argrl", host, ip, asn, live.VerificationRateLimit)
		if exceeded {
			s.argonInflight.Add(-1)
			s.metrics.ArgonVerifier("rate_limited", 0, s.argonInflight.Load())
			argonRetryAfter = retryAfter
			return pow.ErrVerifierRateLimited
		}
		argonStarted = time.Now()
		s.metrics.ArgonVerifier("started", 0, s.argonInflight.Load())
		return nil
	}
	req.ReleaseArgon = func() {
		elapsed := time.Since(argonStarted).Seconds()
		current := s.argonInflight.Add(-1)
		s.metrics.ArgonVerifier("completed", elapsed, current)
	}

	res, err := s.pow.Redeem(r.Context(), req)
	if err != nil {
		if errors.Is(err, pow.ErrNoJSRateLimited) {
			s.metrics.Challenge("nojs_rate_limited")
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(noJSRetryAfter)))
			http.Error(w, "too many no-JS redemption attempts", http.StatusTooManyRequests)
			return
		}
		if errors.Is(err, pow.ErrVerifierBusy) {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "challenge verifier busy"})
			return
		}
		if errors.Is(err, pow.ErrVerifierRateLimited) {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(argonRetryAfter)))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "too many verification attempts"})
			return
		}
		s.metrics.Challenge("failed")
		// The ring row and the per-reason counter keep what the funnel
		// counter drops: who failed, on which host, and why. Recorded on the
		// internal-error branch too, because the counter above already
		// includes it and they must agree; a burst of internal_error is a
		// store-trouble signal (alerted on as GuardianRedeemInternalErrors).
		reason := redeemFailReason(err)
		s.metrics.ChallengeFailure(strings.TrimPrefix(reason, "pow:"))
		s.engine.RecordRedeemFailure(host, ip, req.UserAgent, reason)
		status := http.StatusForbidden
		// What the client is told, which is not what the log is told. A
		// rejection names the pow sentinel it hit: static text about the
		// client's own request, and the whole point of telling it apart from a
		// bare failure. An internal error is Guardian failing, and its text
		// carries store addresses and key file paths, so the client gets a
		// fixed string and the detail goes to the log alone. This endpoint is
		// public (the Angie glue serves /__guardian/pass with auth_request
		// off), so whatever is returned here is world readable, which is the
		// same reason /readyz reports coarse reasons instead of probe errors.
		clientErr := err.Error()
		if reason == core.ReasonRedeemInternal {
			status = http.StatusInternalServerError
			clientErr = "challenge verification unavailable"
			s.log.Error("redeem failed", "host", host, "ip", ip, "err", err)
		} else {
			s.log.Info("redeem rejected", "host", host, "ip", ip, "nojs", req.NoJS, "err", err)
			// The no-JS fallback uses a public GET. Another site can make a
			// visitor's browser request any URL on it, so a failed no-JS redeem
			// cannot safely count against that visitor's IP. Keep the failure
			// row and metrics, but score only POSTed solutions.
			if !req.NoJS {
				evtype := core.EventPoWFail
				if reason == core.ReasonChallengeGone || reason == core.ReasonBindingMismatch ||
					reason == core.ReasonNoJSDisabled {
					evtype = core.EventTamper
				}
				s.engine.ReportEvent(r.Context(), host, ip, evtype, err.Error())
			}
		}
		if req.NoJS {
			http.Error(w, "challenge verification failed", status)
		} else {
			writeJSON(w, status, map[string]any{"ok": false, "error": clientErr})
		}
		return
	}
	if res.Outcome == pow.RedeemNetworkHandover {
		// The old challenge was authenticated, solved and atomically consumed,
		// but exact-address binding forbids minting a pass for this request. Send
		// the browser back through normal authorization: that path issues one
		// replacement challenge bound to the newly observed address and remains
		// covered by the existing issuance limits and escalation controls.
		retryURL := safeRedirect(res.RedirectURI)
		s.metrics.Challenge("network_handover")
		s.engine.AttackDetector().ChallengeRedeemed()
		s.engine.RecordNetworkHandover(host, ip, res.RedirectURI, req.UserAgent)
		s.log.Info("challenge network handover",
			"host", host, "issued_ip", res.IssuedIP, "ip", ip,
			"uri", res.RedirectURI, "nojs", req.NoJS)
		if req.NoJS {
			http.Redirect(w, r, retryURL, http.StatusSeeOther)
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"ok": false, "reason": "network_handover", "retry_url": retryURL,
		})
		return
	}
	if res.Outcome != pow.RedeemSolved {
		s.metrics.Challenge("failed")
		s.metrics.ChallengeFailure("internal_error")
		s.engine.RecordRedeemFailure(host, ip, req.UserAgent, core.ReasonRedeemInternal)
		s.log.Error("redeem returned unknown outcome", "host", host, "ip", ip, "outcome", res.Outcome)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "challenge verification unavailable"})
		return
	}

	s.metrics.Challenge("solved")
	s.engine.AttackDetector().ChallengeRedeemed()
	if res.SoftError != nil {
		// The token was minted despite a failed single-spend write (store
		// outage on the stateless path). Bounded by token binding; counted.
		s.metrics.Challenge("spent_cas_failed")
		s.log.Warn("stateless spend cas failed, token minted fail-open",
			"host", host, "ip", ip, "err", res.SoftError)
	}
	// Issue to redeem, measured here from the challenge's own authenticated
	// issued-at. This is NOT solve time: it includes page load, both network
	// legs and any time the tab spent backgrounded. Clamped at zero because a
	// challenge may have been issued by a peer instance whose clock runs ahead.
	var roundTripMS int64
	if !res.IssuedAt.IsZero() {
		roundTripMS = max(0, time.Since(res.IssuedAt).Milliseconds())
	}
	// elapsed_ms is browser telemetry, not authenticated challenge state: a
	// client cannot have hashed for longer than its challenge existed, so bound
	// it by our own measurement plus the slack the stateless path is already
	// verified with. An impossible value is dropped to "not reported" and
	// counted, so a forged one is visible rather than silently averaged in.
	// (The previous bound was the challenge lifetime, which at the 30m default
	// let a client claim almost anything.)
	if elapsedMS > roundTripMS+pow.ClockSkewAllowance.Milliseconds() {
		s.metrics.Challenge("solve_time_implausible")
		elapsedMS = 0
	}
	if elapsedMS > 0 {
		s.metrics.SolveTime(dcfg.MetricLabel(), float64(elapsedMS)/1000)
	}
	// Recorded in the recent ring so a slow proof of work is attributable to
	// the host, path, IP and User-Agent that paid it. No store write.
	s.engine.RecordSolve(core.SolveRecord{
		Host: host, IP: ip, URI: res.RedirectURI, UA: req.UserAgent,
		SolveMS: elapsedMS, RoundTripMS: roundTripMS,
		Algorithm: string(res.Algorithm), Bits: res.Difficulty,
		MemoryKiB: res.MemoryKiB, Iterations: res.Iterations, NoJS: req.NoJS,
	})
	s.log.Info("challenge solved",
		"host", host, "ip", ip, "nojs", req.NoJS, "elapsed_ms", elapsedMS,
		"round_trip_ms", roundTripMS, "algorithm", res.Algorithm,
		"bits", res.Difficulty, "memory_kib", res.MemoryKiB, "iterations", res.Iterations)
	// Secure by default; dropped only when Angie says the client connection is
	// plain http (X-Guardian-Proto, $scheme), because a browser will not send
	// a Secure cookie back over http and the client would loop on the
	// challenge forever. An absent header means Secure stays on.
	http.SetCookie(w, &http.Cookie{
		Name:     pow.CookieName,
		Value:    res.Token,
		Path:     "/",
		MaxAge:   int(res.TokenTTL.Seconds()),
		HttpOnly: true,
		Secure:   r.Header.Get(hdrProto) != "http",
		SameSite: http.SameSiteLaxMode,
	})
	if req.NoJS {
		http.Redirect(w, r, safeRedirect(res.RedirectURI), http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) rateLimitExceeded(prefix, host, ip string, limit core.Rate) bool {
	return s.rateLimitExceededAt(prefix, host, ip, limit, time.Now())
}

func (s *Server) rateLimitExceededAt(prefix, host, ip string, limit core.Rate, now time.Time) bool {
	window := max(limit.Per, time.Second)
	windowSeconds := int64(window / time.Second)
	var b strings.Builder
	b.Grow(len(prefix) + len(host) + len(ip) + 32)
	b.WriteString(prefix)
	b.WriteByte(':')
	b.WriteString(strings.ToLower(host))
	b.WriteByte(':')
	b.WriteString(ip)
	b.WriteByte(':')
	b.WriteString(strconv.FormatInt(now.Unix()/windowSeconds, 10))
	return int(s.counters.Incr(b.String(), 2*window)) > limit.Count
}

func (s *Server) redemptionRateLimitExceeded(prefix, host, ip string, asn uint32, limit core.Rate) (bool, time.Duration) {
	return s.redemptionRateLimitExceededAt(prefix, host, ip, asn, limit, time.Now())
}

func (s *Server) redemptionRateLimitExceededAt(prefix, host, ip string, asn uint32, limit core.Rate, now time.Time) (bool, time.Duration) {
	ipExceeded := s.rateLimitExceededAt(prefix+":ip", host, ip, limit, now)
	asnExceeded := false
	if asn != 0 {
		asnExceeded = s.rateLimitExceededAt(prefix+":asn", host, strconv.FormatUint(uint64(asn), 10), limit, now)
	}
	if !ipExceeded && !asnExceeded {
		return false, 0
	}
	windowSeconds := int64(max(limit.Per, time.Second) / time.Second)
	remainingSeconds := windowSeconds - now.Unix()%windowSeconds
	return true, time.Duration(remainingSeconds) * time.Second
}

func retryAfterSeconds(d time.Duration) int {
	return max(1, int((d+time.Second-1)/time.Second))
}

func (s *Server) handleDenied(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	securityHeaders(w, cspStatic, frameSameOrigin)
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(s.deniedHTML)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	securityHeaders(w, "", "")
	_, _ = w.Write([]byte("ok\n"))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	// No CSP: a JSON body is never a document. nosniff is what stops a browser
	// from rendering one as HTML anyway.
	securityHeaders(w, "", "")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}

// safeRedirect confines post-challenge redirects to same-site paths.
//
// The leading "//" and "/\" forms are the well-known scheme-relative spellings.
// The control characters are the less obvious half: the WHATWG URL parser
// strips every ASCII tab, CR and LF from a URL BEFORE parsing it, so
// "/<TAB>/host" reaches the parser as "//host" and is scheme-relative after
// all. Rejecting them here, rather than after the prefix checks, is what keeps
// the two rules from being separable.
//
// CR and LF are already neutralised downstream by Go's header writer, which
// rewrites them as spaces, and Angie rejects all three in the request line long
// before that, so tab via a direct probe is the only one that could reach a
// client today. All three are refused anyway: this function is the one whose
// job is confining the redirect, and it should not depend on two other layers
// being correct.
func safeRedirect(uri string) string {
	if uri == "" || uri[0] != '/' || strings.HasPrefix(uri, "//") || strings.HasPrefix(uri, "/\\") ||
		strings.ContainsAny(uri, "\t\r\n") {
		return "/"
	}
	return uri
}

func headerOr(r *http.Request, name, fallback string) string {
	if v := r.Header.Get(name); v != "" {
		return v
	}
	return fallback
}

func stripPort(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// clientIP is headerOr for the client address with a lazily evaluated fallback:
// stripPort allocates an error for an address carrying no port, and behind the
// glue the header is always set, so the fallback must not run per request.
func clientIP(r *http.Request) string {
	if v := r.Header.Get(hdrIP); v != "" {
		return v
	}
	return stripPort(r.RemoteAddr)
}
