# Troubleshooting

## Slow clients or HTTP/2 resets consume Angie resources

Guardian metrics may remain quiet because incomplete TLS and HTTP requests
have not reached `auth_request` yet. Confirm the active Angie version/modules,
its connection and SSL counters, process file-descriptor limit, and whether the
two optional Angie hardening snippets are included at the correct scopes. Then run:

```sh
angie -t
make e2e-angie-soak ANGIE_HARDENING_SOAK_DURATION=5m
```

Do not "fix" Angie overload by rate-limiting `/__guardian/auth` or mapping a
local Angie rejection to Guardian's fail-open location. Use the ownership and
exception checklist in [Angie Server Hardening](/guide/angie-hardening).

Symptoms you're most likely to hit, and what causes them. Most are
configuration or environment issues, not bugs.

## Visitors get the stock Angie 401 page instead of the challenge

The browser shows Angie's built-in `401 Unauthorized` page, a bare heading over
the server signature, where the interstitial should be. Nothing looks wrong on
the Guardian side: a challenge is decided and logged for every one of those
requests, and the dashboard's Recent decisions table fills up with them.

```
level=INFO msg=decision action=challenge reason=pow:no_token host=example.com ...
```

**Cause:** the `error_page 401 = @guardian_challenge;` mapping is not in effect
in the location that handled the request, so Angie serves the auth subrequest's
`401` itself. Almost always this is `error_page` inheritance, which is
all-or-nothing per level rather than per status code: a `location /` that sets
`error_page 404 /404.html;` for its own missing pages silently drops the `401`
and `403` mappings it never mentions. Protection is unaffected; only the styled
page is lost.

**Fix:** include `angie-guardian-location.conf` again inside that location,
alongside its own error-page rules, and keep the server-scope include for
everything else.
[A location with its own error_page](/guide/angie#a-location-with-its-own-error-page-loses-the-styled-diversion)
has the full example, the nested-location rule, and the ordering caveat for
`403`.

**Confirm it from the metrics before touching the vhost.** `issued` is counted
at the interstitial hop, and Angie fetches that page itself while serving the
`401`, so a client cannot skip it. Challenge decisions without matching
issuances mean the diversion is not arriving:

```sh
curl -s localhost:8072/metrics \
  | grep -E 'decisions_total.*action="challenge"|challenges_total.*outcome="issued"'
```

A climbing decision counter beside a flat `issued` counter is this bug (add the
bearer token if you set `admin.metrics_auth`). Refusals do not muddy the
comparison: they are recorded with action `refuse`, not `challenge`.

Reproducing it with `curl` needs one header, because a bare `curl` is
[refused a challenge by design](#legitimate-visitors-get-challenged-or-blocked)
and answers `403`:

```sh
curl -si -H 'Accept: text/html' https://example.com/ | head -1   # expect 200
```

## The challenge page reloads forever

A browser solves the proof-of-work, gets redirected, and lands right back on
the interstitial, in a loop.

**Cause:** the token cookie is being set `Secure` but the client connection is
plain HTTP, so the browser refuses to store it and arrives at the next request
still unvouched. Guardian sets the cookie `Secure` by default and only drops it
when Angie tells it the connection is plain HTTP.

**Fix:** make sure Angie passes the scheme through. The solution endpoint must
carry `X-Guardian-Proto: $scheme` (it's in the shipped
[`deploy/angie-guardian.conf`](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/angie-guardian.conf)). If you serve the site over plain HTTP on purpose,
that header lets Guardian drop `Secure` so the cookie sticks; if you serve
HTTPS, the header should be `https` and the loop shouldn't happen. Terminating
TLS upstream? Ensure `$scheme` reflects the *client's* scheme, not the
Angie→backend hop.

## The challenge page says "Solver error"

The interstitial renders, but instead of counting hashes the status line
reports "Solver error" and asks for a reload (depending on the browser's
worker-blocking behaviour it may instead sit at "Starting…" forever). The
browser console shows a Content-Security-Policy violation like:

```
Content-Security-Policy: The page's settings blocked a worker script
(worker-src) at blob:https://example.com/... from being executed because it
violates the following directive: "script-src 'unsafe-inline' 'self'"
```

**Cause:** the site's CSP is being applied to the challenge page. SHA-256 uses
a `blob:` worker; Argon2id uses same-origin worker/runtime/WASM assets. A normal
site policy (rightly) need not allow either. In Angie, a server-level
`add_header Content-Security-Policy ...` in
the vhost is inherited by every location that defines no `add_header` of its
own, so it lands on the interstitial when the challenge location does not set
headers itself. This happens with a [`deploy/angie-guardian.conf`](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/angie-guardian.conf) copied before
the snippet set a location CSP, or with hand-written glue.

**Fix:** update `/etc/angie/angie-guardian.conf` to the current shipped
snippet (versioned with the release archive) and reload Angie: it gives
`@guardian_challenge` and `@guardian_denied` their own page-fitted
`Content-Security-Policy`, which also stops the vhost's server-level headers
from being inherited there. The site-wide CSP needs no change; with
hand-written glue, add the same `add_header` line to your challenge location.
Do **not** fix it by adding `worker-src blob:` to the site-wide policy: that
weakens the whole site for one internal page.

For Argon2id, also confirm that the current snippet's public
`/__guardian/assets/` location exists and that the worker, runtime, and WASM
requests return 200 with `Cache-Control: public, max-age=31536000, immutable`.
On the host, confirm that the three matching files exist under
`/usr/share/guardian/assets/` (or under the directory configured by the
snippet's `alias`). Missing files here are an Angie static-file deployment
problem, not an Argon2id verifier problem in `guardiand`.

If the vhost sets other server-wide headers (`Strict-Transport-Security` is the
one that matters), re-add them in those two locations; see
[Site security headers and the challenge page](/guide/angie#site-security-headers-and-the-challenge-page).
A CDN or proxy in front of Angie that injects a CSP onto every response causes
the same symptom; exempt the interstitial there.

## A solved challenge is rejected ("challenge verification failed")

A visitor hashes the puzzle, submits it, and is refused instead of let through.
Usually a single page refresh fixes it, which is what makes this one easy to
dismiss as a fluke.

**Diagnosis first.** The proof-of-work funnel counts these as `failed` without
saying why. The reason is in the recent activity feed:

```sh
curl -s -H "Authorization: Bearer $TOKEN" \
  "$A/admin/decisions?action=redeem_fail&limit=20"
```

or filter the dashboard's decision feed to action `redeem_fail`. Each row names
the host, IP, User-Agent and one of these reasons:

| Reason | What happened |
|---|---|
| `pow:binding_mismatch` | The authenticated challenge belongs to a different host, or the address changed on the work-free no-JS path. |
| `pow:unknown_challenge` | Unknown, expired or already spent: the solve took longer than `pow.challenge_ttl`, a backgrounded tab let it rot, the same challenge was submitted twice, or the ID was forged. |
| `pow:bad_solution` | The nonce does not meet the required difficulty. A real browser solver does not produce these; a bot posting garbage does. |
| `pow:too_fast`, `pow:nojs_disabled` | Only reachable on the no-JS meta-refresh path. |
| `pow:internal_error` | Guardian failing, not the client (store or key-refresh trouble). A burst is worth investigating on its own. |

An IP change after issuance is recovered separately for submitted proofs.
Guardian verifies the proof first, consumes the old challenge, mints no pass,
and sends the browser through one fresh challenge bound to the new exact
address. The dashboard and admin feed show `redeem_retry` /
`pow:network_handover`, and Prometheus counts
`guardian_challenges_total{outcome="network_handover"}`. This path does not
score `tamper`; an invalid proof or a replay still follows the ordinary failure
path. A stateless handover requires the shared spent-marker write, so a store
outage cannot turn it into an unlimited cross-replica retry.

The visitor briefly sees **Network changed; restarting verification…** and
does not need to refresh manually. At `info` log level, the corresponding
`challenge network handover` entry includes the issuing address, newly observed
address, host and original URI for diagnosis.

The no-JS fallback has no submitted proof to validate, so an address change on
that work-free path does not qualify for handover recovery and remains a
binding mismatch. Refreshing issues a challenge for the current address.

The binding deliberately remains an exact address, not a `/24` or `/64`.
Automatic recovery handles VPN reassignment, mobile handover, CGNAT rebalancing
and IPv4/IPv6 racing without letting another host in the same subnet redeem the
original challenge.

If instead you see a steady stream of `pow:bad_solution` from many IPs, that is
not a false positive: it is a bot that fetches challenges and posts junk. The
`pow_fail` threshold blocks those on its own.

## Legitimate visitors get challenged or blocked

**A shared source IP (office NAT, corporate proxy) gets blocked.** Behavioural
blocks are per-IP, so one bad actor behind a NAT can score a block that hits
everyone sharing that egress. Inspect the block reason and tune the relevant
behaviour threshold, or remove an erroneous block through the admin API.
`allowlist.ips` exempts PoW only; it does not disable scoring or existing bans.

**A search crawler is challenged or denied.** Check whether the effective
domain and path enable its preset, then inspect the decision reason and
`pow_exemption`. A `verified_bot:<name>` exemption confirms identity. An
active ban or deny rule can still reject the request. For crawlers with
refreshed address lists, check **Crawler feeds** under **IP intelligence** or
`GET /admin/intel`. For reverse-DNS presets, check the source IP's PTR and
forward lookup against the configured domains. See
[Bots, GeoIP & Reputation](/guide/bots-ip-intel).

**`/robots.txt` serves the interstitial instead of the file.** With
`pow.mode: always` every unvouched request is challenged, and a crawler cannot
solve one, so it never reads your `Disallow` rules (including the ones steering
it away from honeypot traps). Exempt the file fleet-wide with a
[per-path overlay](/reference/configuration#per-path-overrides-domains-host-paths)
under `defaults`, which leaves blocks, GeoIP and the WAF in place:

```yaml
defaults:
  paths:
    "/robots.txt": { pow: { enabled: false } }
```

**Everyone is challenged too aggressively.** If `pow.mode: always`, every
unvouched request is challenged once per `token_ttl`. Lower `base_difficulty`
or switch to `pow.mode: suspicion` (disables the catch-all; explicit anomaly,
WAF, GeoIP, and reputation challenge policies still apply); see
[Configuration](/guide/configuration).

**A visitor is challenged in a loop even though they hold a cookie.** The
reason names which check the token failed, or that no challenge was issued at
all, so you can tell this from the server side without a browser capture. Read
it from
`GET /admin/decisions?reason=pow`, the dashboard's Recent decisions table, the
`X-Guardian-Reason` response header, or the JSON decision log.

| `reason` | What it means | Where to look |
|---|---|---|
| `pow:no_token` | No `guardian_token` cookie arrived at all. | The client is fetching anonymously, or the cookie never reached Guardian: check that Angie relays it with `proxy_set_header X-Guardian-Cookie $http_cookie`. |
| `pow:unchallengeable` | No cookie arrived **and** Guardian classified the request as unable to complete a challenge, so none was issued. Recorded with action `refuse`, not `challenge`. Only a token-failure reason is replaced this way: a WAF, anomaly, GeoIP or reputation challenge aimed at the same client is also refused but keeps its own reason. | Expected, and usually benign: an `<img>`, an API client, or the browser's own favicon service. Not a token problem, so do not go looking for one. If recurring volume bothers you rather than the decision, give the polled path a [`pow: { enabled: false }` overlay](/reference/configuration#per-path-overrides-domains-host-paths) so the real file is served and cached. |
| `pow:token_expired` | Past the token's `exp` or this path's `token_ttl`. | Check the configured TTL, [per-path overrides](/reference/configuration#per-path-overrides-domains-host-paths) and verifier clock. |
| `pow:token_binding` | Correctly signed and in date, but bound to another host or client. | Tokens bind to host + IP + User-Agent. Expect this from a visitor whose egress IP changes (mobile, CGNAT, a VPN toggling) or across two hostnames of the same site. Persistent and site-wide means the client IP Guardian sees is not stable: check `proxy_set_header X-Guardian-IP` and any proxy in front of Angie. |
| `pow:token_underdifficulty` | Real token, solved at fewer bits than this path demands. | A per-path `base_difficulty` higher than where the visitor earned their token. Expected on entering a stricter path; they solve once more and continue. |
| `pow:token_invalid` | Did not parse or verify under any live signing key. | An empty, truncated, or mangled cookie; a token from another deployment; a signing key that rotated out; or an issuer clock ahead of the verifier, leaving `nbf` in the future. If it appears fleet-wide after a restart or rotation, see [Tokens rejected across replicas / after a restart](#tokens-rejected-across-replicas-after-a-restart). |

All six collapse to the single `pow` category in `guardian_decisions_total`,
so they cost no extra Prometheus series and existing `pow` alerts keep
matching. `pow:unchallengeable` does carry a distinct `action` label value
(`refuse`), which is the point: a challenge that was never issued should not be
counted as one. Alerts that count challenges should exclude
`action="refuse"`.

### Browser challenge refusals and frames

- **An image, stylesheet or `fetch()` gets `403`.** Guardian withholds the
  interstitial from subresources that need a challenge
  (`subresource_refused`). If a page navigation shows this outcome, check
  whether a proxy rewrites `Sec-Fetch-Dest`.
- **curl or a feed reader gets `403`.** When Fetch metadata leaves the
  request type unclear, Guardian looks for `text/html` or `text/*` in a
  valid `Accept` header (`accept_heuristic_refused`). To test the challenge,
  [make an HTML request](/guide/getting-started#_4-verify-and-enable-protection).
  If a static file is fetched repeatedly, disable PoW on that path so it can
  be served and cached.
- **`frame_unscored` is rising.** Some frames get progressively harder
  challenges without adding to `challenge_farm`. Check for embedded login
  or SSO redirects before treating this metric as evidence of abuse.

These outcomes appear in `guardian_challenges_total`. A refusal is recorded
with action `refuse` and keeps the policy reason that triggered it, or uses
`pow:unchallengeable` for the default challenge.

Subresource and frame checks need Fetch metadata. Without it, as on plain
HTTP outside localhost, the `Accept` fallback can refuse a real navigation.
Set `pow: { refuse_unchallengeable: false }` for the affected domain or path.
Keep request headers intact so the
[auth and challenge handlers agree](/guide/angie#what-the-two-hops-relay).

## "Guardian is down but the site still works"

This is **fail-open** working as designed. When guardiand is unreachable, Angie's
internal auth location converts its own upstream error to `204`, so
`auth_request` allows the request and Angie resumes the vhost's original
static, FastCGI, or proxy handler. The site stays up; it is just unprotected
until Guardian returns.

**Don't mistake this for health.** Alert on it: watch the systemd unit
(`Type=notify` marks the service failed if it wedges), the `/metrics` endpoint,
and store connectivity via `guardian_store_up`. [`deploy/alerts.yaml`](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/alerts.yaml) ships the
rules; see [Alerting](/guide/production#alerting). During an attack, use the
[incident runbook](/guide/ddos-incident-runbook) to distinguish protection
fail-open from an application error and to apply a verified rollback.

To verify fail-open is wired correctly, stop guardiand and confirm the site
still serves. If it returns 500 instead, check the 5xx `error_page` and
`@guardian_fail_open` target in [`deploy/angie-guardian.conf`](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/angie-guardian.conf). To deliberately
fail closed, comment out that `error_page`; you may then also comment out the
unused named location, but removing only the still-referenced target makes the
Angie configuration invalid.

## `/readyz` says degraded

`/readyz` returns `503` only when **store** readiness is not established. The
process is still serving: Guardian [fails open](/guide/threat-model), so traffic
keeps flowing while single-spend, behavioural scoreboards and blocks are not
working. `/healthz` staying `200` in this state is correct, not a bug.

The body carries one of four coarse reasons:

| `reason` | What to do |
|---|---|
| `store probe pending` | The daemon just started and no probe has completed. Give it a few seconds. |
| `store probe unavailable` | No probe is attached. This is a wiring fault, not a store fault, and should not happen with a configured `admin.listen`. |
| `store probe failed` | The write/read-back round trip failed. This is the real one. |
| `store probe stale` | No probe completed for three intervals. The probe loop is wedged; treat the store as down and check for a hung backend. |

The reason is deliberately coarse: `/readyz` is unauthenticated and raw backend
errors can carry addresses, DSN credentials and filesystem paths. For the
detail, read the log (guardiand logs one `store probe failed` warning per
transition, not per tick) or the `health.store.error` field of the token-guarded
[`GET /admin/stats`](/reference/admin-api#get-admin-stats):

```sh
curl -s -H "Authorization: Bearer $TOKEN" localhost:8072/admin/stats \
  | jq .health.store
```

Common causes, in the order worth checking:

- **Redis/Valkey unreachable**: wrong `store.addr`, a firewall, or the server
  simply down. The raw error usually says so verbatim.
- **Disk full or read-only filesystem** on a `pebble`/`buntdb` backend. The
  probe writes *and reads back*, so a backend that accepts writes and silently
  loses them fails here even though a ping would pass.
- **Permissions** on `store.path` after a unit or user change.

A degraded nftables sink or a raised attack posture appear in the `/readyz` body
but never change the status code: both are still protecting traffic. If the
`enforcement` block shows an unhealthy sink, see
[Block Enforcement Offload](/guide/block-offload).

## Admin API returns 401

The bearer token doesn't match. Precedence, highest first:

1. `admin.token` in `guardian.yaml` (or the `ADMIN_TOKEN` env var),
2. the persistent `admin.token_file` (auto-generated `0600` on first start),
3. for a **loopback** admin bind only, an ephemeral token minted per start and
   printed in the startup log.

If you set none of these and bound `admin.listen` to a **non-loopback** address,
guardiand refuses to start (it will not expose an unauthenticated admin API).
Using `token_file`? The live token is whatever's in the file, not what the YAML
says. Check the startup log line `admin token loaded`/`generated`.

## Config edit didn't take effect

Run `guardiand -t` to validate the file. Use `sudo guardianctl reload --check`
to see which edits require a restart. A rejected reload leaves the running
configuration active. See [Hot reload](/guide/configuration#hot-reload).

## Challenge issuance is slow / the store can't keep up

If challenge issuance slows and store operation latency rises, check the
rate of new clients. Each normal issue writes to the store. Async Pebble
can handle more writes than synchronous Pebble on the
[reference benchmark](/guide/load-testing#benchmark-results).

Use `pow.mode: suspicion` if the site can challenge selectively. During a
flood, [attack mode](/guide/attack-mode) can issue stateless challenges.
See [Choosing a store backend](/guide/production#choosing-a-store-backend).

## Tokens rejected across replicas / after a restart

Check recent decisions for `pow:token_invalid` or `pow:token_expired`.

- Verify that all replicas use the same `signing_key_file` and
  `previous_key_dir`, and that those paths survive container replacement.
- Check clock synchronisation. Skew can make a token appear invalid or expired.
- After rotation, confirm each replica can read the shared keys and acquire
  the rotation lock. See [Key rotation](/guide/production#key-rotation) for
  the retired-key verification window.
