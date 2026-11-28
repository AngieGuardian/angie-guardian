# Configuration

Guardian reads a single YAML file (`guardian.yaml`). Per-domain settings are
merged **field-by-field** over `defaults`: a domain only names what it
changes. Unknown hosts fall back to `defaults`.

This page covers the concepts; the
[Configuration Options reference](/reference/configuration) lists every field
with its default.

## The per-domain model

```yaml
domains:
  # HTML site behind PHP/Node: all Guardian layers, PoW + the URI/header
  # WAF (request bodies never reach Guardian; payload validation stays with
  # the backend). Difficulty takes quarter steps: 5.25 is exactly 2x the
  # work of 5 (see the difficulty table below).
  example.com:
    pow: { enabled: true, base_difficulty: 5.25 }   # token_ttl inherits 7d
    # Honeypot: no generic trap path is safe to copy (one hit persistently
    # blocks the source IP when ip_behaviour is on). Invent a path specific
    # to YOUR site that nothing links to, then enable:
    # waf: { honeypot: { enabled: true, paths: [ "/your-own-trap/" ] } }

  # API host: WAF only, no interstitial a machine client can't solve. With
  # PoW off, challenge-action rules degrade to deny (nothing to challenge
  # with); append API rules and disable selected shared IDs if that is too blunt.
  api.example.com:
    pow: { enabled: false }

  # Static assets: no PoW, no behavioural scoring. WAF rules still
  # apply from defaults; disable matching or selected IDs for a minimal policy.
  static.example.com:
    pow: { enabled: false }
    waf: { ip_behaviour: { enabled: false } }

  # Disable the catch-all challenge. Requests below the anomaly threshold are
  # not challenged by this policy. Requires a trained model.
  shop.example.com:
    pow: { enabled: true, mode: suspicion, base_difficulty: 5, max_difficulty: 6 }
    waf:
      anomaly: { enabled: true, model: /etc/guardian/model.json,
                 challenge_at: 0.5, deny_at: 0.85 }
```

For a non-enforcing rollout, add `observe_only: true` to the anomaly settings,
tune the thresholds from `guardian_anomaly_score`, then remove it or set it to
`false`.

See [Customize the challenge page](/guide/pow-algorithms#customize-the-challenge-page)
for site-specific wording and progress-bar settings.

## Per-path overrides

When a site and its machine endpoints share one host, a domain entry can scope
supported settings to individual paths or prefixes with a `paths` map. The
most specific key wins, and matching uses the percent-decoded path:

```yaml
domains:
  example.com:
    pow: { enabled: true }
    paths:
      "/api/v1/":
        pow: { enabled: false }   # no interstitial; the WAF stays on, but
                                  # challenge-action rules degrade to deny here
      "/account/login":
        pow: { base_difficulty: 6 }
```

The same map under `defaults` is fleet-wide: every domain and every unknown
host inherits it, merged over that domain's own settings. That is the place
for files a crawler must be able to fetch but can never solve a challenge for:

```yaml
defaults:
  pow: { enabled: true }
  paths:
    "/robots.txt": { pow: { enabled: false } }
    "/sitemap.xml": { pow: { enabled: false } }
    "/favicon.ico": { pow: { enabled: false } }
    "/favicon.svg": { pow: { enabled: false } }
    "/apple-touch-icon.png": { pow: { enabled: false } }
    "/apple-touch-icon-precomposed.png": { pow: { enabled: false } }
    "/manifest.json": { pow: { enabled: false } }
    "/manifest.webmanifest": { pow: { enabled: false } }
    "/site.webmanifest": { pow: { enabled: false } }
```

Exempt `/robots.txt` so crawlers can read its `Disallow` rules, including
[honeypot](/reference/configuration#waf-honeypot) exclusions. Exempt the sitemap
it advertises and each child sitemap listed in the index. Use your site's exact
URLs, such as `/wp-sitemap.xml` for WordPress or `/sitemap_index.xml` for Yoast.
List any additional icon or manifest URLs individually.

Blocks, GeoIP, reputation and WAF checks still apply. `allowlist.paths` also
suppresses challenge-only WAF matches, even with PoW disabled. To override an
inherited entry on one host, use the same key in that host's `paths`.

See [per-path overrides](/reference/configuration#per-path-overrides-domains-host-paths)
in the reference for the exact matching and inheritance rules.

## Header-based PoW exemptions

Set `pow.header_exemptions` under defaults, a domain or a path overlay. A
matching header skips PoW challenges from all stages. Denies, blocks and
overload shedding still apply.

```yaml
domains:
  example.com:
    pow: { enabled: true }
    paths:
      "/api/v1/":
        pow:
          header_exemptions:
            - { header: Authorization, prefix: "Bearer ", require_value: true, max_length: 2048 }
            - { header: X-API-Key, require_value: true, max_length: 256 }
```

The default matcher checks only header format. Authenticate credentials cheaply
in the backend and limit the rate and concurrency of invalid attempts.

For compatible Ed25519 JWTs, `jwt_eddsa` verifies signatures and claims locally.
The application still handles authorization and quotas. See the
[header exemption reference](/reference/configuration#header-based-pow-exemptions)
for key setup and validation rules.

## WAF rules

WAF rules match the request line and headers.

1. Install the [starter rules file](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/rules-common.yaml)
   at `/etc/guardian/rules.d/common.yaml`.
2. Enable matching and list the file in `guardian.yaml`.

   ```yaml
   defaults:
     waf:
       rules:
         enabled: true
         files: [ /etc/guardian/rules.d/common.yaml ]
   ```
3. Validate with `guardiand -config guardian.yaml -t`.

The first matching rule wins. PoW-exempt requests skip challenge rules. Put
narrow `allow` rules before the broader rules they override. A WAF `allow`
ends evaluation after earlier denylist, deny-intel, active-block and honeypot
checks. Rule decisions report `waf:<id>` in response headers and logs. See the
[WAF rules reference](/reference/configuration#waf-rules) for rule syntax.

Guardian evaluates default files first, including for unknown hosts, then
domain files and matching path files. Rule order within each file is preserved.

- Add `files` to append rules for a domain or path.
- Set `enabled: false` to turn off rule matching for that scope.
- Use `disabled_ids` to skip individual rules, including a shared deny or block
  that would match before a later `allow`.

Each effective set must have unique file paths and rule IDs.

### Per-scope rule exclusions (`disabled_ids`)

This example skips the starter set's `wp-cms-probe` rule on a WordPress host.

```yaml
defaults:
  waf:
    rules:
      enabled: true
      files: [ /etc/guardian/rules.d/common.yaml ]

domains:
  wordpress.example.com:
    waf:
      rules:
        disabled_ids: [ wp-cms-probe ]
```

Omit `disabled_ids` to inherit exclusions, use `[]` to clear them, or list
every ID you want excluded. IDs must be unique, case-sensitive matches in the
scope's rule files, even when matching is off.

See the [complete example](/examples#waf-rules-shared-protection-with-domain-additions)
or inspect effective files and exclusions with
[`GET /admin/config`](/reference/admin-api#get-admin-config).

Guardian watches rule files and keeps the previous rules if an edit fails
validation. For changes to `guardian.yaml`, reload with SIGHUP or
`POST /admin/reload`. Before deleting or renaming an excluded rule, remove its
ID from `disabled_ids` and reload successfully, then edit the rule file.

## Validating a config

`-t` validates a config without starting the daemon (like `angie -t`): YAML
syntax, unknown fields and semantic checks, plus every startup-required local
artifact (WAF rules, anomaly models, GeoIP databases, file-based reputation
feeds). Listener `host:port` syntax and the non-loopback admin-token
requirement are checked here too, so a config cannot pass preflight and then
fail that policy during restart. It exits `0` and `ok` when valid, `1` and the
reason when not; remote URL feeds remain non-blocking.

```sh
./guardiand -config guardian.yaml -t
```

Output on a valid config:

```
config guardian.yaml: ok
```

...or, on a bad config:

```
config guardian.yaml: FAILED
config guardian.yaml: store.backend must be memory, buntdb, pebble or redis, got "etcd"
```

## base_difficulty and max_difficulty

For SHA-256, `base_difficulty` (default `5`) sets the starting work and
`max_difficulty` (default `6`) caps it during normal operation. Use quarter
steps. Each `+0.25` doubles expected work, so `+1` multiplies it by 16.
[Attack mode](/guide/attack-mode#fleet-wide-difficulty-raise) can raise both
values up to `attack_mode.effects.difficulty_cap` (default `7`).
For Argon2id tuning, see [Proof-of-work algorithms](/guide/pow-algorithms).

| Trigger | Difficulty |
| --- | --- |
| Default challenge (`mode: always`) | Starts at `base_difficulty`. |
| WAF `challenge` rule | Starts at `base_difficulty + 1`, capped at `max_difficulty`. |
| Anomaly challenge | Scales from base to max with the anomaly score. Requires a trained model. |

An issued challenge stays valid for `challenge_ttl` (default `30m`). A solve
earns a cookie valid for `token_ttl` (default `7d`).

**Repeated unsolved challenges.** Per host and IP, the first four issuances
add no extra work. Every two further issuances add `0.25`, up to the ceiling.
A solve resets the counter, which expires after `challenge_ttl`. Once unsolved
issuances alone drive the difficulty to the ceiling, they count toward
`waf.ip_behaviour.thresholds.challenge_farm` (default `80/h`, `off` disables
blocking for this event).

For bare `403` responses, framed challenges and
`pow.refuse_unchallengeable`, see
[Browser challenge troubleshooting](/guide/troubleshooting#browser-challenge-refusals-and-frames).

### Measured SHA-256 solve times and recommended values

For SHA-256, the interstitial solves in parallel web workers (up to 8) with a pure-JS
SHA-256. Measured throughput in Chrome on a fast desktop is ~1.1 million
hashes/s per worker, ~9 MH/s with 8 workers; scale down for weaker devices.
For comparison, a native (Go) solver does ~7.6 MH/s **per core**, so a bot
pays the same order of work a real browser does.

The browser matters as much as the hardware: on one 48-thread desktop,
Firefox 153 measures ~0.55 MH/s per worker (~4.4 MH/s at the 8-worker cap)
against Chrome 151's ~0.96 MH/s (~7.7 MH/s), the same silicon 1.75x apart.
Read the table below by hash rate, not device name: a fast desktop running
Firefox lands between the desktop and laptop columns, so tuning off the
desktop column alone understates what most visitors actually pay.

Expected (mean) solve times by device class:

| difficulty | bits | expected hashes | desktop (9 MH/s) | laptop (3 MH/s) | phone (1 MH/s) |
|-----------:|-----:|----------------:|-----------------:|----------------:|---------------:|
| 4.0        | 16   | 66 k            | 0.01 s           | 0.02 s          | 0.07 s         |
| 4.5        | 18   | 262 k           | 0.03 s           | 0.09 s          | 0.26 s         |
| 5.0        | 20   | 1.0 M           | 0.12 s           | 0.35 s          | 1.0 s          |
| 5.25       | 21   | 2.1 M           | 0.23 s           | 0.7 s           | 2.1 s          |
| 5.5        | 22   | 4.2 M           | 0.47 s           | 1.4 s           | 4.2 s          |
| 5.75       | 23   | 8.4 M           | 0.9 s            | 2.8 s           | 8.4 s          |
| 6.0        | 24   | 16.8 M          | 1.9 s            | 5.6 s           | 17 s           |
| 6.5        | 26   | 67 M            | 7.5 s            | 22 s            | 67 s           |

::: warning Budget for the tail, not the mean
Solve time is exponentially distributed around the mean: the median visitor
waits ~0.7x the mean, but ~5% wait 3x and ~1% wait 4.6x.
:::

Recommendations:

These recommendations apply to SHA-256. Argon2id uses its bounded memory and
iteration settings instead; see [Proof-of-work algorithms](/guide/pow-algorithms).

- **`base_difficulty: 5`** (the default): imperceptible on desktop, about a
  second on a mid-range phone. A sensible tax for `mode: always`, paid once
  per `token_ttl`.
- **`5.25`-`5.5`** when you are actively being scraped and can accept a few
  seconds on phones.
- **`4`-`4.5`** only when the interstitial itself (not the work) is the
  deterrent you want; the computation is near instant everywhere.
- **`max_difficulty: 6`** (the default) for all escalation. `6.5` and up
  is effectively a soft deny: a minute of hashing on a phone. Values above 7
  mostly punish real visitors on slow devices.
- Watch `guardian_challenge_solve_seconds` in Prometheus (or the dashboard
  average) after changing values: it is the real-world solve time of *your*
  visitors' devices. The metric carries a `domain` label, read by the
  dashboard's "Solve time by domain" card, so a difficulty that only hurts one
  site stands out; its neighbour "Solve time by client" answers the same
  question per device class from a sample of the recent decisions feed (a
  User-Agent taxonomy is a guess and has no business being a Prometheus
  label). For a single slow visitor, `GET /admin/decisions?action=solve` names
  the host, path, IP and User-Agent behind each solve.

::: tip PoW is not a flood defense
PoW only taxes clients that solve the puzzle. A client that farms challenges
without solving them is throttled (60 issuances per IP per minute), escalated,
and can be blocked via the
`challenge_farm` threshold, but a raw flood that never even follows the
challenge redirect is **not** PoW's problem. Put Angie's own rate limiting in
front: see
[front-door admission and application rate limits](/guide/angie#front-door-admission-and-application-rate-limits).
:::

## Loopback and trusted proxies

The sidecar trusts the `X-Guardian-*` headers Angie sets on the subrequest
(client IP, host, cookie). Keep `listen` on loopback so no client can reach it
directly and forge them. To bind a non-loopback address (Angie on another
host), isolate the listener to Angie (private network, firewall, or mTLS) and
set `trusted_proxy: true`, otherwise `guardiand` refuses to start.

## The signing key

`signing_key_file` holds the persistent Ed25519 key that signs PoW JWTs:
generated on first run if missing and **never** regenerated on restart, so
restarts don't log clients out and replicas can share it. Retired keys (from
`POST /admin/rotate-key`) are archived in `previous_key_dir` and accepted only
for bounded, pre-rotation token lifetimes (at most thirty days); expired
archives may remain on disk but drop out of the active verification set after
that horizon. Rotation requires a non-empty `previous_key_dir`; replicas must
share both paths and automatically refresh their verification set when
another replica rotates.

## Hot reload

After editing `guardian.yaml`, validate it and reload Guardian.

```bash
# Pass -config if the file is outside /etc/guardian/guardian.yaml.
guardiand -t
kill -HUP $(pidof guardiand)          # or: systemctl reload guardiand

# Equivalent over the admin API:
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8072/admin/reload
```

Reloads apply policy changes and preserve active blocks, counters and tokens.
Invalid updates leave the current configuration active. Use
[reload preflight](/reference/admin-api#get-admin-reload-preflight) to see
which edits require a restart.

WAF rules, anomaly models, GeoIP databases and local reputation feeds reload
automatically when their files change. Invalid files leave the previous
version active.

## Next steps

- Every field, type, and default: [Configuration Options](/reference/configuration)
- Verified crawlers, GeoIP scoping, and reputation feeds:
  [Bots, GeoIP & Reputation](/guide/bots-ip-intel)
- Full annotated example: [Examples](/examples)
- Suspicion-based challenges: [Train the Anomaly Model](/guide/anomaly)
