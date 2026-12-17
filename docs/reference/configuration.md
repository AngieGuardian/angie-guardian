# Configuration Options

Every field of `guardian.yaml`, with types and defaults. Unknown fields and
trailing YAML documents are rejected, and semantic errors fail at startup or
under `guardiand -t`. Preflight also opens every startup-required local rules,
model, GeoIP, and reputation-feed artifact. `guardian.yaml` itself is limited
to 4 MiB.

See the [Configuration guide](/guide/configuration) for the concepts and the
[Examples page](/examples) for complete files.

## Value formats

| Type     | Format                                                                                                                            | Examples                                  |
| -------- | --------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| Duration | `<number><unit>`, one or more terms                                                                                               | `"30s"`, `"15m"`, `"4h"`, `"30d"`, `"1y"` |
| Rate     | `<count>/<unit>` with unit `s`/`sec`/`second`, `m`/`min`/`minute`, `h`/`hour`, `d`/`day`, `w`/`week`, `mon`/`month` or `y`/`year` | `"10/min"`, `"5/s"`, `"80/h"`, `"500/d"`  |

### Duration units

A duration is a number followed by a unit.

| Unit  | Length      |
| ----- | ----------- |
| `ns`  | nanosecond  |
| `us`  | microsecond |
| `ms`  | millisecond |
| `s`   | second      |
| `m`   | minute      |
| `h`   | hour        |
| `d`   | 24 hours    |
| `w`   | 7 days      |
| `mon` | 30 days     |
| `y`   | 365 days    |

- `m` is minutes; months are `mon`.
- `d`, `w`, `mon` and `y` are fixed lengths, not calendar offsets: they do not
  follow daylight-saving changes or leap years.
- Terms combine and are summed: `1h30m`, `1w2d12h`, `2h45m10s`.
- `h` and smaller accept fractions (`1.5h`, `0.5s`). `d` and larger take whole
  numbers, so write `36h`, not `1.5d`.
- Maximum `100y`. Block TTLs are capped at one year.
- The admin API's `ttl` fields take the same units.
- Output is normalised: a config written `30d` reads back from
  [`GET /admin/config`](/reference/admin-api#get-admin-config) as `720h0m0s`.

## Top level

| Option                                    | Type   | Default                       | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ----------------------------------------- | ------ | ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `listen`                                  | string | `127.0.0.1:8071`              | Numeric `host:port` for the auth hot path (Angie's `auth_request` target). Must be loopback unless `trusted_proxy` is set. Listener syntax is checked by `guardiand -t`. When neither endpoint field is present, both default endpoints are enabled. Explicitly configuring only `socket` disables TCP.                                                                                                                                                                                                                                                                    |
| `socket`                                  | string | `/run/guardian/guardian.sock` | Absolute Unix-domain socket path for the auth hot path. When neither endpoint field is present, both default endpoints are enabled. Explicitly configuring only `listen` disables the socket; configure both fields to serve both. Guardian refuses to replace a regular file or active socket, removes an orphaned socket after an unclean exit, applies `socket_mode`, and removes it on clean shutdown. The immediate parent, when it exists at preflight, must be a directory that is not group- or world-writable.                                                    |
| `socket_mode`                             | string | `"0660"`                      | Quoted four-digit octal permission applied to the Unix socket at startup. The shipped socket is `guardian:guardian`; default `0660` restricts access to that user and group. Setting `"0666"` avoids changing Angie's worker groups, but allows every local process to connect and forge the `X-Guardian-*` identity headers Guardian trusts from Angie. Start-time only.                                                                                                                                                                                                  |
| `log_level`                               | string | `warn`                        | One of `debug`, `info`, `warn`, `error`. `warn` keeps routine decisions out of production logs. Temporarily set `info` while investigating: it logs every non-allow decision, including client identity and the full raw URI/query.                                                                                                                                                                                                                                                                                                                                        |
| `trusted_proxy`                           | bool   | `false`                       | Allow a non-loopback `listen`. The hot path trusts the `X-Guardian-*` client-identity headers from its caller, so only set this when the listener is isolated to Angie (private network, firewall, or mTLS).                                                                                                                                                                                                                                                                                                                                                               |
| `require_proxied`                         | bool   | `false`                       | Reject `/auth`, `/challenge` and `/pass` requests that arrive without the `X-Guardian-*` headers the Angie glue sets, instead of falling back to the socket address. A tripwire for traffic that bypassed Angie (scanners, a firewall mistake): stray direct requests are refused and counted in `guardian_unproxied_rejects_total` rather than processed under their socket identity. It does not stop a deliberate direct client from forging the headers; only listener isolation does (see `trusted_proxy`). `/healthz` and `/denied` are never gated. Hot-reloadable. |
| `signing_key_file`                        | string |                               | Persistent Ed25519 signing key for PoW JWTs. Required when any effective domain enables PoW. Generated on first run if missing; never regenerated on restart.                                                                                                                                                                                                                                                                                                                                                                                                              |
| `previous_key_dir`                        | string |                               | Where retired signing keys (from `POST /admin/rotate-key`) are archived; required for rotation. Replicas must share it with `signing_key_file`. Retired keys accept only pre-rotation tokens with lifetimes up to thirty days; older archives may remain on disk but are omitted from the active verification set.                                                                                                                                                                                                                                                         |
| `admin`                                   | object |                               | See [admin](#admin).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `store`                                   | object |                               | See [store](#store).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `argon2_verifier.max_concurrent`          | int    | `1`                           | Global maximum simultaneous Argon2id verifications. Range 1..16. This is global because domains share CPU, heap, and memory bandwidth. SHA-256 does not enter this pool.                                                                                                                                                                                                                                                                                                                                                                                                   |
| `argon2_verifier.verification_rate_limit` | rate   | `10/min`                      | Pre-verification cap per host+IP and, when `geoip.asn_db` is configured, per host+ASN. Applied after cheap challenge authentication and before Argon2id work.                                                                                                                                                                                                                                                                                                                                                                                                              |
| `geoip`                                   | object |                               | GeoIP databases for the per-domain `geo` scoping. See [geoip](#geoip).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `reputation`                              | object |                               | Global IP reputation feeds; domains opt in via `reputation.enabled`. See [reputation](#reputation).                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `traffic_pressure`                        | object |                               | Per-replica observation of sustained traffic changes. See [traffic_pressure](#traffic-pressure).                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `defaults`                                | object |                               | The base [domain config](#per-domain-options-defaults-and-domains-host) every domain inherits from. May carry [`paths`](#per-path-overrides-domains-host-paths) overlays of its own, which every domain and every unknown host inherits.                                                                                                                                                                                                                                                                                                                                   |
| `domains`                                 | map    |                               | Per-domain overrides, merged field-by-field over `defaults`. Host keys and anomaly-model lookups share one normalization for case, ports, trailing dots, and bracketed IPv6 (`A.test.:443` = `a.test`); two keys that collapse to the same host are rejected. A domain entry may also carry [`paths`](#per-path-overrides-domains-host-paths) overlays scoped to URI prefixes within the host.                                                                                                                                                                             |

## admin

| Option                            | Type     | Default            | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------------- | -------- | ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `admin.listen`                    | string   | (empty = disabled) | Numeric `host:port` for the Admin API + Prometheus `/metrics` listener, separate from the hot path. `/metrics`, `/healthz`, `/readyz`, and the optional static dashboard shell are open; every JSON/data `/admin/*` route requires the bearer token. Binding to a non-loopback address without a configured token is rejected by preflight.                                                                                                                                                                                                                                                                                 |
| `admin.token`                     | string   | `$ADMIN_TOKEN`     | Bearer token for `/admin/*` routes. Falls back to the `ADMIN_TOKEN` env var when empty.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `admin.token_file`                | string   |                    | Persists an auto-generated bearer token (created 0600 on first start, never regenerated, like the signing key). Used when `token` and `ADMIN_TOKEN` are unset. With neither `token` nor `token_file`, a loopback listener gets a fresh ephemeral token per start, printed in the startup log.                                                                                                                                                                                                                                                                                                                               |
| `admin.metrics_auth`              | bool     | `false`            | Require the admin bearer token on `GET /metrics`. Worth enabling on a routable `admin.listen`: metrics expose every protected vhost name plus per-domain traffic and attack posture. `/healthz` and `/readyz` always stay open for orchestrators. Pair with a stable `token` or `token_file`; Prometheus scrapes with `authorization.credentials_file`.                                                                                                                                                                                                                                                                     |
| `admin.dashboard`                 | bool     | `false`            | Serve the dashboard at `/admin/dashboard` and redirect `GET /` there. On startup guardiand logs the bare URL; enter the token into the login gate. Configured and persistent bearer tokens are never embedded in logs.                                                                                                                                                                                                                                                                                                                                                                                                               |
| `admin.diagnostics_enabled`       | bool     | `false`            | Enable authenticated, on-demand goroutine profile downloads in the admin API and dashboard. Capture runs a leak-detecting GC; one active capture/download and a 60-second cooldown per process. Start-time only; changes require a restart.                                                                                                                                                                                                                                                                                                                                                                                 |
| `admin.recent_decisions_capacity` | int      | `4096`             | Capacity of the per-instance, in-memory ring of non-allow decisions and proof-of-work outcomes (solves, failed redemptions and recovered network handovers), used by recent stats, offenders and dashboard charts. Outcomes share the ring, so on a site where most challenges are solved a given size reaches back over less decision history; under attack solves are a negligible share, since bots do not solve. Range `1..16384`. It is scanned by live admin reports, cleared on restart, and start-time-only (a reload that changes it is rejected). Use `/metrics` with Prometheus/Grafana for historical analysis. |
| `admin.angie_api.url`             | string   | (empty = disabled) | Base URL of Angie's [HTTP API][angie-api] location (e.g. `http://127.0.0.1:81/status/`). Enables the dashboard's **Server traffic** panels: per-domain requests, connections, response codes and bandwidth Guardian never sees on its allow path, plus upstream peer health, proxy-cache hit rates, Angie's own rate-limit zones and shared-memory pressure. guardiand reads it server-side and relays only a fixed set of status endpoints behind the admin token, so keep the API on loopback. See [Enabling the Angie API](/guide/admin#enabling-the-angie-api).                                                         |
| `admin.angie_api.timeout`         | duration | `2s`               | Per-fetch timeout for the Angie API read.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

[angie-api]: https://en.angie.software/angie/docs/configuration/modules/http/http_api/

## store

| Option           | Type   | Default           | Description                                                                                                                                                                                                              |
| ---------------- | ------ | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `store.backend`  | string | `memory`          | One of `memory`, `buntdb`, `pebble`, `redis`. See [choosing a store backend](/guide/production#choosing-a-store-backend).                                                                                                |
| `store.path`     | string |                   | Durable store location: a **file** for the `buntdb` backend, a **directory** for the `pebble` backend. **Required** for both.                                                                                            |
| `store.sync`     | bool   | `false`           | Durable embedded backends only (`buntdb`/`pebble`). `false` is fast async; `true` fsyncs every write. `buntdb` + `sync: true` is rejected at startup (buntdb is single-writer); use `pebble` for synchronous durability. |
| `store.addr`     | string |                   | Redis/Valkey `host:port`. **Required** for the `redis` backend.                                                                                                                                                          |
| `store.password` | string | `$REDIS_PASSWORD` | Redis/Valkey password. Falls back to the `REDIS_PASSWORD` env var.                                                                                                                                                       |
| `store.db`       | int    | `0`               | Redis database number.                                                                                                                                                                                                   |

## enforcement

Moves active-block enforcement onto layers cheaper than the per-request store
lookup. See the [Block Enforcement Offload](/guide/block-offload) guide for the
full picture. Every field is restart-required.

| Option                                  | Type     | Default     | Description                                                                                                                                                                                                                                            |
| --------------------------------------- | -------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `enforcement.mirror.reconcile_interval` | duration | `10s`       | Cadence of the bounded active-block index read that seeds the mirror, corrects entries and repairs sink drift. Minimum `1s`.                                                                                                                           |
| `enforcement.mirror.max_entries`        | int      | `1048576`   | Mirror capacity. Overflow entries fall back to the store read path (never lost, just not cached).                                                                                                                                                      |
| `enforcement.mirror.mode`               | string   | `auto`      | `auto` (authoritative for `memory`/`buntdb`/`pebble`, read-through for `redis`), `authoritative`, or `read_through`.                                                                                                                                   |
| `enforcement.nftables.enabled`          | bool     | `false`     | Enable the kernel sink. Linux only; needs `CAP_NET_ADMIN`.                                                                                                                                                                                             |
| `enforcement.nftables.mode`             | string   | `managed`   | `managed` (own a table + port-scoped drop rule) or `sets_only` (maintain the sets, you write the rule).                                                                                                                                                |
| `enforcement.nftables.table`            | string   | `guardian`  | nftables `inet` table name.                                                                                                                                                                                                                            |
| `enforcement.nftables.hook`             | string   | `input`     | Managed mode chain hook: `input` or `prerouting`.                                                                                                                                                                                                      |
| `enforcement.nftables.ports`            | []int    | `[80, 443]` | Managed-mode drop rule matches only these TCP ports. Refused empty in managed mode (an all-ports drop could cut off SSH/admin).                                                                                                                        |
| `enforcement.nftables.netns`            | string   |             | Network namespace file to program instead of guardiand's own.                                                                                                                                                                                          |
| `enforcement.nftables.max_entries`      | int      | `65536`     | Kernel set size bound.                                                                                                                                                                                                                                 |
| `enforcement.nftables.min_ttl`          | duration | `0s`        | Skip offloading blocks shorter than this; `0` offloads all.                                                                                                                                                                                            |
| `enforcement.nftables.never_block`      | []string | `[]`        | CIDRs/IPs never sent to the kernel. Put LB/CDN ranges here. PoW allowlists do not exclude addresses from kernel offload.                                                                                                                               |
| `enforcement.nftables.allow_private`    | bool     | `false`     | Allow private/special-purpose ranges (RFC1918, CGNAT, ULA, unspecified, multicast) to be kernel-dropped. Off by default so a trusted-proxy misconfiguration can't blackhole internal infrastructure. Loopback and link-local stay excluded regardless. |

## attack_mode

Fleet-wide attack posture. Off when absent. See the
[Attack Mode](/guide/attack-mode) guide. Hot-reloadable.

| Option                                          | Type     | Default              | Description                                                                                                                                                                                                                                                                |
| ----------------------------------------------- | -------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `attack_mode.enabled`                           | bool     | `false`              | Enable the posture state machine.                                                                                                                                                                                                                                          |
| `attack_mode.window`                            | duration | `30s`                | Sliding measurement window (5s buckets). Range 10s..10m.                                                                                                                                                                                                                   |
| `attack_mode.min_dwell`                         | duration | `60s`                | Minimum time at a level before it decays one step. Must be >= window.                                                                                                                                                                                                      |
| `attack_mode.share_posture`                     | bool     | `true`               | Publish an expiring per-replica vote and adopt the maximum live level through the shared store. Manual pins are local, ignore peers, and clear that replica's automatic vote.                                                                                              |
| `attack_mode.signals.challenge_rate`            | rate     | `200/s`              | Issuance rate entering elevated.                                                                                                                                                                                                                                           |
| `attack_mode.signals.attack_challenge_rate`     | rate     | `1000/s`             | Issuance rate entering attack (with the solve-ratio qualifier). Must be >= challenge_rate.                                                                                                                                                                                 |
| `attack_mode.signals.min_solve_ratio`           | float    | `0.2`                | Attack entry requires solved/issued below this (separates a flood from a flash crowd).                                                                                                                                                                                     |
| `attack_mode.signals.request_rate`              | rate     | (omitted = disabled) | Global Evaluate rate entering elevated. Omit to disable (a rate cannot be `0/s`). In a partial signals block, an omitted signal stays disabled; a fully-omitted block gets all defaults.                                                                                   |
| `attack_mode.signals.store_error_ratio`         | float    | `0.05`               | Store op error fraction entering elevated (3x enters attack).                                                                                                                                                                                                              |
| `attack_mode.signals.store_slow_ratio`          | float    | `0.25`               | Fraction of store ops slower than 25ms entering elevated.                                                                                                                                                                                                                  |
| `attack_mode.effects.elevated_difficulty_raise` | float    | `0.5`                | Fleet difficulty raise at elevated, in 1..8 quarter steps (+2 bits). Range 0..2, multiples of 0.25. An explicit `0.0` raises nothing at elevated; omitting the field uses the default.                                                                                     |
| `attack_mode.effects.attack_difficulty_raise`   | float    | `1.0`                | Fleet difficulty raise at attack (+4 bits).                                                                                                                                                                                                                                |
| `attack_mode.effects.difficulty_cap`            | float    | `7.0`                | Ceiling for the shifted window (28 bits). Range 1..8.                                                                                                                                                                                                                      |
| `attack_mode.effects.force_always`              | bool     | `true`               | At attack, `pow.mode: suspicion` behaves as `always`.                                                                                                                                                                                                                      |
| `attack_mode.effects.stateless_issuance`        | bool     | `true`               | At attack, issue store-free HMAC challenges.                                                                                                                                                                                                                               |
| `attack_mode.effects.scoreboard_factor`         | float    | `1.0`                | At attack, multiply behavioural thresholds (0 < f <= 1).                                                                                                                                                                                                                   |
| `attack_mode.effects.max_inflight`              | int      | `0`                  | Bound on concurrent auth evaluations for load-shedding; 0 = off. Store-free terminal policy still applies. A clean token fast-passes only when the block mirror is seeded, complete, and authoritative; otherwise the request is shed rather than performing a store read. |

## traffic_pressure {#traffic-pressure}

| Option           | Type   | Default             | Description                                                                                                                                                                       |
| ---------------- | ------ | ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mode`           | string | `off`               | Set to `observe` to collect traffic measurements and detect sustained increases.                                                                                                  |
| `scopes`         | list   | empty               | Select 1–64 unique scopes when enabled. Each entry names a configured `host` and optionally a `path` matching an existing path policy key. Omit `path` to observe the whole host. |
| `checkpoint_dir` | string | `/var/lib/guardian` | Absolute directory for saved observation history. Give each replica its own writable directory.                                                                                   |

See the [Traffic observer guide](/guide/traffic-observer) for an example and
dashboard readings.

## geoip

MaxMind-format (`.mmdb`) databases: MaxMind GeoLite2/GeoIP2, DB-IP, or any
other publisher of the format. The files are hot-reloaded when replaced on
disk (as long as the update lands via an atomic rename, which `geoipupdate`
and a `curl` + `mv` both do), so scheduled updates need no restart. Either may
be omitted; a `geo` rule that needs the missing database is refused at config
load. Where to download them:
[Getting the databases](/guide/bots-ip-intel#getting-the-databases).

| Option              | Type   | Default | Description                                               |
| ------------------- | ------ | ------- | --------------------------------------------------------- |
| `geoip.location_db` | string |         | Country **or** City database, for `countries:` selectors. |
| `geoip.asn_db`      | string |         | ASN database, for `asns:` selectors.                      |

`location_db` accepts either `GeoLite2-Country.mmdb` or `GeoLite2-City.mmdb`
(also GeoIP2-Enterprise and DB-IP): City is a superset of Country, so
`countries:` selectors behave the same either way. City adds city/region labels
to the admin views but no new selectors, and costs 7.5x the file size. See
[Country or City](/guide/bots-ip-intel#country-or-city-both-go-in-location-db).

## reputation

External IP reputation feeds: plain-text lists of IPs/CIDRs (one entry per
line, `#`/`;` comments), like the FireHOL netsets or a hand-maintained local
file. Feeds are defined once here; each domain opts in via
[`reputation.enabled`](#reputation-per-domain).

| Option                 | Type   | Default | Description                                                                                                                                                          |
| ---------------------- | ------ | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `reputation.cache_dir` | string | unset   | Persists the last good snapshots of URL reputation feeds and crawler address lists across restarts. You can omit `reputation.feeds` when caching only crawler lists. |
| `reputation.feeds`     | list   | `[]`    | The feed definitions, see below.                                                                                                                                     |

Each feed entry:

| Option    | Type                  | Default      | Description                                                                                                                                                                                                                                                                                                |
| --------- | --------------------- | ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `name`    | string                | **required** | Label in decision reasons (`reputation:<name>`), metrics, and the cache file name. 1..64 chars of `[a-zA-Z0-9._-]`, unique.                                                                                                                                                                                |
| `url`     | string                |              | Fetched in the background every `refresh` interval, with a 64 MiB response/cache limit. A slow, oversized, or down remote keeps the last good list and retries within 5 minutes. Hot reload preserves the in-memory last-good state when the feed name and URL are unchanged. Exactly one of `url`/`file`. |
| `file`    | string                |              | Local list, limited to 64 MiB. Must exist at startup (fail-fast, like the WAF rules files); hot-reloaded on change and keeps the last-good list after an invalid/oversized update.                                                                                                                         |
| `refresh` | Duration              | `12h`        | URL feeds only. Minimum `1m`.                                                                                                                                                                                                                                                                              |
| `action`  | `deny` \| `challenge` | `deny`       | `deny` rejects matching IPs outright; `challenge` makes them solve PoW first, one full step (+4 bits = 16x) above base, like a WAF rule hit. Challenge feeds are inert on a PoW-disabled domain.                                                                                                           |

## Per-domain options (`defaults` and `domains.<host>`)

Each domain entry has these sections: `waf`, `pow`, `geo`, `reputation`,
`allowlist`, `denylist`, `verified_bots`. Both `defaults` and a
`domains.<host>` entry may additionally carry a `paths` map of per-path
overlays; see [per-path overrides](#per-path-overrides-domains-host-paths).

## Per-path overrides (`defaults.paths`, `domains.<host>.paths`) {#per-path-overrides-domains-host-paths}

A domain entry may scope any part of its configuration to a URI prefix, so one
vhost can, for example, keep PoW on for the whole site while exempting a
machine-facing API:

```yaml
domains:
  example.com:
    pow: { enabled: true }
    paths:
      "/api/v1/":
        pow: { enabled: false }
      "/admin/":
        pow: { base_difficulty: 6 }
```

The same `paths` map under `defaults` is a fleet-wide overlay: it applies to
every configured domain and to unknown hosts alike, which is the place for
public files no crawler can solve a challenge for:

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

This only turns off the layers it names: blocks, GeoIP, reputation and the
WAF still cover `/robots.txt` here. An [`allowlist.paths`](#allowlist-denylist)
entry also preserves these protections and suppresses challenge-only WAF rules. The manifest, icon and
browser metadata names are only conventional root URLs: add any site-specific
asset URL explicitly rather than exempting a broad asset prefix.

Keys match exactly (see the matching rules below), so `"/sitemap.xml"` exempts
that one file. Sites whose sitemap lives elsewhere (`/wp-sitemap.xml`,
`/sitemap_index.xml`), or whose index names per-type child sitemaps, need those
paths listed too: otherwise the index is fetchable and every child it points at
is challenged.

Each `paths` value is a full domain-config overlay, merged in four levels:
`defaults`, then the domain's own settings, then the `defaults` overlay for
that key, then the domain's own overlay for that key. A path entry only
overrides the fields it mentions; everything else is inherited, exactly like a
domain entry over `defaults`. An empty path body inherits everything.

An inherited key is compiled over each domain's own config, so a domain that
raises `base_difficulty` keeps that value inside the inherited overlay. A
domain opts out of a fleet-wide entry by naming the same key and setting the
field back (`"/robots.txt": { pow: { enabled: true } }`).

Matching rules:

- A key is an exact path, or a prefix when it ends with `/` (the same
  semantics as `allowlist.paths`). A prefix key also matches its own bare
  path: `/api/` matches `/api`.
- The most specific key wins: the longest key ignoring a trailing `/`, and an
  exact key beats a prefix key of the same length. No key matching means the
  domain's own config applies.
- Matching is against the percent-decoded request path (the honeypot and WAF
  convention), so `/api%2Fv1/` cannot dodge an override. Keys must be written
  percent-decoded; an encoded key is rejected at load.
- Matching is byte-exact and case-sensitive. The request path is normalized
  first (dot-segments and duplicate slashes resolved, the same form Angie
  serves), so `/static/../admin` cannot adopt or escape an override. Keys must
  therefore be written in that normalized form as well: `/api//v1/` and
  `/a/./b` could never match anything and are rejected at load rather than
  becoming silently dead overrides. Keys must start with `/` and cannot contain
  `?` or `#`.
- Keys are plain prefixes: no globs or regular expressions.

Restrictions and behavior notes:

- `paths` is valid under `defaults` and inside a `domains.<host>` entry, but
  never nested inside another path overlay: that is a load error.
- A WAF rule with `action: challenge` degrades to a deny on a path whose
  overlay disables PoW, exactly as it does on a PoW-disabled domain.
- A PoW token records the difficulty it was solved at and only vouches where
  that difficulty meets the resolved path's `base_difficulty`. A token earned
  on a cheaper path re-challenges on a harder one, and raising
  `base_difficulty` in config invalidates outstanding weaker tokens.
- A token is also held to the resolved path's `token_ttl`: a long-lived token
  issued on a lax path is re-challenged once it is older than a stricter path's
  `token_ttl`, even though the cookie's own expiry (set on the issuing path) has
  not yet passed. The issuing-path lifetime remains the upper bound.
- Per-path overlays are a sidecar feature; the stateless WASM guest config
  does not accept `paths`.

### pow

`algorithm` and `argon2id` are defaults/domain scoped and cannot be changed by
a `paths:` overlay. See [Proof-of-work algorithms](/guide/pow-algorithms) for
the security and capacity trade-offs.

| Option                               | Type                   | Default       | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------------ | ---------------------- | ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pow.enabled`                        | bool                   | `false`       | Enable the proof-of-work challenge layer for this domain. Requires top-level `signing_key_file`.                                                                                                                                                                                                                                                                                                                                                                                                      |
| `pow.algorithm`                      | `sha256` \| `argon2id` | `sha256`      | Challenge algorithm. `sha256` is the recommended default and is cheap for Angie Guardian to verify. With `argon2id`, Angie Guardian recomputes the same memory-hard proof as the browser. Defaults/domain scope only.                                                                                                                                                                                                                                                                                 |
| `pow.mode`                           | string                 | `always`      | `always`: challenge every unvouched request regardless of method or User-Agent. `suspicion`: disable that catch-all and let anomaly or explicit WAF/GeoIP/reputation challenge policies select requests (requires `waf.anomaly.enabled`).                                                                                                                                                                                                                                                             |
| `pow.base_difficulty`                | float                  | `5`           | SHA-256 baseline. Must be finite and in range 1..8, in quarter steps. A difficulty of `N` requires `4 * N` leading zero bits: +1 is 16x the work, +0.25 is one bit (2x). For Argon2id, escalation selects the bounded iteration ladder instead.                                                                                                                                                                                                                                                       |
| `pow.max_difficulty`                 | float                  | `6`           | SHA-256 normal-operation escalation ceiling. For Argon2id, the same suspicion/escalation signal selects `argon2id.max_iterations`; attack posture selects its hard cap. Must remain valid even when Argon2id is selected.                                                                                                                                                                                                                                                                             |
| `pow.argon2id.memory_kib`            | int                    | `32768`       | Memory for one fixed-result Argon2id computation. Range 8192..32768 KiB. Defaults/domain scope only.                                                                                                                                                                                                                                                                                                                                                                                                  |
| `pow.argon2id.base_iterations`       | int                    | `1`           | Ordinary-client iterations. Range 1..3.                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `pow.argon2id.max_iterations`        | int                    | `2`           | Suspicious/escalated-client iterations. Range `base_iterations`..3.                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `pow.argon2id.attack_iterations_cap` | int                    | `3`           | Hard iteration cap selected in attack posture. Range `max_iterations`..3.                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `pow.token_ttl`                      | Duration               | `7d`          | Lifetime of the signed cookie earned by solving a challenge. Range `1s` to `30d` when PoW is enabled. Shorter lifetimes require more solves and reduce the replay window. Tokens are bound to IP and User-Agent, so clients sharing both can replay a captured token until expiry.                                                                                                                                                                                                                    |
| `pow.challenge_ttl`                  | Duration               | `30m`         | How long an issued challenge stays solvable. Must be greater than zero when PoW is enabled and no more than 24 hours.                                                                                                                                                                                                                                                                                                                                                                                 |
| `pow.issuance_rate_limit`            | rate                   | `60/min`      | Per-IP cap on challenge issuance, so the interstitial cannot be used to flood the store. Inherited by domains and path overlays. The counter is per IP and host, **not** per path: a client cannot multiply its issuance budget by rotating across path overlays, so the value that applies is whichever overlay it happens to be challenged on.                                                                                                                                                      |
| `pow.refuse_unchallengeable`         | bool                   | `true`        | Sidecar only. Return `403` with action `refuse` for known subresources or requests the [Accept fallback](/guide/troubleshooting#browser-challenge-refusals-and-frames) classifies as non-navigations. Refusals skip challenge issuance and farming counters. Events already earned (such as a WAF hit) still score. The default challenge becomes `pow:unchallengeable`; other policies keep their reason. Angie relays the decision as [`X-Guardian-Refusal`](/guide/angie#what-the-two-hops-relay). |
| `pow.header_exemptions`              | list                   | `[]`          | Opt-in header predicates that classify a request as exempt from PoW only. See [Header-based PoW exemptions](#header-based-pow-exemptions). Sidecar only.                                                                                                                                                                                                                                                                                                                                              |
| `pow.noscript_redemption_rate_limit` | rate                   | `6/min`       | Independent pre-redemption cap for the work-free fallback, per host+IP and, with an ASN database, per host+ASN. Defaults/domain/path scoped: redemption authenticates the challenge's stored original URI and resolves its path overlay before applying the limit. Counters remain keyed by host and client identity, not path, so rotating paths does not multiply the budget. It never replaces front-door/global rate limiting.                                                                    |
| `pow.noscript_fallback`              | bool                   | `false`       | Serve a fallback for clients without JavaScript or the Worker/WASM support required by the configured algorithm. It substitutes a minimum five-second wait for work and is strictly weaker. Defaults/domain/path scoped; leave it `false` unless this accessibility trade-off is deliberate.                                                                                                                                                                                                          |
| `pow.challenge_page`                 | mapping                | built-in page | Customize the main browser challenge in `defaults` or under a domain. Paths inherit the domain's page. A path-level override is a configuration error.                                                                                                                                                                                                                                                                                                                                                |

See [base_difficulty and max_difficulty](/guide/configuration#base-difficulty-and-max-difficulty)
for which value fires when.

#### Challenge page

Set text as plain strings under `pow.challenge_page.text`. Omitted fields
inherit. An empty string uses the built-in wording.

| Key under `pow.challenge_page` | Default                                                                                            | What it controls                                                                                       |
| ------------------------------ | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `show_progress_bar`            | `true`                                                                                             | Show the progress bar. Status text remains visible when the bar is hidden.                             |
| `text.heading`                 | Checking your browser…                                                                             | Page heading and browser tab title.                                                                    |
| `text.description`             | This site verifies visitors with a short proof-of-work computation. No personal data is collected. | Paragraph beneath the heading.                                                                         |
| `text.starting`                | Starting…                                                                                          | Initial status before computation starts.                                                              |
| `text.computing_sha256`        | Computing… {hashes} hashes                                                                         | SHA-256 status. In custom text, the optional `{hashes}` inserts the formatted count, starting at zero. |
| `text.computing_argon2id`      | Computing a memory-hard proof…                                                                     | Argon2id status during computation.                                                                    |
| `text.verifying`               | Verifying…                                                                                         | Status when the browser submits a proof.                                                               |
| `text.retry_button`            | Try verification again                                                                             | Button shown when submitting a proof fails.                                                            |

See [Customize the challenge page](/guide/pow-algorithms#customize-the-challenge-page)
for examples.

#### Header-based PoW exemptions

`pow.header_exemptions` is a bounded list of at most eight generic header
predicates. A match skips PoW and challenge-only outcomes; it is not an
`allow`. Deny/block policy and load shedding still apply.

```yaml
domains:
  example.com:
    pow: { enabled: true }
    paths:
      "/api/v1/":
        pow:
          header_exemptions:
            - {
                header: Authorization,
                prefix: "Bearer ",
                require_value: true,
                max_length: 2048,
              }
            - { header: X-API-Key, require_value: true, max_length: 256 }
            - {
                header: X-Widget-Proof,
                prefix: "Widget ",
                require_value: true,
                max_length: 512,
              }
```

| Field           | Behaviour                                                                            |
| --------------- | ------------------------------------------------------------------------------------ |
| `header`        | HTTP-token name, matched case-insensitively. `Host` and `X-Guardian-*` are rejected. |
| `prefix`        | Optional exact, case-sensitive prefix.                                               |
| `require_value` | Require at least one byte after the prefix.                                          |
| `max_length`    | Maximum complete value length; defaults to 1024, range 1..4096.                      |

Only one clean field value can match. Missing, empty, duplicate,
control-containing, prefix-mismatched and oversized values do not. Header names
and values are never logged or used as metric labels.

The default matcher checks shape, not authenticity: a client can invent the
header. The application must validate credentials cheaply and rate limit or
bound concurrent invalid attempts.

For compatible Ed25519 JWTs, opt into local signature and claim validation with
`type: jwt_eddsa`:

```yaml
header_exemptions:
  - header: Authorization
    prefix: "Bearer "
    require_value: true
    max_length: 2048
    verifier:
      type: jwt_eddsa
      public_keys:
        - /etc/guardian/api-access-current.pub
        - /etc/guardian/api-access-previous.pub
      issuer: https://issuer.example
      audience: example-api
      max_lifetime: 15m
```

The verifier:

- pins `EdDSA` and verifies locally;
- requires `iat`, `exp`, the configured issuer and audience, and checks `nbf`
  when present;
- rejects lifetimes above `max_lifetime` (at most 24 hours);
- binds `guardian_host` to the normalized request host and `guardian_path` to
  an exact path, or to a prefix and its bare form when the claim ends in `/`
  (`/api/` matches both `/api` and `/api/items`).

`public_keys` accepts one or two public-only Ed25519 PEM files for
current/previous rotation. Guardian hot-reloads valid replacements and retains
the last good set after an invalid update. An optional `kid` must be the
base64url SHA-256 fingerprint of the raw public key. Guardian never accepts a
private key or signs these tokens. Invalid tokens simply continue through
normal policy without the exemption.

### geo

GeoIP scoping by origin country and ASN. Needs the [top-level `geoip`
databases](#geoip); a selector that references a database you did not
configure is refused at load, so a country block can never be silently
inert. Deny verdicts apply to every request, including verified crawlers
and clients with a PoW pass. Challenge verdicts respect an existing PoW
pass or exemption. See [the guide](/guide/bots-ip-intel#geoip-scoping).

| Option           | Type                             | Default | Description                                                                                                                                              |
| ---------------- | -------------------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`        | bool                             | `false` | Enable geo scoping for this domain. Enabled with no deny/challenge selectors and `default_action: allow` is a config error (it would never do anything). |
| `deny`           | selector                         |         | Origins never served.                                                                                                                                    |
| `challenge`      | selector                         |         | Origins that must solve PoW first (inert on a PoW-less domain).                                                                                          |
| `allow`          | selector                         |         | Origins exempt from `default_action`.                                                                                                                    |
| `default_action` | `allow` \| `challenge` \| `deny` | `allow` | Applied to origins matching no selector, including IPs the databases have no record for (private ranges). Precedence: deny, challenge, allow, then this. |

Each selector takes `countries` (ISO 3166-1 alpha-2, any case) and/or `asns`
(plain numbers). Listing the same country or ASN in two selectors is a
config error.

```yaml
geo:
  enabled: true
  deny: { countries: [KP] }
  challenge: { countries: [CN, RU], asns: [4134] }
```

### reputation (per domain)

| Option    | Type | Default | Description                                                                                                                                                                  |
| --------- | ---- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled` | bool | `false` | Enforce the [globally configured feeds](#reputation) on this domain. Enabling it requires at least one top-level `reputation.feeds` entry. Typically set once in `defaults`. |

### waf.ip_behaviour

Behavioural IP blocking with exponential backoff.

| Option          | Type        | Default                                                                                                | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------- | ----------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `enabled`       | bool        | `false`                                                                                                | Enable event counting and automatic/persistent blocks from WAF rules, honeypots, failed PoW, tamper, and bot spoofing. Existing and manually placed blocks are still enforced when disabled.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `block_ttl`     | Duration    | `30m`                                                                                                  | First-offense block duration; doubles per repeat offense, so the default pair walks `30m` -> `1h` -> `2h` -> `4h` -> `8h` -> `12h`. The repeat counter behind the doubling ([`blkct:`](/reference/store-keys)) is kept for 24h, so an IP that stays quiet for a day starts again at `30m` rather than where it left off. Maximum one year (`8760h`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `max_block_ttl` | Duration    | `12h`                                                                                                  | Backoff cap, reached on the sixth block within 24h under the default `block_ttl`. Raise both together: lifting this alone only adds rungs high on the ladder, which an IP can only reach by being blocked six or seven times inside the 24h counter window. Must be >= `block_ttl`; maximum one year (`8760h`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `thresholds`    | map of Rate | `rule_match: 10/min`, `pow_fail: 10/min`, `tamper: 10/min`, `bot_spoof: 5/min`, `challenge_farm: 80/h` | Bad events per window before the IP is blocked, keyed by event type: `rule_match` counts WAF rule hits, `pow_fail` wrong submitted PoW solutions, `tamper` forged or replayed challenge/signed IDs, `bot_spoof` definitive crawler identity mismatches rejected by `spoof_action: deny`, and `challenge_farm` challenges fetched but never solved, counted only once the client's [unsolved-challenge escalation](/guide/configuration#base-difficulty-and-max-difficulty) is pinned at `max_difficulty` (any successful solve resets the counter, so real visitors never accumulate events; tighten to e.g. `30/h` when farmers are a problem). Built-in defaults merge per key (your value wins); the literal `off` disables one event type individually. Configurable in `defaults` and per domain; events are host-scoped, so a `paths:` overlay cannot change them. |

Failed no-JS GET redemptions are rejected and recorded, but do not add
`pow_fail` or `tamper` events because a third-party site can induce those
requests from a visitor's browser. Failed POSTed solutions still score.
The POST endpoint requires `Content-Type: application/json`; cross-site form
content types are rejected before redemption or scoring.

### waf.rules

| Option         | Type           | Default | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------- | -------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`      | bool           | `false` | Enable WAF rules with literal/regex matchers. Requires at least one effective entry in `files`. Rules match the targets they name: `path`, `query` (the default pair), `ua`, or `header:<name>` (e.g. `header:accept`, `header:referer` or `header:host`; Host uses Angie's effective `X-Guardian-Host`). All inputs are lowercased; paths, queries, and targeted header values are also percent-decoded, while User-Agent values are not decoded. Every physical value of a duplicate header is inspected, and the first match in effective file order then document order wins. Actions are `allow`, `deny` (the default), `challenge` and `block`. `allow` is terminal at the WAF stage and emits no bad-event score: earlier denylist, deny-intel, active-block and honeypot stages still win, while later PoW, challenge-intel and anomaly stages are skipped. `methods: [ TRACE, TRACK ]` restricts a rule to those HTTP methods. In the sidecar, a valid bound PoW token satisfies an `action: challenge` match; without PoW that action denies. `deny` always terminates, while `block` persists only when `waf.ip_behaviour.enabled`. The stateless WASM guest returns allow for `allow`; without challenge or block state, the other three matching actions return deny. Empty or whitespace-only keywords and regexes are rejected. |
| `files`        | list of string | `[]`    | Ordered rules files (start with [`deploy/rules-common.yaml`](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/rules-common.yaml), which documents every field). Unlike ordinary list overlays, this list is cumulative: defaults run first, domain files append, and matching-path files append last. Each file must contain exactly one YAML document, be no larger than 8 MiB, and exist when enabled (fail-fast); files are hot-reloaded independently while each effective combined set is published precompiled. Empty or duplicate paths and duplicate rule IDs across an effective set are rejected. An oversized or invalid update keeps the last-good combined policy active, as does an update that removes or renames a rule ID still listed in some scope's `disabled_ids`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `disabled_ids` | list of string | `[]`    | Exact, case-sensitive rule `id`s to remove from evaluation against this scope's combined effective `files`, without copying them. The remaining rules keep effective file and document order, so the next matching rule still decides; a disabled rule produces no decision, log line or metric. Overlays replace the list wholesale: omitted inherits the parent's resolved list, an explicit `[]` clears it, a non-empty list replaces it (re-list inherited IDs to keep them). Effective filtered rule sets are precompiled per scope at startup/reload; there is no per-request cost. Validation is strict everywhere configuration enters the runtime (`-t`, startup, config reload, watched-file reload): empty/whitespace/duplicate entries are rejected, a non-empty list requires effective `files` even while `enabled: false`, and every ID must exist in that scope's combined set, with errors naming the scope, files and unknown ID. To delete a disabled rule from a file, first drop its ID here and reload, then edit the file.                                                                                                                                                                                                                                                                                              |

### waf.anomaly

| Option         | Type   | Default | Description                                                                                                                                                                                                                                                                                                                                                                                        |
| -------------- | ------ | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`      | bool   | `false` | Enable statistical anomaly scoring. Requires a non-empty `model` trained from your own logs; see [Train the Anomaly Model](/guide/anomaly).                                                                                                                                                                                                                                                        |
| `model`        | string |         | Path to the model artifact from `guardian-train`. Required when enabled, limited to 64 MiB, and hot-swapped when the file changes. Every host listed under `domains` whose resolved policy enables anomaly scoring must have a baseline in the artifact, including when it inherits that enablement from `defaults`. An oversized, invalid, or incomplete update keeps the last-good model active. |
| `observe_only` | bool   | `false` | Continue scoring and recording `guardian_anomaly_score`, but suppress anomaly challenge and deny decisions. Other pipeline policies still apply. Use this while tuning thresholds before enforcement.                                                                                                                                                                                              |
| `challenge_at` | float  |         | Score at or above this triggers a PoW challenge when PoW is enabled, with difficulty scaled by the score; otherwise it falls through until `deny_at`. Both thresholds must be finite and satisfy `0 < challenge_at < deny_at <= 1`.                                                                                                                                                                |
| `deny_at`      | float  |         | Score at or above this denies outright.                                                                                                                                                                                                                                                                                                                                                            |

### waf.honeypot

| Option    | Type | Default | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| --------- | ---- | ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled` | bool | `false` | Enable honeypot trap paths: one hit denies immediately and, when `waf.ip_behaviour.enabled`, places a persistent IP block. Has no effect without `paths`; guardiand logs a warning at startup if enabled with none.                                                                                                                                                                                                                                                     |
| `paths`   | list | `[]`    | URL-decoded exact paths or prefixes no legitimate client visits, e.g. `["/admin-old/"]`. Percent-encoded equivalents match the same trap. Required for the honeypot to do anything. Entries must be absolute and specific: empty/whitespace or relative entries (which could never match) and a bare `/` (which would trap every visitor) are rejected at load. Invent paths specific to your site rather than copying generic ones, and `Disallow` them in robots.txt. |

### waf.signed_id

Reserves the signed-ID feature: opaque HMAC-bound identifiers whose forgery,
replay or cross-domain reuse is detectable. No flow mints signed IDs yet, so
this toggle is currently dormant.

This does **not** gate proof-of-work tamper detection. Forged or replayed PoW
challenge IDs always emit a tamper event, whether or not this is enabled; the
`waf.ip_behaviour` scoreboard counts it only when behavioural scoring is enabled.

| Option    | Type | Default | Description                                                   |
| --------- | ---- | ------- | ------------------------------------------------------------- |
| `enabled` | bool | `false` | Reserve the signed-ID feature (dormant; no minting flow yet). |

### allowlist / denylist

Static allowlists classify requests as **PoW exemptions**. Matches skip PoW
and challenge-only outcomes, while permanent denylists, existing behavioural
and admin bans, honeypots, WAF deny/block rules, GeoIP/reputation denies and
anomaly denies still apply. Keep every entry narrow; an exemption is not
identity or application authorization. `defaults.allowlist.paths` is inherited by every host,
known or unknown: the shipped example includes the fixed ACME http-01 prefix
as an optional entry for installations that use it on every HTTP vhost. Put it
under a specific domain instead when that is not true.

For public assets like `/robots.txt`, either use `allowlist.paths` or a
[per-path overlay](#per-path-overrides-domains-host-paths) with
`pow: { enabled: false }`. Both retain security checks, but only an exemption
suppresses WAF challenges instead of letting them degrade to deny when PoW is off. `ips`
match the client address Angie reports (`X-Guardian-IP`), not the
Angie-to-Guardian connection, so normal wiring needs no loopback entries;
allowlisting `127.0.0.1`/`::1` could turn a broken real-IP setup into a
PoW exemption for every proxied client. The allowlist supports:

| Option  | Type | Matching                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------- | ---- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ips`   | list | CIDRs or bare IPv4/IPv6 addresses.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `uas`   | list | Case-insensitive substring match on User-Agent. Empty or whitespace-only entries are rejected.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `paths` | list | Exact match, or prefix match when the entry ends with `/`. Matching is against the normalized request path (percent-decoded, dot segments and duplicate slashes resolved), so entries must be written in that same form or they could never match. Empty, whitespace-only, relative and non-normalized entries (`/admin//`, `/a/../admin`, `/%61dmin`) are rejected at load, as are entries containing `?` or `#` (only the path is matched: the query is cut before matching and a fragment never reaches the server), as is a bare `"/"`, which prefix-matches every URL and would exempt (or on the denylist, deny) every request. `waf.honeypot.paths` takes the same rules. |

The denylist enforces the same three options symmetrically: a match on
`ips`, `uas`, or `paths` is a terminal deny (reasons `denylist:ip`,
`denylist:ua`, `denylist:path`). Path entries match the decoded, normalized
request path, so encoded or dot-segment spellings of a listed path still
match. Keep `denylist.uas` entries narrow for the mirrored reason to the
allowlist warning below: the header is client-controlled, so a broad
substring (`bot`, say) hard-blocks every legitimate client that happens to
carry it, while an actual attacker just changes their UA.

Entries are matched literally, and anywhere in the header. That makes them
version-independent by construction: list only the stable leading part of the
User-Agent, up to and including the separator that precedes the version, and
every release matches. An entry of `curl/` covers `curl/8.5.0`, `curl/8.11.1`
and whatever ships next. Keep that trailing separator so a short entry cannot
also catch an unrelated product whose name merely starts the same way.

`uas` is a plain substring match on a client-controlled, freely forgeable
header. Reserve it for UAs you control (an internal uptime monitor, say).
**Never** put search-crawler names here (`uas: [ Googlebot ]`): any scraper
can claim that UA and skip PoW. Use `verified_bots` below
for crawlers instead; loading a config where an `allowlist.uas` entry
overlaps a configured bot fails fast for exactly this reason.

```yaml
defaults:
  allowlist:
    paths:
      - /.well-known/acme-challenge/ # ACME http-01 only, NOT all of /.well-known/
denylist:
  ips: []
```

Exempt clients skip default PoW and WAF/geo/reputation/anomaly challenge
outcomes, including challenge-derived subresource refusals. WAF challenge
rules are skipped in effective order so later deny/block rules still match,
even when `pow.enabled` is false. Non-exempt WAF challenges retain their deny
fallback when PoW is off. An explicit WAF `action: allow` remains terminal:
it honours earlier security stages but can override later rules and policy.

Exemptions do not disable event scoring, existing bans or admission/load
shedding, and do not automatically exclude IPs from kernel block offload.
Detailed admin decisions and structured decision logs expose `pow_exemption`
separately from the final action/reason: `allowlist:path`, `allowlist:ip`,
`allowlist:ua`, `verified_bot:<name>` or `header_exemption`. The first applicable
classification wins in that order of sources (static lists, crawler, header).
No credential/header values are included. Final response headers and decision
metrics describe the actual verdict; a denied exemption still reports its
security reason. Routine allows remain outside the recent-decision ring.

### verified_bots

`verified_bots` lets selected crawlers skip proof of work once Guardian
verifies their identity. WAF deny and block rules, bans, and other deny rules
still apply.
Set `verified_bots` per domain to choose which sites get crawler exemptions.
Set `defaults.verified_bots` to share settings across hosts. Hosts without a
`domains` entry use those defaults too.

Guardian checks both the User-Agent and source IP. Reverse-DNS presets check
the PTR hostname against the crawler’s published domains and confirm that it
resolves back to the source IP. Address-list presets use snapshots of published
IP ranges or, for KagiBot, IPs resolved from published hostnames.

| Option         | Type                 | Default    | Description                                                                                                                                                              |
| -------------- | -------------------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `bots`         | list                 | `[]`       | Bots to verify. Each entry needs `name`, plus non-empty `uas` and `domains` unless `name` is a built-in preset. Empty or whitespace-only UA needles are rejected.        |
| `dns_timeout`  | duration             | `1s`       | DNS budget for one first-sight verification.                                                                                                                             |
| `cache_ttl`    | duration             | `12h`      | How long a confirmed identity is cached; maximum one year (`8760h`).                                                                                                     |
| `negative_ttl` | duration             | `1h`       | How long a proven impostor is cached; maximum one year (`8760h`).                                                                                                        |
| `spoof_action` | `deny` \| `continue` | `continue` | On a definitive mismatch, `continue` follows ordinary site policy without a crawler exemption. `deny` rejects and scores a `bot_spoof` event on the normal request path. |

Built-in presets (need only `name`): `googlebot`, `google-special`,
`bingbot`, `applebot`, `yandexbot`, `baiduspider`, `duckduckbot`,
`qwantbot`, `mojeekbot`, `kagibot`, `marginalia`, `yahoo-slurp`, `sogou`,
`yeti`, `seznambot`, `googleother`, `amzn-searchbot`, `amazonbot`,
`arquivo-pt`, `ccbot`, `wikimedia-citoid`, `barkrowler`, `ahrefsbot`, `lumar`,
`oai-searchbot`, `perplexitybot`, `duckassistbot`, `claude-searchbot`,
`mistralai-index`, `discordbot`, `pinterestbot`, `chatgpt-user`,
`claude-user`, `perplexity-user`, `mistralai-user`, `amzn-user`.

The three DNS timing settings apply to forward-confirmed reverse DNS verification.
See [crawler purposes and verification sources](/guide/bots-ip-intel#search-crawlers-verified-bots-not-allowlist-uas).

- `googlebot` covers the Googlebot family and verifies hostnames under
  `googlebot.com`.
- `google-special` covers `AdsBot-Google`, `Mediapartners-Google`, and
  `APIs-Google` under `google.com`.
- Use a custom entry if a user-triggered Google fetcher such as Feedfetcher,
  Read-Aloud, or Apps Script needs a PoW exemption.

```yaml
domains:
  example.com:
    verified_bots:
      bots:
        - name: googlebot
        - name: bingbot
        - name: duckduckbot
        - name: kagibot
        - name: yahoo-slurp
        - name: ahrefsbot
```

For strict rejection, set `spoof_action: deny` alongside `bots`. An
unavailable verification source leaves the request unverified under either
setting.
