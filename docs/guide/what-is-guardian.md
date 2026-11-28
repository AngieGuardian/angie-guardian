# What is Angie Guardian?

Angie Guardian helps protect websites behind [Angie](https://en.angie.software/)
from bots and abusive requests. It combines a web application firewall (WAF)
with proof-of-work challenges that make automated traffic more expensive.

## How it works

Guardian runs beside Angie as a separate service. Angie uses its built-in
`auth_request` directive to ask Guardian what to do with a protected request.

- **Allow.** Angie serves the request as usual.
- **Challenge.** The visitor's browser solves a short puzzle and earns a
  signed cookie so it can continue browsing without solving on every request.
- **Deny.** Angie stops the request before it reaches your application.

Guardian checks the URL and request headers. Your application handles
request-body validation. WAF deny and block rules still apply to visitors
with a valid cookie.

## What you can configure

- **WAF rules and IP blocks.** Match paths, query strings or headers, and
  temporarily block repeat offenders. See [WAF rules](/guide/configuration#waf-rules).
- **Browser challenges.** Use the default SHA-256 puzzle and choose whether to
  challenge all unvouched visitors or only suspicious traffic. See
  [Proof-of-work algorithms](/guide/pow-algorithms).
- **Crawler and network policies.** Verify known crawlers and apply rules by
  country, network or IP reputation. See
  [Bots, GeoIP & Reputation](/guide/bots-ip-intel).
- **Anomaly scoring.** Optionally train a model from Angie access logs to
  flag unusual requests. See [Train the Anomaly Model](/guide/anomaly).

## Integration paths

Use the **sidecar** for proof of work, IP blocks and the built-in dashboard.
It works with a standard Angie installation. For an in-process WAF that
uses no shared state, see the optional [WASM module](/guide/wasm).

Follow [Getting Started](/guide/getting-started) to install the sidecar and
verify your first protected request.

## Performance

These single-node benchmarks measure Guardian directly over loopback. Each
cell shows **requests per second / p50 latency / p99 latency**.

| Backend | allow | token | deny | refuse auth | refuse 403 | challenge write |
|---|---|---|---|---|---|---|
| `memory` (ephemeral)              | 180k / 0.13ms / 1.8ms | 173k / 0.16ms / 1.7ms | 157k / 0.14ms / 2.3ms | 172k / 0.15ms / 1.8ms | 179k / 0.15ms / 1.7ms | **160k / 0.29ms / 1.6ms** |
| `pebble` (async, default durable) | 185k / 0.14ms / 1.7ms | 172k / 0.15ms / 1.8ms | 188k / 0.13ms / 1.7ms | 173k / 0.15ms / 1.8ms | 180k / 0.15ms / 1.7ms | **152k / 0.32ms / 1.6ms** |
| `pebble` (sync, fully durable)    | 183k / 0.14ms / 1.7ms | 172k / 0.15ms / 1.8ms | 189k / 0.14ms / 1.7ms | 174k / 0.15ms / 1.8ms | 178k / 0.15ms / 1.7ms | **35k / 1.5ms / 5.1ms** |
| `buntdb` (async, single-file)     | 182k / 0.13ms / 1.8ms | 170k / 0.14ms / 1.8ms | 155k / 0.13ms / 2.4ms | 179k / 0.16ms / 1.7ms | 173k / 0.14ms / 1.8ms | **56k / 1.2ms / 4.8ms** |
| `redis`·`valkey` (fleet)          | 94k / 0.64ms / 1.3ms  | 93k / 0.64ms / 1.4ms  | 162k / 0.13ms / 2.3ms | 97k / 0.62ms / 1.4ms | 184k / 0.15ms / 1.7ms | **49k / 1.2ms / 2.5ms** |

The two refusal columns measure separate hops. See
[Load Testing](/guide/load-testing#benchmark-results) for the benchmark setup
and [Choosing a store backend](/guide/production#choosing-a-store-backend)
for deployment guidance.

## License

Angie Guardian is free software, released under the
[AGPL-3.0](https://github.com/AngieGuardian/angie-guardian/blob/main/LICENSE)
license, copyright Melroy van den Berg.
