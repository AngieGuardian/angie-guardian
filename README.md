# Angie Guardian

**A self-hosted web application firewall and proof-of-work bot defence for [Angie](https://angie.software/).**

Protect websites and APIs from automated abuse before it reaches your application.
Guardian runs alongside Angie and lets you set a different policy for each site.
Challenge suspicious browsers, block repeat offenders, and let verified crawlers through.

[Get started](https://angieguardian.org/guide/getting-started) ·
[Explore the dashboard](https://angieguardian.org/guide/admin) ·
[Download a release](https://github.com/AngieGuardian/angie-guardian/releases)

![Guardian Overview showing active blocks, request rates, HTTP responses and recent firewall decisions](docs/public/dashboard.png)

## Features

- **Tune protection per site.** Match paths, queries, HTTP methods, headers and
  User-Agents with literal or RE2 rules. Reload policies while Angie serves traffic.
- **Make automated requests more expensive.** Browser challenges use SHA-256
  or memory-hard Argon2id. A signed cookie lets returning visitors skip repeat
  puzzles. An optional fallback supports browsers without JavaScript.
- **Catch repeat offenders.** Combine behavioural scoring, honeypots and failed
  challenges to block abusive IPs for progressively longer periods.
- **Recognise legitimate bots.** Verify crawler identities through DNS or
  published IP ranges. Apply GeoIP and reputation policies to other clients.
- **Spot unusual traffic.** Train a model offline from Angie access logs and
  use anomaly scores to adjust challenge difficulty during a request.
- **Investigate from one screen.** See why a request was challenged, match its
  ID to an Angie access log, and block or unblock an IP without leaving the feed.

## Quick Start

On Debian or Ubuntu with systemd and Angie installed, run the installer as follows.

```sh
curl -fsSL https://raw.githubusercontent.com/AngieGuardian/angie-guardian/main/scripts/install.sh | sudo bash
```

The installer downloads the latest release, verifies its checksum, starts
Guardian and installs the CLI and Angie configuration snippets.

**Connect your sites to Guardian.** The installer leaves your virtual hosts
untouched. Follow the [Getting Started guide](https://angieguardian.org/guide/getting-started)
to add the required includes, reload Angie and verify a protected request.

For a pinned version, use the [manual installation guide](https://angieguardian.org/guide/manual-installation).
Linux packages are available for amd64 and arm64.

## How It Works

Angie sends Guardian a lightweight internal authorization request without the
request body. Guardian evaluates the site's policy and returns a decision.

- **Allow** — Angie continues to your existing static file, FastCGI or proxy handler.
- **Challenge** — the browser solves a single-use puzzle bound to the domain and
  client IP. Guardian verifies the solution and issues a signed pass.
- **Deny** — Angie rejects the request before it reaches the application.

A valid pass still goes through WAF deny and block rules.

## Performance

With the default Pebble store, Guardian handled **185,000 allow checks per
second** and **152,000 challenge issuances per second** in separate benchmarks.

| Store | Allow checks/s | Pass checks/s | Challenges issued/s |
|---|---:|---:|---:|
| Pebble (async, default) | 185,000 | 172,000 | 152,000 |
| Pebble (sync) | 183,000 | 172,000 | 35,000 |
| In-memory | 180,000 | 173,000 | 160,000 |
| BuntDB (async) | 182,000 | 170,000 | 56,000 |
| Redis / Valkey | 94,000 | 93,000 | 49,000 |

These figures measure Guardian directly over loopback on an AMD Ryzen
Threadripper 7960X with 64 connections. Each result is the median of three
fixed-work runs. Challenge tests used warmed, fully populated counter caches.
End-to-end throughput also depends on Angie, the network and your application.

[See latency results, methodology and reproduction commands](https://angieguardian.org/guide/load-testing)

## Deployment Options

| Use case | Recommended setup |
|---|---|
| Protect one server | Run `guardiand` alongside Angie with the default embedded Pebble store. |
| Share blocks and challenge state across replicas | Run Guardian with [Redis or Valkey](https://angieguardian.org/guide/production#choosing-a-store-backend). |
| Run in containers | Use the [Docker deployment guide](https://angieguardian.org/guide/production#docker). |
| Run stateless WAF rules inside Angie | Use the optional [WebAssembly module](https://angieguardian.org/guide/wasm). |

The sidecar provides the full feature set. The WebAssembly module handles
stateless checks only and denies matches that would require a challenge or
persistent block.

## Documentation

| Task | Guide |
|---|---|
| Connect Guardian to a site | [Angie integration](https://angieguardian.org/guide/angie) |
| Configure policies and challenges | [Configuration](https://angieguardian.org/guide/configuration) and [proof-of-work algorithms](https://angieguardian.org/guide/pow-algorithms) |
| Verify crawlers and use reputation feeds | [Bots and IP intelligence](https://angieguardian.org/guide/bots-ip-intel) |
| Investigate requests and manage blocks | [Admin dashboard](https://angieguardian.org/guide/admin), [CLI](https://angieguardian.org/reference/cli) and [Admin API](https://angieguardian.org/reference/admin-api) |
| Monitor production traffic | [Prometheus and Grafana](https://angieguardian.org/guide/production#prometheus-grafana) |
| Respond to a traffic spike | [Incident runbook](https://angieguardian.org/guide/ddos-incident-runbook) |

## Contributing

The [development guide](https://angieguardian.org/guide/development) covers
building from source, running tests and seeding a local dashboard.
See [ARCHITECTURE.md](ARCHITECTURE.md) for the request lifecycle and
[test policy](test/e2e/AGENTS.md) for local and CI coverage.

## Security

Review the [security model and limitations](https://angieguardian.org/guide/threat-model).
Report vulnerabilities privately using [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE), © Melroy van den Berg
