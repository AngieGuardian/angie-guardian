# Run it in Production

## Configuration

Use `/etc/guardian/guardian.yaml` or specify another path with `-config`.
Start from the [annotated example](/examples#the-full-annotated-example) and
keep the config readable by the service and writable only by root. Validate
edits with `guardiand -t`, then [reload Guardian](/guide/configuration#hot-reload).

Keep `log_level: warn` for routine operation. Switch to `info` temporarily
to log decisions. These include client identity and the full raw URI and
query, so restrict access and retention.

For HTTP attacks, use the [incident runbook](/guide/ddos-incident-runbook)
and rehearse with the [staging drill](/guide/ddos-drill). Bandwidth,
connection, TLS handshake and QUIC floods require upstream mitigation.

## Installation

### systemd

#### Recommended: one-command installer

On supported Debian and Ubuntu hosts, run:

```sh
curl -fsSL https://raw.githubusercontent.com/AngieGuardian/angie-guardian/main/scripts/install.sh | sudo bash
```

The installer verifies the release, starts Guardian and preserves existing
configuration files. Review `guardian.yaml`, then follow
[Getting Started](/guide/getting-started) to wire it into Angie. Run
`sudo angie -t` before reloading Angie.

#### Optional: manual installation

For a pinned release, another Linux distribution or a source build, follow
[Manual Installation](/guide/manual-installation).

#### Filesystem layout and ownership

| Path | Contents | Owner | Mode |
| --- | --- | --- | --- |
| `/etc/guardian/` | Config and WAF rules | `root:guardian` | Directory `0710`, subdirs `0750`, files `0640` |
| `/var/lib/guardian/` | Signing keys, admin token and local store | `guardian:guardian` | Directory `0700`, secrets `0600` |
| `/run/guardian/` | Auth Unix socket | `guardian:guardian` | Directory `0755`, socket `0660` by default |

Set the group on `/etc/guardian` during a manual installation. The service
needs group traversal to open its configuration. Follow the
[ownership commands](/guide/manual-installation#_2-configure-guardian).

#### Startup readiness and watchdog

The unit waits for every configured listener to answer `/healthz` before
reporting startup complete. Its 30-second watchdog restarts a hung daemon.
Check store availability separately with
[`/readyz`](#probes-liveness-vs-readiness).

### Docker

Set `GUARDIAN_VERSION` to the release you want to run:

```sh
export GUARDIAN_VERSION=1.7.0
docker pull "ghcr.io/angieguardian/angie-guardian:${GUARDIAN_VERSION}"
# Or from GitLab:
docker pull "registry.melroy.org/melroy/angie-guardian:${GUARDIAN_VERSION}"
```

#### Production Docker Compose stack

The [Compose example](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/docker/compose.yaml)
runs Angie, Guardian and a demo backend. From a checkout of the repository:

```sh
cd deploy/docker
docker compose up -d
```

Compose uses the GHCR image by default. To use the GitLab registry, add this
`compose.override.yaml` alongside `compose.yaml` before running `docker compose up -d`.

```yaml
services:
  guardiand:
    image: registry.melroy.org/melroy/angie-guardian:${GUARDIAN_VERSION:-latest}
```

The example serves the protected site at `127.0.0.1:8080` and the admin
listener at `127.0.0.1:8072`. Its healthcheck uses `guardiand -healthcheck`.

Before adapting it for production:

- Replace the demo backend and the sample `admin.token`. Use your own
  credential or set `admin.token_file` on a persistent volume.
- Keep auth port `8071` on a network accessible only to trusted proxies.
  Use `trusted_proxy: true` for the non-loopback container listener.
- Mount configuration and rules read-only. Keep the
  `/var/lib/guardian` and `/etc/guardian/keys` volumes across replacements
  to retain store state and signing keys.

The example bind-mounts the configuration and rules as individual files. If
your editor saves by atomically replacing a file, the container still sees the
old file. Run `docker compose up -d --force-recreate guardiand` to pick up the
replacement. For regular atomic saves, bind-mount the containing directories
read-only. When the updated files are visible inside the container, reload using
`docker kill -s HUP <container>` or [`POST /admin/reload`](/reference/admin-api#post-admin-reload).

<span id="optional-running-the-anomaly-trainer"></span>

## Running the anomaly trainer

Enable this optional job only for model-based anomaly scoring.
`guardian-train` builds a model from Angie JSON access logs. Set
`waf.anomaly.model` to the resulting file. See
[Train the Anomaly Model](/guide/anomaly) for the log format and thresholds.

### Preferred systemd timer

The shipped timer runs weekly. Its helper checks required domains, input
validity and score drift before promoting a model.

Extract the release archive matching `guardiand -version` and run these
commands from that directory. The host installer already installs the
`guardian-train` binary.

```sh
# Manual installation only:
sudo install -Dm755 guardian-train /usr/local/bin/guardian-train
sudo install -Dm755 deploy/guardian-train-update \
  /usr/local/libexec/guardian-train-update
sudo install -Dm644 deploy/guardian-train.service \
  /etc/systemd/system/guardian-train.service
sudo install -Dm644 deploy/guardian-train.timer \
  /etc/systemd/system/guardian-train.timer
sudo install -o root -g root -m600 deploy/guardian-train.env \
  /etc/guardian/trainer.env
sudoedit /etc/guardian/trainer.env
```

In `trainer.env`, set `GUARDIAN_TRAIN_EXPECTED_DOMAINS` to the domains that
use anomaly scoring and select a representative 7–14 days of protected
JSON access logs, including rotations. Keep `GUARDIAN_TRAIN_MAX_INVALID=0`
unless you have investigated the bad input. Prefer a separate comparison
window when retention allows.

Run once and review the journal before enabling the timer:

```sh
sudo systemctl daemon-reload
sudo systemctl start guardian-train.service
sudo journalctl -u guardian-train.service -n 50 --no-pager
```

After the first model is promoted, enable `waf.anomaly` in `guardian.yaml`,
validate and reload:

```sh
sudo -u guardian /usr/local/bin/guardiand \
  -config /etc/guardian/guardian.yaml -t
sudo systemctl reload guardiand
sudo systemctl enable --now guardian-train.timer
sudo systemctl list-timers guardian-train.timer
```

- Pause training during attacks, load tests, launches or outages by creating
  `/etc/guardian/trainer.disabled`. Remove the file to resume.
- Guardian picks up replacements within 10 seconds. Check for
  `anomaly model reloaded` and review the score distribution before
  tightening thresholds. Keep a valid model on disk for restarts, read-only
  for the daemon.
- For rollback, the helper saves the previous model at
  `/var/lib/guardian-training/model.previous.json`. The same directory
  holds `comparison-report.json`. See the
  [update helper](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/guardian-train-update)
  for dry runs.

For Docker, run the trainer on the host or in a separate batch job. Mount a
model **directory** read-only so atomic file replacements reach the container:

```yaml
services:
  guardiand:
    volumes:
      - ./guardian-models:/etc/guardian/models:ro
```

Set `waf.anomaly.model: /etc/guardian/models/model.json`. Publish the same
model to every replica and check each reload.

## Choosing a store backend

The store holds blocks, counters, spent challenges and bot verdicts.

| Backend | Use it for | What to configure |
| --- | --- | --- |
| `memory` | One instance when state loss on restart is acceptable | No disk path. A restart can reopen the remaining `challenge_ttl` replay window. |
| `pebble` | One instance with persistence. Recommended for durable local storage. | Set `store.path` to a directory. Set `sync: true` for fsync on each write. |
| `buntdb` | One instance with single-file storage | Set `store.path` to a file and leave `sync: false`. |
| `redis` | Multiple instances sharing state | Set a standalone Redis or Valkey endpoint. |

The default `store.sync: false` can lose unflushed writes after an OS or
power failure. Benchmark the new-client issuance rate when choosing a backend.
See [performance measurements](/guide/what-is-guardian#performance) and
[store settings](/reference/configuration#store).

### Multi-instance (Redis/Valkey)

Point every replica at the same standalone endpoint and use a dedicated logical
database per deployment. Guardian uses plaintext TCP. Use a private network
with authentication or a verified TLS tunnel. Use a stable endpoint for failover.

```yaml
store:
  backend: redis
  addr: redis.internal:6379
  # Set REDIS_PASSWORD in the service environment if required.
signing_key_file: /var/lib/guardian/ed25519.key
previous_key_dir: /var/lib/guardian/keys.d
```

Share both key paths on a filesystem with cross-host advisory locking and
atomic rename. Check those properties on NFS. If you distribute keys
asynchronously, designate one rotator and finish distributing each rotation
before starting another. Test mount recovery because unreadable key files
can interrupt challenge issuance, token signing and verification.

## GC tuning for peak throughput

Start with the Go defaults. Raising `GOGC` can improve throughput at the
cost of RAM. `GOMEMLIMIT` is a soft Go runtime limit. Leave RSS headroom for
file mappings and other memory outside that limit.

For a service capped at 1 GiB, try this in a systemd drop-in:

```ini
[Service]
Environment=GOGC=400
Environment=GOMEMLIMIT=800MiB
```

Compare throughput, p99 latency, GC CPU and peak RSS under your workload.
In a local native HTTP benchmark with Pebble, `GOGC=800` and
`GOMEMLIMIT=800MiB` raised cached-token throughput from 276k to 308k
requests/s and peak RSS from 50 to 119 MiB. See
[load testing](/guide/load-testing) and
[Argon2id capacity](/guide/pow-algorithms#server-capacity-and-saturation).

## Memory footprint

Guardian bounds its in-process caches. Budget for those structures and for
the selected store, especially when using an embedded backend.

- Verified-token and counter caches each cap at 131,072 entries.
- The recent-decisions ring holds 4,096 entries by default, up to 16,384.
  Longer URIs and User-Agents use more memory per entry.
- Concurrent bot DNS lookups are capped. DNS verdicts, blocks and spent
  challenges live in the store with a TTL. Published crawler lists are
  queried in memory and can be cached on disk.

## Dashboards and metrics

### Built-in dashboard

Set `admin.dashboard: true`, open `/admin/dashboard` and enter the admin
token. See [Admin API & Dashboard](/guide/admin#the-reporting-dashboard).

### Prometheus + Grafana

Scrape `/metrics` on the admin listener and import the
[Grafana dashboard](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/grafana-dashboard.json)
for history and fleet-wide views. Metrics are open by default. Set
`admin.metrics_auth: true` to require the admin token. The health probes stay
open.

The authenticated example below is for loopback only. For a remote scraper,
enable `admin.metrics_auth`, target a protected HTTPS endpoint for `/metrics`,
and set `scheme: https` in the Prometheus job. Keep TLS certificate verification
enabled to protect the admin token in transit.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: angie-guardian
    authorization:
      credentials_file: /etc/prometheus/guardian-admin-token
    static_configs:
      - targets: ["127.0.0.1:8072"]
```

### Alerting

Install the [shipped Prometheus rules](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/alerts.yaml)
and add them to `prometheus.yml`:

```yaml
rule_files:
  - /etc/prometheus/rules/angie-guardian-alerts.yaml
```

The rules select `job="angie-guardian"`. Update the selectors if you use a
different job name, then validate with `promtool check rules`.
Prioritise `GuardianStoreDown`: process liveness can stay green while
store-dependent protection degrades.

### Probes: liveness vs readiness

| Probe | Use it for |
| --- | --- |
| `/healthz` | Process liveness on each configured listener. Use for systemd startup and container health checks. |
| `/readyz` | Store readiness on the admin listener. A pending, failed or stale probe returns `503`. Use for startup and rollout checks. |

With shared Redis or Valkey, alert on store readiness and use process liveness
for ongoing routing. A shared store outage makes every replica return `503`
on `/readyz` while Guardian continues to serve traffic.

## Key rotation

Configure `previous_key_dir`, then call
[`POST /admin/rotate-key`](/reference/admin-api#post-admin-rotate-key).
Replicas sharing both key paths refresh automatically. Retired keys can verify
pre-rotation tokens for up to 30 days. Archive or delete older files to keep
the directory scan small.
