# Admin API & Dashboard

Use the dashboard to check Guardian's health, investigate traffic and manage
IP blocks. Use `guardianctl` for terminal access and the
[Admin API](/reference/admin-api) for automation.

## The reporting dashboard

Set `admin.dashboard: true` and open `http://127.0.0.1:8072/` on the Guardian
host. The admin listener (`admin.listen`) redirects you to `/admin/dashboard`.
The authorization listener is separate.
Sign in with your admin token. On a standard install, it is in
`/var/lib/guardian/admin.token`. The browser keeps it in the current tab's
session. See [Admin API access](#admin-api-access) for remote access.

![Guardian Overview showing protection counts, server traffic, and a breakdown of recent decisions](/dashboard.png)

Use the refresh control to change the update interval or pause it. The
dashboard shows one Guardian instance. For longer history, alerts and fleet
totals, use [Prometheus and Grafana](/guide/production#prometheus-grafana).

### System health

Open **Health** to check store latency and errors, load shedding, block
offload, proof-of-work fallbacks, attack posture and feed health. A red store warning can appear
while Guardian continues serving traffic in fail-open mode.

Disabled reputation feeds, proof of work and automatic attack detection
count as **Healthy**. Their cards show **Disabled**. If all active checks
pass, the summary reads **All Systems Operational**. You may briefly see
**Observing** while Guardian collects a second sample after opening the page.

Use **Domains** to check which policies are active, **Anomaly baselines** to
check model coverage on **Health**, and **Intelligence** for GeoIP databases
and feed refresh errors. **Crawler Feeds** shows the background crawler address lists,
their source, last successful refresh, and whether each list is still usable.

![Health page showing component checks and recent health history](/dashboard-health.png)

### Traffic observer

The **Traffic observer** panel on **Activity** appears when observation is enabled. It shows
the latest complete minute and recent periods of sustained traffic pressure
on the selected hosts and routes. See [Traffic observer](/guide/traffic-observer)
for setup and how to interpret the readings.

### Find IP or request ID {#ip-lookup}

Use **IP Lookup** to look up an IP address or trace a request to its
retained Guardian decision.

#### Look up an IP address

Enter an IPv4 or IPv6 address in **IP Lookup**. You can also click an IP in
**Recent decisions**, **Active blocks** or **Top offenders** to open **IP Details**
without leaving the page. Both views show block status, location, network data,
feed matches and retained activity, with controls to block or unblock the IP.
Choose **Open Full IP Lookup** for a bookmarkable `?ip=` URL.

![IP Details panel showing block controls and recent activity while the Decisions page remains open](/dashboard-ip-details.png)

![IP lookup with block controls, GeoIP and ASN data, and recent decisions](/dashboard-lookup.png)

#### Find a request from the Angie access log

Paste the `request_id` from a protected site's `guardian_json` access log, or
click an ID in **Recent decisions** to open **Request Details** in place. On
narrow layouts, open **View** to find the request ID.
The panel shows the action, reason and request details. Select the IP to
inspect it, or use **Open Full Request Lookup** for a shareable URL.

![Request Details for a challenge showing the full request ID, the Angie access-log hint, and the Copy Request ID button](/dashboard-request-details.png)

**Before upgrading Guardian**, replace `angie-guardian.conf` and
`angie-guardian-location.conf` with the release copies, or merge their changes
into your local snippets. Update `angie-json-log.conf` if you use `guardian_json`.
Run `sudo angie -t && sudo systemctl reload angie` on every Angie instance
that sends traffic to Guardian. Once the old Angie workers have drained,
upgrade Guardian. This order ensures that Angie overwrites any client-supplied
request ID before the new daemon starts trusting the header.

Query the replica that handled the request while its row is retained.
Ordinary allows and Angie-local rejections may have no decision row.

### Recent decisions

Filter by action or use **Add filter** for an exact host, reason category,
country, path or User-Agent. Click those values in the feed or **Top offenders**
to filter further. **Rows → all retained** loads all matching rows in this
instance's recent window. Free-text search scans the loaded rows.

![Recent Decisions filtered to challenges with Geo, Request ID and User-Agent visible](/dashboard-decisions.png)

A `refuse` row means Guardian withheld a challenge. A PoW exemption appears
below the final reason so you can still see why the request was denied or
blocked. The feed records non-allow decisions and PoW outcomes, and clears on
restart.

### Graphs

- **Traffic Activity** and **Decision Breakdown** appear on **Overview** and
  **Activity**. Use **Window** to choose a range from **5m** to **All**. The
  **Activity** page also shows **Decisions by reason over time**.
- **Totals** counts from daemon start. Use the PoW funnel to see how many
  challenges were solved, and **Solve time by domain** or **by client** to
  spot puzzles that may be too costly. Client groups use a sample and
  approximate device types from User-Agent strings.
- Under **Per-domain traffic**, select **count** for volume or **share** to
  compare each site's mix of decisions on the same scale.

![Activity charts showing decision trends, proof-of-work outcomes and per-domain traffic](/dashboard-activity.png)

For total HTTP traffic, including requests Angie serves directly, see
[Server traffic](#server-traffic-angie-api).

### Top offenders

Rank the IPs, hosts, paths, reason categories, User-Agents and countries behind
recent non-allow decisions. Click an IP to look it up or a category to filter
**Recent decisions**.

![Top Offenders with a world map and six rankings for recent non-allow decisions](/dashboard-map.png)

#### World map

The map appears when you configure a [GeoIP location database](/guide/bots-ip-intel#country-or-city-both-go-in-location-db).
Click a country to filter the **Decisions** page. Hold **Ctrl** or **Cmd** to zoom
with the mouse wheel, or pinch on a touchscreen. **Reset view** restores the
world view. The country table includes places listed as **Not on map**.

### Server traffic (Angie API)

**Server traffic** adds total requests, live connections, status codes,
bandwidth, upstream health and cache activity to the dashboard. It uses
[Angie's HTTP API](#enabling-the-angie-api) and shows panels for the counters
configured on your instance. When server-zone data is available, **Overview**
also shows request rate and response totals.

![Angie traffic dashboard with request rates, response codes and upstream health](/dashboard-angie.png)

### Reloading the config

**Reload config** preflights the file before applying it. The dashboard names
settings that require a restart and displays validation errors. An invalid
or rejected reload leaves the current policy active.

### Runtime diagnostics

Set `admin.diagnostics_enabled: true` and restart Guardian. Click **Capture
and download profiles** or run:

```sh
sudo guardianctl diagnostics status
sudo guardianctl diagnostics capture --out guardian-goroutines.tar
```

The archive contains a regular goroutine profile and a leak profile. A capture
runs a GC cycle and can briefly affect latency. Each daemon allows one capture
at a time with a 60-second cooldown. Keep archives private, and use both
profiles when investigating a stall: the leak detector catches only goroutines
the runtime can prove will never unblock.

See the [CLI diagnostics workflow](/reference/cli#runtime-diagnostics) for
extracting and reading the profiles with `go tool pprof`.

## Everyday operations

In **Active blocks**, enter an IP, duration and reason to place a block, or
click **Unblock** beside an existing entry.

| To | Run |
| --- | --- |
| Check liveness and store readiness | `sudo guardianctl health` |
| Check why an IP is blocked | `sudo guardianctl status 203.0.113.9` |
| Inspect recent activity for an IP | `sudo guardianctl decisions --ip 203.0.113.9` |
| Block an IP for two hours | `sudo guardianctl block 203.0.113.9 --reason "manual abuse" --ttl 2h` |
| Unblock an IP | `sudo guardianctl unblock 203.0.113.9` |
| Check or apply a config edit | `sudo guardianctl reload --check`, then `sudo guardianctl reload` |

`guardianctl` reads the direct admin endpoint and credentials from
`/etc/guardian/guardian.yaml`. If that file is invalid, use the known listener
and persistent token file directly:

```sh
sudo guardianctl --endpoint http://127.0.0.1:8072 \
  --token-file /var/lib/guardian/admin.token status 203.0.113.9
```

See the [CLI reference](/reference/cli#guardianctl) for the full command set.

### Unblocking an IP

Unblocking clears the active block, its triggering counters and challenge
escalation. It resets repeat-offender backoff by default. To retain that
history, clear the dashboard checkbox or use `guardianctl unblock <ip> --keep-backoff`.
Static denylist entries and WAF rules still apply.

Automatic reblocking pauses briefly while the reset settles. To restore a
block immediately, place one manually. See the
[unblock endpoint](/reference/admin-api#delete-admin-blocks-ip) for partial
reset results.

### Blocking an IP range at runtime

For CIDR ranges, use a [local reputation deny feed](/guide/bots-ip-intel#ip-reputation-feeds)
on domains with `reputation.enabled: true`:

```yaml
reputation:
  feeds:
    - name: ops-blocklist
      file: /etc/guardian/ops-blocklist.txt
      action: deny
```

Create the file before enabling the feed. Add a CIDR on its own line, such as
`198.51.100.0/24`. Guardian reloads file edits automatically. Remove the CIDR
to lift the deny. For a fleet, use a shared URL feed and account for its
refresh interval.

## Admin API access

Keep the plain HTTP listener on loopback. For remote access, use a protected
TLS or mTLS endpoint and preserve the dashboard's security headers.

Admin data and operations require `Authorization: Bearer <token>`. Guardian
uses `admin.token` or `ADMIN_TOKEN` first, then `admin.token_file`. It creates
the configured token file on first start. If neither is configured, a loopback
listener logs a temporary token at startup. A non-loopback bind requires a
configured token.

`/healthz` and `/readyz` are open. `/metrics` is open by default; set
`admin.metrics_auth: true` to require the admin token.

```sh
TOKEN=$(sudo cat /var/lib/guardian/admin.token)
A=http://127.0.0.1:8072
curl -fsS -H "Authorization: Bearer $TOKEN" "$A/admin/blocks/203.0.113.9"
curl -fsS -H "Authorization: Bearer $TOKEN" "$A/admin/decisions?ip=203.0.113.9&limit=20"
```

The [Admin API reference](/reference/admin-api) covers filters, automation,
key rotation and response fields.

## Enabling the Angie API

Add `status_zone $host;` to each protected `server {}`. Add a named
`status_zone` inside a `location {}` for per-path counters.

Install the [Angie status snippet](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/angie-status.conf)
in `/etc/angie/` and add `include angie-status.conf;` inside `http {}`.
It serves `/status/` on loopback port
`81`. Keep that listener private. Guardian reads the counters and relays them
to the dashboard through its authenticated API.

Set this in `guardian.yaml`:

```yaml
admin:
  angie_api:
    url: http://127.0.0.1:81/status/
```

Validate both configurations, reload Angie and restart Guardian to apply the
new admin setting.

### What each panel needs

| Dashboard panel | Angie configuration |
| --- | --- |
| Requests, rates, status codes and bandwidth by server | `status_zone` inside `server {}` |
| Per-location traffic | `status_zone` inside `location {}` |
| Upstream peers and latency | `zone` inside `upstream {}` |
| Proxy cache hit rates | `proxy_cache_path` with a `keys_zone` |
| Rate-limit counters | `limit_req_zone` or `limit_conn_zone` |
| Shared-memory use and allocation failures | Shared-memory zones |

Angie version and connection counts are available as soon as the API is
connected. Rate charts fill in from the moment you open the dashboard and
start a fresh window when Angie reloads.
