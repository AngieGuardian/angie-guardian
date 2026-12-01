# Wire it into Angie

For a typical installation, follow [Getting Started](/guide/getting-started#_3-install-and-wire-the-angie-configuration).
Add the Guardian upstream and limits once in `http {}`, then add both
Guardian includes to each protected `server {}`. Keep your existing
reverse-proxy, static-file or PHP configuration.

- Behind a CDN or load balancer? [Restore the real client IP](#preserve-the-real-client-ip-behind-a-proxy-or-cdn)
  before enabling protection.
- Using PHP or serving files directly? See [Static files and a PHP front controller](#static-files-and-a-php-front-controller).
- Using custom error pages? Check [location-level error page inheritance](#a-location-with-its-own-error-page-loses-the-styled-diversion).

Run `sudo angie -t && sudo systemctl reload angie` after making changes.

## One daemon, many virtual hosts

One Guardian daemon can protect multiple sites. Angie sends the host and
Guardian selects its domain policy or `defaults`. The example uses a reverse
proxy.

```nginx
# http {} context: Guardian's control-plane admission (rate and connection limits), then the REQUIRED
# keepalive upstream (connection reuse to the sidecar).
include angie-guardian-limits.conf;

upstream guardian {
    # Replace this TCP line with the commented Unix line if desired.
    server 127.0.0.1:8071;
    # server unix:/run/guardian/guardian.sock max_conns=512;
    keepalive 64;
}

# Only for this reverse-proxy example; static/FastCGI sites do not need it.
upstream my_application {
    server 127.0.0.1:8080;
}

# each protected server {} block:
include angie-guardian.conf;
include angie-guardian-location.conf;

location / {
    proxy_pass http://my_application;
}
```

Keep `angie-guardian.conf` at server scope. For selected locations only,
move `angie-guardian-location.conf` into each one you want to protect. Use
absolute include paths when your files are outside Angie's configured
prefix (normally `/etc/angie`).

::: details Use a Unix socket
Set the upstream to `server unix:/run/guardian/guardian.sock max_conns=512;`.
The default socket is `guardian:guardian` with mode `0660`. Add Angie's
worker user to the `guardian` group and restart Angie. Keep restricted
permissions so only trusted local processes can supply client identity.
:::

## Static files and a PHP front controller

Put both includes in the virtual host. Its public locations inherit
protection, including separate asset and API locations.

```nginx
server {
    server_name static.example.com;
    root /var/www/static.example.com;

    include angie-guardian.conf;
    include angie-guardian-location.conf;

    location / {
        try_files $uri $uri/ =404;
    }
}
```

For PHP, turn off the second auth check inside an `internal` front controller
that is reached only after an already authorised request. Keep the check on
publicly reachable PHP locations.

```nginx
server {
    server_name example.com;
    root /var/www/example/public;

    # Reused unchanged in every protected vhost.
    include angie-guardian.conf;
    include angie-guardian-location.conf;

    location / {
        # Existing site behavior stays exactly as it was.
        try_files $uri /index.php$is_args$args;
    }

    location ~ ^/index\.php(/|$) {
        default_type application/x-httpd-php;
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock; # use your real PHP-FPM target

        # Only try_files may enter this location. The original request was
        # already authorized in location /, so do not authorize it again.
        auth_request off;
        internal;
    }
}
```

Use `auth_request off` only for deliberate exceptions such as ACME, or for
an internal target whose incoming request has already been checked. Check
any pre-existing `auth_request` directives, which replace the inherited one.

::: details Example with a public ACME location

```nginx
server {
    include angie-guardian.conf;
    include angie-guardian-location.conf;

    location ^~ /.well-known/acme-challenge/ {
        auth_request off;                 # deliberate public exception
        root /var/www/acme;
    }

    location /assets/ { root /srv/site; }
    location /api/    { proxy_pass http://api; }
}
```

:::

## A location with its own error_page loses the styled diversion

A location with any `error_page` directive replaces the full inherited set.
Keep the server-level includes and repeat `angie-guardian-location.conf` in
that location to restore Guardian's challenge and denial pages.

```nginx
server {
    include angie-guardian.conf;
    include angie-guardian-location.conf;

    location / {
        try_files $uri $uri.html $uri/ =404;

        error_page 404 /404.html;             # cancels the inherited set here
        include angie-guardian-location.conf; # so re-arm it here

        location ~* ^/assets/ {               # declares no error_page,
            expires 1y;                       # inherits from location /
        }
    }
}
```

Put the repeated include before any local `401` or `403` mappings. The first
mapping for a status wins, and Guardian needs its `403` mapping to turn
load shedding into `503` with `Retry-After`. The shipped challenge handler
passes through Basic auth responses so browsers can still prompt for credentials.

## Fail-open without duplicating the site handler

By default, Angie continues with the site's original handler if Guardian
times out, cannot be reached, or returns `500`, `502`, `503` or `504`.
Keep Angie's rate and connection limits active during an outage.

To fail closed, comment out the `5xx` `error_page` line in
`/__guardian/auth`. If you also remove `@guardian_fail_open`, remove its
reference first. Application errors are handled by the site's own policy.

## Preserve the real client IP behind a proxy or CDN

Guardian uses Angie's `$remote_addr`. Behind a CDN or proxy, restore the
client address and trust only that provider's exact networks.

```nginx
# http {} context: use only the exact networks owned by your proxy/CDN.
set_real_ip_from 10.20.0.0/16;
set_real_ip_from 2001:db8:1234::/48;
real_ip_header X-Forwarded-For;       # or your provider's authenticated header
real_ip_recursive on;
```

For PROXY protocol, configure the listener and use
`real_ip_header proxy_protocol`. Verify client addresses in access logs
before enabling behavioural blocks or kernel offload.

## JSON access logs {#json-access-logs-for-the-anomaly-trainer}

Include the shipped `angie-json-log.conf` once in `http {}`. Select
`guardian_json` on each protected server that needs JSON logs.

```nginx
# http {}: include once; skip if already added by Getting Started.
include angie-json-log.conf;
# protected server {}
access_log /var/log/angie/example.com.access.json guardian_json;
```

The `guardian_json` format records Angie's `request_id`. Use it to
[find a retained Guardian decision in the dashboard](/guide/admin#ip-lookup).
See [Train the Anomaly Model](/guide/anomaly) for training log requirements.

## Keep Guardian decisions out of a Fail2Ban input log

Keep Fail2Ban pointed at the existing combined log. Exclude Guardian's
`deny`, `refuse` and `shed` actions by `$guardian_action`, so application
errors remain visible. Keep a separate, unconditional `guardian_json`
destination for the full record. Reuse an existing JSON log if you have one.

```nginx
# http {}, once. Use the shipped format, not a second JSON schema.
include angie-json-log.conf;

map $guardian_action $normal_access_log {
    default 1;
    deny    0;
    refuse  0;
    shed    0;
}

# protected server {}, alongside the shipped Guardian includes.
# Retain the filename/format your Fail2Ban jail already watches.
access_log /var/log/angie/access.log combined
    if=$normal_access_log buffer=32k flush=1m;
# Retain your existing JSON access/audit filename. This is unconditional.
access_log /var/log/angie/guardian_decisions.log guardian_json
    buffer=32k flush=1m;
```

Check location-level `access_log` directives. The location where processing
finishes determines which log settings apply. When switching an existing
log to JSON, rotate it at the format change and check its readers.

### Interpret authorization and final-response fields

`status` records the final HTTP response. `guardian_auth_status` records
the auth subrequest's final status, and `guardian_auth_upstream_status`
records its upstream attempts. Empty fields can mean authorization did not
run, or no auth upstream was contacted. Use both with Angie's error log to
distinguish a backend error from a fail-open or admission decision.

`guardian_action` and `guardian_reason` come from the auth stage. The
optional `guardian_pow_exemption` records a PoW exemption alongside the
final reason, which can still show a deny. The log keeps the original
method and URI through internal redirects.

::: details Example actions and statuses

| Outcome | Action | Reason | Auth / auth-upstream status | Final status |
| --- | --- | --- | --- | --- |
| Existing WAF rule | `deny` | `waf:wp-cms-probe` | `403` / `403` | 403 |
| Client cannot complete an interstitial | `refuse` | `pow:unchallengeable` | `401` / `401` | 403 |
| Tokenless navigation | `challenge` | `pow:no_token` | `401` / `401` | Usually 200 |
| Configured UA PoW exemption | `allow` | `default` | `200` / `200` | Application status |
| Local auth admission limit | `shed` | `admission:control_plane` | `403` / empty | 503 |
| Sidecar evaluation saturation | `shed` | `admission:max_inflight` | `403` / `403` | 503 |
| Connection refusal, default fail-open | Empty | Empty | `204` / `502` | Application status |
| Auth timeout, default fail-open | Empty | Empty | `204` / `504` | Application status |
| Unprotected request or early auth-basic rejection | Empty | Empty | Empty / empty | Actual response status |

:::

### Privacy and rollout

Restrict access and retention for logs containing URI queries and referers.
For a path-only log format, copy `guardian_json` under a new name and use
this variable in place of `$request_uri`.

```nginx
# http {}. $uri changes on internal redirects; $request_uri is original.
map $request_uri $guardian_original_path {
    "~^([^?]*)" $1;
}
```

Run `angie -t`, check the JSON records for a challenge, deny, application
`4xx` and failed auth hop, then test the retained log with Fail2Ban. Update
customized snippets together with the log format. Read the
[trainer input rules](/guide/anomaly#1-collect-json-access-logs) before
training on logs that include requests with empty Guardian actions.

## Front-door admission and application rate limits

The shipped `angie-guardian-limits.conf` caps Guardian's own work.

| Scope | Default limit | Response above the limit |
| --- | --- | --- |
| Challenge and redemption, each per host and IP | `30r/m`, burst 6 | `429` |
| Guardian assets, per host and IP | `20r/s`, burst 40 | `429` |
| Shared across challenge, redemption, assets and `/__guardian/auth` per Angie instance | 512 concurrent requests | `503` |

Set separate application limits based on backend capacity. Angie applies
them before `auth_request`. Use the
[hardening profile](/guide/angie-hardening) for parsing and request bounds,
and [attack mode](/guide/attack-mode) for optional stateless issuance and
load shedding. [Block offload](/guide/block-offload) can drop known blocked
clients before they reach Angie.

```nginx
# http {} context: application-specific, separate from Guardian's shipped
# control-plane admission (Guardian's rate and connection limits).
limit_req_zone  $binary_remote_addr zone=guard:10m rate=30r/s;
limit_conn_zone $binary_remote_addr zone=gconn:10m;

# in each protected server {}. Keep limit_conn here with the hardening include.
limit_conn gconn 20;                      # cap active requests per client
limit_conn_status 429;

# in each protected server {}, or in a narrower application location {}.
# limit_req runs before auth_request, so rejected requests do not reach Guardian.
limit_req zone=guard burst=60 nodelay;    # allow spikes, reject sustained floods
limit_req_status 429;
```

Keep application `limit_conn` directives at the same scope as the server
hardening include. If a location sets its own, repeat all limits that
should apply there.

```nginx
location /expensive/ {
    limit_conn angie_hardening_client 20;
    limit_conn angie_hardening_server 1024;
    limit_conn gconn 20;
}
```

### Volumetric 403 floods and the fast 403 optimization

Angie normally fetches the styled denied page from Guardian. During a large
deny flood, uncomment `return 403;` in `@guardian_denied` to serve a bare
`403` from Angie and save that second request to the sidecar.

## Site security headers and the challenge page

The shipped challenge and denied locations set their own Content Security
Policy (CSP). Their `add_header` directives replace every inherited
`add_header`, including the site's CSP. Keep the shipped policy so the
solver can run.

Re-add any site headers you need on those two responses in both locations.
For HTTPS sites that use HSTS, copy the site's existing value.

```nginx
location @guardian_challenge {
    # ... shipped directives, including the page CSP ...
    add_header Strict-Transport-Security "max-age=63072000" always;  # match your vhost
}
```

If the browser reports a CSP error on the challenge page, see
[Solver error](/guide/troubleshooting#the-challenge-page-says-solver-error).

## What the two hops relay

The auth subrequest decides, and `@guardian_challenge` serves the response.
The snippets relay the first hop's difficulty and refusal decision to keep
the response consistent with what Guardian logged. Forward the client's
`Accept`, `Sec-Fetch-*` and `Cookie` headers consistently across both hops.

::: details Variables and headers

| Variable | Relayed as | Why the second hop cannot work it out itself |
|---|---|---|
| `$guardian_action` | (logging only) | For [JSON access logs](#json-access-logs-for-the-anomaly-trainer) and the anomaly trainer. |
| `$guardian_reason` | (logging only) | The final auth-stage reason. |
| `$guardian_pow_exemption` | (logging only) | Separate PoW exemption classification; never replaces a WAF deny reason. |
| `$guardian_auth_status` | (logging only) | Auth subrequest status after local error handling. |
| `$guardian_auth_upstream_status` | (logging only) | Auth upstream status sequence, independent of the final upstream. |
| `$guardian_difficulty` | `X-Guardian-Difficulty` | A WAF or anomaly escalation raised the difficulty above the base, and the challenge hop runs neither. Clamped to the configured window on arrival, so a forged value can only make the client's own puzzle harder. |
| `$guardian_refusal` | `X-Guardian-Refusal` | Carries the auth hop's [challenge or refusal decision](/guide/troubleshooting#browser-challenge-refusals-and-frames) so the served response matches the logged decision, even during a hot reload. |

:::

## Request types and edge cases

- **POST, PUT and other writes.** Guardian checks the URL and headers.
  A challenged write needs to be retried after solving. Use a scoped PoW
  exception or suspicion policy for machine clients that cannot solve.
- **Uploads.** Set Angie's `client_max_body_size` for your application's
  needs. Guardian leaves request-body handling to Angie and the backend.
- **WebSocket and SSE.** Guardian checks the initial request. Angie and
  your backend handle the live connection and any upgrade headers.
- **HTTP/2 and HTTP/3.** Guardian sees the HTTP request after Angie parses
  it. Use the [hardening profile](/guide/angie-hardening) for protocol
  and resource limits.
