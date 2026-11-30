# What Guardian protects against

Guardian filters HTTP requests before Angie sends them to your application.
It blocks requests that match your security rules and uses browser puzzles
to make automated abuse more expensive.

## What Guardian defends against

| Threat | How Guardian helps |
| --- | --- |
| Scrapers and automated login attempts | Proof of work can challenge every visitor without a valid pass or only traffic flagged by policy. Repeated unsolved challenges increase the difficulty and can lead to a temporary IP block. |
| Scanners and malicious URLs | WAF rules check paths, query strings and headers for patterns such as dotfile probes and injection attempts. Behavioural scoring can block repeat offenders. |
| Bots impersonating trusted crawlers | Guardian verifies the crawler’s User-Agent and source IP before exempting it from PoW. Deny rules and active blocks still apply. |
| Abuse from known networks | GeoIP rules and reputation feeds can deny or challenge requests by country, network or IP range. |
| Challenge replay | Guardian binds each challenge to its host and client and tracks redemption to prevent reuse. A successful solve earns a signed cookie with a limited lifetime. |

## Where you need other protections {#what-guardian-does-not-defend-against}

| Risk | Where to handle it |
| --- | --- |
| Bandwidth and connection floods | Use upstream DDoS protection. Apply [Angie rate and connection limits](/guide/angie#front-door-admission-and-application-rate-limits) to traffic that reaches the server. |
| Slow clients, oversized requests and protocol abuse | Set timeouts and request limits with [Angie hardening](/guide/angie-hardening). |
| Malicious request bodies and application vulnerabilities | Validate bodies, authenticate users and patch vulnerabilities in your application. Guardian inspects URLs and headers. |
| Bots equipped to solve puzzles | Treat PoW as a cost for automation. Keep application quotas and login rate limits in place. |

## Trust boundaries you own

- **Keep the auth listener reachable only by Angie.** Guardian trusts the
  client identity Angie sends in `X-Guardian-*` headers. Use loopback or an
  isolated connection before enabling `trusted_proxy: true`.
- **Keep the admin listener private.** Use loopback or a protected management
  network, and use TLS for remote access. See [Admin API access](/guide/admin#admin-api-access).

### Response security headers

Keep the shipped security headers for the challenge, denied page and
dashboard. See [Site security headers and the challenge page](/guide/angie#site-security-headers-and-the-challenge-page)
when adding a site-wide Content Security Policy.

## Fail-open by design

With the shipped Angie configuration, the site keeps serving if Guardian is
unreachable. Requests continue through the original site handler while
Guardian protection is unavailable. Alert on [liveness and store readiness](/guide/production#probes-liveness-vs-readiness)
so you can spot that degradation.

During overload, Angie admission limits and optional Guardian
[load shedding](/guide/attack-mode#load-shedding-max-inflight-default-0-off)
can reject excess requests with `429` or `503`.

## Reporting a vulnerability

Report vulnerabilities privately using the
[Security Policy](https://github.com/AngieGuardian/angie-guardian/blob/main/SECURITY.md).
