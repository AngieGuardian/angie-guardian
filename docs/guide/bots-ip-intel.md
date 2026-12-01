# Bots, GeoIP & Reputation

Guardian verifies search crawlers and applies network policy by country,
ASN, or IP reputation.

## Search crawlers {#search-crawlers-verified-bots-not-allowlist-uas}

Search and SEO crawlers cannot solve browser challenges. Enable the presets
you want on each public site. This example enables six for `example.com`.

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

To share these presets across hosts, move the `verified_bots` block under
`defaults`.

Guardian verifies a crawler using its User-Agent and source IP. Verified
crawlers skip proof of work. WAF deny and block rules, bans, and other deny
rules still apply.
The table below lists every built-in preset:

| Preset | Purpose | Source verification |
| --- | --- | --- |
| `googlebot` | Google Search | Reverse DNS under `googlebot.com` |
| `bingbot` | Bing Search | Reverse DNS under `search.msn.com` |
| `duckduckbot` | DuckDuckGo Search | [Published IP list](https://duckduckgo.com/duckduckbot.json) |
| `google-special` | Google Ads and API crawlers | Reverse DNS under `google.com` |
| `applebot` | Apple search services | Reverse DNS under `applebot.apple.com` |
| `yandexbot` | Yandex crawlers | Reverse DNS under `yandex.ru`, `yandex.net`, or `yandex.com` |
| `baiduspider` | Baidu Search | Reverse DNS under `baidu.com` or `baidu.jp` |
| `qwantbot` | Qwant Search and News | Reverse DNS under `qwant.com` |
| `mojeekbot` | Mojeek Search | Reverse DNS under `mojeek.com` |
| `kagibot` | Kagi Search | A and AAAA lookups of [Kagi's published crawler names](https://kagi.com/bot) |
| `marginalia` | Marginalia Search | [Published IP list](https://marginalia-search.com/crawler-ips.txt) |
| `yahoo-slurp` | Yahoo Search | [Reverse DNS under `crawl.yahoo.net`](https://help.yahoo.com/kb/search/slurp-crawling-page-sln22600.html) |
| `sogou` | Sogou Search | [Reverse DNS under `sogou.com`](https://zhanzhang.sogou.com/index.php/help/spider) |
| `yeti` | Naver Search | [Published IP list](https://searchadvisor.naver.com/doc/naverbot.json) |
| `seznambot` | Seznam Search | [Published IP list](https://search.seznam.cz/ipranges/seznambot.json) |
| `googleother` | General-purpose Google crawling, including its image and video variants | [Reverse DNS under `googlebot.com`](https://developers.google.com/crawling/docs/crawlers-fetchers/google-common-crawlers#googleother) |
| `amzn-searchbot` | Search in Amazon products, including Alexa | [Published IP list](https://developer.amazon.com/amazonbot/searchbot-ip-addresses/) |
| `amazonbot` | Amazon product improvement and possible AI model training | [Published IP list](https://developer.amazon.com/amazonbot/ip-addresses/) |
| `arquivo-pt` | Portuguese web archive | [Published IP list](https://arquivo.pt/crawlerips.json) |
| `ccbot` | Common Crawl's public web archive and dataset | [Published IP list](https://www.commoncrawl.org/ccbot) |
| `wikimedia-citoid` | Citation metadata lookups via Citoid and Zotero | [Reverse DNS under `wikimedia.org`](https://wikitech.wikimedia.org/wiki/Citoid/Allowlisting) |
| `barkrowler` | Babbar SEO | [Reverse DNS under `babbar.eu`](https://www.babbar.tech/crawler) |
| `ahrefsbot` | Ahrefs backlink index | [Reverse DNS under `ahrefs.com` or `ahrefs.net`](https://ahrefs.com/robot/) |
| `lumar` | Lumar SEO site audits | [Published static and regional IP list](https://www.lumar.io/spdr/). Stealth crawls use a separate shared pool. |
| `oai-searchbot` | ChatGPT Search | [Published IP list](https://openai.com/searchbot.json) |
| `perplexitybot` | Perplexity search index | [Published IP list](https://www.perplexity.ai/perplexitybot.json) |
| `duckassistbot` | Real-time sources for DuckDuckGo answers | [Published IP list](https://duckduckgo.com/duckassistbot.json) |
| `claude-searchbot` | Claude search discovery | [Published IP list](https://claude.com/crawling/bots.json) |
| `mistralai-index` | Mistral search index | [Published IP list](https://mistral.ai/mistralai-index-ips.json) |
| `discordbot` | Link previews in Discord | [Published IP list](https://cdn.discordapp.com/ipranges/discord.txt) |
| `pinterestbot` | Pinterest Pins and media | [Reverse and forward DNS under `pinterest.com` or `pinterestcrawler.com`](https://help.pinterest.com/en/business/article/pinterestbot) |
| `chatgpt-user` | Pages requested by ChatGPT users | [Published IP list](https://openai.com/chatgpt-user.json) |
| `claude-user` | Pages requested by Claude users | [Published IP list](https://claude.com/crawling/bots.json) |
| `perplexity-user` | Pages requested by Perplexity users | [Published IP list](https://www.perplexity.ai/perplexity-user.json) |
| `mistralai-user` | Pages requested by Mistral users | [Published IP list](https://mistral.ai/mistralai-user-ips.json) |
| `amzn-user` | Live information requested by Amazon users, including through Alexa | [Published IP list](https://developer.amazon.com/amazonbot/live-ip-addresses/) |

Some publishers share addresses between roles. Guardian checks the configured
User-Agent as well as the source address. For example, enabling `oai-searchbot`
alone exempts ChatGPT Search. Add `chatgpt-user` on the same site to also exempt
user-requested fetches.

`spoof_action` defaults to `continue`, so unverified requests follow normal
site policy. Set it to `deny` to reject a confirmed mismatch and record a
`bot_spoof` event on the normal request path. If verification is unavailable,
normal policy applies under either setting. Use `verified_bots` for crawlers.
Anyone can copy a User-Agent listed in `allowlist.uas`.

Lumar's User-Agent can also include `Googlebot`. Put `lumar` above `googlebot`
in `bots` when enabling both so Guardian uses the Lumar address list for it.

### Reverse-DNS presets {#dns-based-presets}

To verify a crawler without a preset, such as a user-triggered Google fetcher,
add a custom entry with `name`, `uas`, and `domains`.

On a cache miss, Guardian checks the PTR hostname and resolves it forward to
the original IP. It caches the result locally and in the shared store.
`dns_timeout` defaults to 1 second, `cache_ttl` to 12 hours, and
`negative_ttl` to 1 hour. Concurrent lookups for the same IP share one check.
Cached results keep their original expiry, and each request applies the
current domain and path policy.

### Crawler address lists {#published-ip-lists}

Guardian refreshes HTTPS crawler lists about every 12 hours, with earlier
retries on failure. A list can verify matching addresses for up to 48 hours.
A miss is definitive only with a live list refreshed within 14 hours and with
no later refresh error.

Guardian schedules KagiBot refreshes before the shortest DNS TTL expires.
Both address-family queries must complete for each published hostname, with at
least one public address per hostname. An empty answer for one family is valid.
A temporary failure keeps the previous addresses usable until their original
expiry.
Once the list expires, requests claiming to be KagiBot follow ordinary policy
until a new list is available.

Set top-level `reputation.cache_dir` to keep crawler address lists across
restarts. You can omit `reputation.feeds` when caching only crawler lists.

```yaml
reputation:
  cache_dir: /var/lib/guardian/feeds
```

Guardian uses unexpired cached matches while it refreshes after startup or a
reload that inherits a disk-only snapshot. A restart preserves the DNS expiry.

Check **Crawler feeds** in the dashboard's **IP intelligence** panel or
`GET /admin/intel` for usability, last successful refresh, and the latest error.
The decision field `pow_exemption: verified_bot:<name>` identifies a verified
crawler. Prometheus reports verification outcomes in
`guardian_bot_verifications_total{bot,result}`. For DNS caches, see the
[metrics reference](/reference/metrics#blocking-and-bots).

Under overload, Guardian only uses local identity data. Unknown or expired
identities can receive an HTTP 503. A verified crawler still needs an explicit
WAF allow or a valid PoW token to be admitted through the overload path.

## GeoIP scoping

Guardian can scope traffic by origin country and ASN. Point `geoip:` at
MaxMind-format `.mmdb` files. Guardian hot-reloads the files when they are
replaced on disk, so a scheduled update cron needs no restart.

```yaml
geoip:
  location_db: /var/lib/GeoIP/GeoLite2-Country.mmdb  # 8.8 MB, recommended
  # location_db: /var/lib/GeoIP/GeoLite2-City.mmdb   # 66 MB, adds city/region
  asn_db: /var/lib/GeoIP/GeoLite2-ASN.mmdb           # optional, for asns:
```

### Getting the databases

Free options, easiest first:

| Source | What you need | Notes |
|---|---|---|
| [P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb/releases) | nothing | Unofficial GeoLite2 mirror, no account, plain HTTPS download. |
| [MaxMind GeoLite2](https://www.maxmind.com/en/geolite2/signup) | free account + licence key | The upstream source; use [`geoipupdate`](https://github.com/maxmind/geoipupdate). |
| [DB-IP lite](https://db-ip.com/db/lite.php) | nothing | Different publisher, monthly builds, filenames differ. |

The quickest start is the P3TERX mirror. It republishes MaxMind's own GeoLite2
files unchanged, on a GitHub Actions cron that runs every three days, and the
`releases/latest/download/` URLs always resolve to the newest build:

```sh
sudo mkdir -p /var/lib/GeoIP
cd /var/lib/GeoIP
sudo curl -fsSL -o GeoLite2-Country.mmdb.new https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-Country.mmdb
sudo curl -fsSL -o GeoLite2-ASN.mmdb.new https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-ASN.mmdb
sudo mv GeoLite2-Country.mmdb.new GeoLite2-Country.mmdb
sudo mv GeoLite2-ASN.mmdb.new GeoLite2-ASN.mmdb
```

That is Country (8.8 MB) plus ASN (12 MB); swap Country for `GeoLite2-City.mmdb`
if you want city and region labels, as the next section explains.

Guardian polls both files once a minute and reloads on any size or timestamp
change; a failed reload keeps the previously loaded data. Downloading to
`.new` and `mv`-ing into place matters: the rename is atomic, so the poll
never catches a half-written database. Re-run the snippet from a weekly cron,
or use [`geoipupdate`](https://github.com/maxmind/geoipupdate) with a free
MaxMind licence key, which replaces files the same way. The data is MaxMind's,
under the [GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula).

### Country or City: both go in `location_db`

`location_db` takes either Country or City because **City is a superset of
Country**: it carries the same `country.iso_code` plus city, region and postal
detail, so country rules behave identically whichever you load (hence the key
is not named after either product). GeoIP2-Enterprise and DB-IP files work
here too.

| | `GeoLite2-Country.mmdb` | `GeoLite2-City.mmdb` |
|---|---|---|
| Size (memory-mapped) | 8.8 MB | **66 MB** (7.5x) |
| `countries:` selectors | yes | yes, identical |
| City / region in admin views | no | yes |

**Use Country unless you specifically want city labels.** City costs 7.5x the
size and buys no new rules: there is no `cities:` or `subdivisions:` selector,
by design. What it adds is visibility. Offender rows read
`Schagen, NH · NL · KPN B.V.` instead of `NL · KPN B.V.`, which helps when you
are working out whether traffic is one datacentre or a whole region.

::: warning A GeoLite2 location is an area, not an address
City data is a *hint*, and often a very coarse one. MaxMind defines a location
as a circle with an accuracy radius "from a few kilometers to 1000 kilometers",
and says it "should not be used to identify a particular address or household".

Measured over all 5.8M networks in the City database: only ~17% resolve to
within 10 km, while **~29% carry a radius of 200 km or worse** and 12.5% sit at
the 1000 km floor. `8.8.8.8` is the classic case: it resolves to the geographic
centre of the United States at a 1000 km radius, which means "somewhere in the
US", not a place.

So Guardian never exposes latitude/longitude, and marks any locality resolved
to 200 km or worse as approximate in the dashboard. Roughly a fifth of networks
have no city at all, which shows as country only rather than a guess.
:::

Whichever file you load, the dashboard also draws a
[world map](/guide/admin) of where non-allow decisions come from.

Then scope per domain (or in `defaults`):

```yaml
defaults:
  geo:
    enabled: true
    deny: { countries: [ KP ] }                    # never served
    challenge: { countries: [ CN, RU ], asns: [ 4134 ] }  # PoW first
```

Or invert it and serve only your home market, challenging the rest:

```yaml
domains:
  shop.example.nl:
    geo:
      enabled: true
      allow: { countries: [ NL, BE, DE ] }
      default_action: challenge     # allow | challenge | deny for the rest
```

Where it sits in the pipeline matters:

- **Deny** verdicts apply to every request, including verified crawlers and
  clients with a PoW pass.
- **Challenge** verdicts respect a valid PoW pass or exemption.

Semantics worth knowing:

- Precedence is deny, then challenge, then allow, then `default_action`.
  Listing the same country or ASN in two selectors is a config error.
- An IP the database has no record for (private ranges, brand-new
  allocations) matches no selector and gets `default_action`. Keep it at
  `allow` if these origins must be served; PoW exemptions do not override a
  geo deny.
- Challenge policies need PoW enabled on the domain; on a PoW-less domain
  they are inert rather than degrading to a deny (a typo should not cut off
  a whole country). Denies apply everywhere, PoW or not.
- Config is refused when a selector needs a database you did not configure,
  so a country block can never be silently inert.

## IP reputation feeds

Feeds are plain-text IP/CIDR lists, one entry per line with `#`/`;`
comments: the format of the FireHOL netsets, blocklist.de exports, and
simple hand-maintained files. Define them once at the top level; every
domain that sets `reputation: { enabled: true }` (typically in `defaults`)
enforces them.

```yaml
reputation:
  cache_dir: /var/lib/guardian/feeds    # survive restarts; recommended
  feeds:
    - name: firehol-level1              # reason becomes reputation:firehol-level1
      url: https://iplists.firehol.org/files/firehol_level1.netset
      refresh: 12h                      # default 12h
      action: deny                      # deny (default) | challenge
    - name: local-badnets
      file: /etc/guardian/badnets.txt   # hot-reloaded local list
```

Feed handling in short:

- **URL feeds** are fetched in the background: startup never blocks on a
  remote, a failed refresh keeps the last good list (retrying within 5
  minutes), and `cache_dir` seeds the list at boot when the cached name and
  URL match. On the first restart after upgrading from name-only `.list`
  caches, each URL feed becomes active after its first successful fetch.
  A hot config reload carries the in-memory last-good state forward
  when a URL feed keeps the same name and URL, so there is no enforcement gap
  even with `cache_dir` unset and the remote down during reload.
- **Local `file:` feeds** must exist at startup (fail-fast, like the WAF rules
  files) and are hot-reloaded on change.
- URL responses, local files and persisted caches are limited to 64 MiB; an
  oversized update keeps the last-good list.
- Matching is a binary search over merged ranges, so six-figure feeds are fine
  on the hot path.

An update that parses to **no entries at all** is refused rather than applied
(an origin serving an empty file during maintenance, a truncated `cache_dir`
copy, or a half-written local edit would otherwise silently swap a live deny
list for one that matches nothing). The last good list keeps enforcing and the
failure shows up in `guardian_feed_refresh_total{status="error"}` and
`GET /admin/intel`. The one exception: a local `file:` feed on its very first
load, where an empty file you maintain yourself is a legitimate "nothing
listed yet".

An `action: deny` feed rejects matching IPs outright; `action: challenge`
makes them prove work first, one full difficulty step (+4 bits = 16x) above
base, like a WAF rule hit. Challenge feeds are inert on PoW-disabled
domains.

## Watching it run

- `guardian_feed_entries` and `guardian_feed_refresh_total` in `/metrics`
  track reputation feeds. `guardian_bot_verifications_total` tracks crawler
  verification outcomes.
- `GET /admin/intel` reports the loaded GeoIP databases and feed health,
  including crawler address lists.
- `GET /admin/intel/<ip>` answers "what would Guardian make of this IP?":
  country, ASN, and feed membership.
- The [reporting dashboard](/guide/admin#the-reporting-dashboard) shows GeoIP
  databases, reputation feeds, and crawler feed health.

## Next steps

- Every field, type, and default:
  [geoip](/reference/configuration#geoip),
  [reputation](/reference/configuration#reputation),
  [geo](/reference/configuration#geo), and
  [verified_bots](/reference/configuration#verified-bots)
- The intel endpoints: [Admin API reference](/reference/admin-api#ip-intelligence)
