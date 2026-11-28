# Proof-of-work algorithms

Both `sha256` and `argon2id` issue short-lived challenges bound to the host
and IP. A valid solution earns the same signed browser token. Existing tokens
remain valid when you switch algorithms.

## Which algorithm should I use?

**Use `sha256`**, the default. The browser solves the challenge, and Guardian
verifies it with a single hash.

## Configure Argon2id

The algorithm and its work parameters are allowed in `defaults` and per domain,
but not in `paths:`. A host uses one browser runtime consistently; path overlays
may still enable or disable PoW, change token lifetime, or tune other policy.

Check client compatibility before switching a domain to Argon2id. Browsers
need both WebAssembly and Web Workers to solve the challenge. Clients missing
either capability need the [fallback](#javascript-free-fallback), which is off
by default.

```yaml
argon2_verifier:
  max_concurrent: 1
  verification_rate_limit: 10/min

defaults:
  pow:
    enabled: true
    algorithm: sha256

domains:
  memory-hard.example.com:
    pow:
      algorithm: argon2id
      argon2id:
        memory_kib: 32768
        base_iterations: 1
        max_iterations: 2
        attack_iterations_cap: 3
```

Each Argon2id proof uses one computation with 8–32 MiB of memory and 1–3
iterations. Guardian starts at `base_iterations`, uses `max_iterations` for
suspicion or escalation, and caps attack posture at `attack_iterations_cap`.

Issued challenges keep their original settings until `challenge_ttl` expires,
even if a reload switches algorithms.

## Server capacity and saturation

Start with `argon2_verifier.max_concurrent: 1` across all domains. A full
verifier returns `503`. The separate rate limit returns `429` and applies
per host and IP, plus per host and ASN if `geoip.asn_db` is set. Both responses
include `Retry-After` and let the browser retry the same proof.

- **CPU.** On high-throughput hosts, budget two cores beyond normal traffic.
  Test token-path throughput and latency while redeeming Argon2id challenges.
  For the project's 150k req/s target, allow at most a 5% throughput drop.
- **Memory.** Add `max_concurrent * memory_kib` to the normal heap budget
  (32 MiB per verification by default), plus headroom for runtime overhead.

## Customize the challenge page

Add this to a `guardian.yaml` with a `signing_key_file`. The progress bar is
visible by default. This example hides it and changes the heading for
`account.example.com`.

```yaml
defaults:
  pow:
    challenge_page:
      show_progress_bar: true
      text:
        heading: "Checking your browser…"
        description: "This check helps protect the site."
        computing_sha256: "Checking your browser ({hashes} hashes)…"
        verifying: "Checking the result…"

domains:
  account.example.com:
    pow:
      enabled: true
      challenge_page:
        show_progress_bar: false
        text:
          heading: "Checking your sign-in…"
```

`{hashes}` is optional. Paths inherit their domain's page. The footer,
copyright, error messages, and JavaScript-disabled instructions use built-in
wording. See the [configuration reference](/reference/configuration#challenge-page)
for all editable labels.

[Reload the configuration](/guide/configuration#hot-reload) to compile the
updated page for new challenges.

## JavaScript-free fallback

Set `pow: { noscript_fallback: true }` in defaults, a domain, or a path
overlay to support browsers that cannot run the solver. The fallback is off
by default. It replaces the proof with a five-second minimum wait, which
weakens protection. A separate redemption limit defaults to `6/min`.
