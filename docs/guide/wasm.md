# WASM Module

The WASM module runs Guardian's firewall checks directly in Angie. Use it to
filter URLs and headers, deny selected IPs, or set honeypot traps.

For browser challenges, automatic blocks for repeat offenders, anomaly scoring
or per-path overrides, use the [Guardian sidecar](/guide/getting-started).

## Build

The module is architecture-independent:

```sh
make wasm        # -> dist/guardian.wasm
# or: GOOS=wasip1 GOARCH=wasm go build -o guardian.wasm ./transport/wasm
```

## Load it into Angie

Requires an Angie build with WASM support (wasmtime or WAMR). Load it and wire
the handler using the snippet in [`deploy/angie-wasm.conf`](https://github.com/AngieGuardian/angie-guardian/blob/main/deploy/angie-wasm.conf):

```nginx
# http {} context: load the module once, with the guest config inline.
wasm_modules {
    load /etc/guardian/guardian.wasm id=guardian type=reactor
      config='
        domains:
          example.com:
            allowlist: { paths: [ "/robots.txt" ] }
            # invent your own trap path; a guest honeypot hit denies only
            # that request (no persistent block), but a copied generic path
            # can still deny a route your site really serves
            honeypot:  { enabled: true, paths: [ "/your-own-trap/" ] }
            rules:
              - { id: dotfile, action: deny, keywords: [ "/.env", "/.git/" ] }
      ';
}

# location {}: run the guest as the content handler.
location / {
    wasm_content handler "ngx:wasi/http-handler-entry#handle-request" module=guardian;
    # ... your normal proxy_pass / root handling continues when allowed ...
}
```

The module reads its per-domain rules from `config=` (YAML or JSON). An
`allow` continues to your backend. A `deny`, `block`, non-exempt
`challenge`, or honeypot hit returns `403` for that request. To change the
rules, edit the inline config and reload Angie.

## A config error fails closed

::: danger Validate before reloading production Angie
If the `config=` blob does not parse (a typo'd field, a trailing YAML document,
an invalid CIDR, or two domain keys that collapse to the same host after
normalization: `a.test` vs `A.test:443`) the guest denies **every request on
every host** with `500 Guardian WASM misconfigured`, and the only signal is one
line in Angie's error log.
:::

Unlike the sidecar, which refuses to start on a bad `guardian.yaml`, a bad
guest config only surfaces at request time. The guest schema uses inline
`rules` and is not accepted by `guardiand -t`, so exercise a request against a
staging WASM instance before reloading production Angie.

An allowlisted request skips challenge rules. Denylists, honeypots and other
firewall rules still apply. An explicit WAF `allow` ends evaluation.
