# Development

Use the Go version in `go.mod`. To contribute on
[GitLab](https://gitlab.melroy.org/melroy/angie-guardian), ask the maintainer for
access.

```sh
git clone https://github.com/AngieGuardian/angie-guardian.git
cd angie-guardian
make test
```

## Repository layout

| Path | Contents |
| --- | --- |
| `cmd/` | Guardian binaries and tools |
| `core/` | Configuration, decision engine, PoW, WAF and stores |
| `transport/` | HTTP endpoints and the WASM guest |
| `web/` | Dashboard, challenge page and denied page |
| `deploy/` | Angie snippets, Docker, systemd and alerts |
| `test/` | E2E scenarios and local development tools |
| `docs/` | VitePress site |

## The local loop

Start the in-memory seed daemon. It listens on loopback at ports `18071`
(auth) and `18072` (admin).

```sh
go run ./cmd/guardiand -config test/seed/guardian.seed.yaml
```

In a second shell, send the request context that Angie normally supplies.

```sh
curl -si http://127.0.0.1:18071/auth \
  -H 'X-Guardian-Host: example.com' \
  -H 'X-Guardian-Method: GET' \
  -H 'X-Guardian-URI: /' \
  -H 'X-Guardian-IP: 198.51.100.8' \
  -H 'X-Guardian-UA: curl/8' \
  -H 'Accept: text/html'
```

Check `X-Guardian-Action` and `X-Guardian-Reason`. The seed config gives
`200` for `plain.test`, `401` for the challenge above, and `403` for
`/wp-admin-backup/x` on `example.com`. curl's default `Accept: */*` produces
a refusal on the challenge path, also with status `401`.

## Test and benchmark targets

| Target | Use |
| --- | --- |
| `make test` | Go tests with the race detector |
| `make install-test` | Installer checks |
| `make fmt`, `make vet` | Formatting and static checks |
| `make fuzz` | Parser and PoW fuzzing, 30 seconds per target by default |
| `make bench-regress` | Enforce the hot-path allocation baseline |
| `make bench-report` | Review timing, bytes and allocations per operation |
| `make bench-store` | Measure challenge spending, counters and store expiry |

```sh
go test -race -run TestRedeemRecordsSolve ./transport/http/
go test -run '^$' -bench BenchmarkEvaluateDeny -benchmem ./core/
```

Use [guardian-loadtest](/guide/load-testing) for daemon throughput.

## CI coverage {#what-ci-checks-and-what-it-does-not}

Use the branch pipeline for merge-request checks. It runs formatting, vet,
race and installer tests, allocation checks, vulnerability scanning, alert
tests and builds. The native build job runs the diagnostics smoke test against
the `guardianctl` and `guardiand` binaries it publishes. Docs changes trigger
a VitePress build. Routine Docker E2E runs in upstream CI on protected refs.
Run it locally when changing the request path or Admin API.

Run fuzzing locally for parser changes and keep any crasher as a regression
seed under `testdata/fuzz/`.

## Conventions

- Keep the AGPL header in Go source and test files.
- Explain decisions and trade-offs in comments.
- Keep hot-path allocations stable. Explain any intentional baseline change.
- For config changes, update parsing, defaults, validation, tests,
  `guardian.example.yaml`, the [configuration reference](/reference/configuration),
  the relevant guide and `USAGE.md`.
- For API or metric changes, update the [Admin API](/reference/admin-api) or
  [metrics reference](/reference/metrics). Keep label values bounded and test
  new alert rules in `deploy/alerts.test.yaml`.

## Seed the dashboard with traffic

Run the seed daemon above, then use another shell:

```sh
make seed
make seed SEEDTIME=5m
```

Open the [seed dashboard](http://127.0.0.1:18072/admin/dashboard#token=seed-demo-token).

## Try a dashboard change against a running daemon

`make dashboard-dev` serves `web/dashboard.html` from your checkout and
forwards API calls to the daemon. Open
[the development dashboard](http://127.0.0.1:8073/admin/dashboard), enter the
upstream token and reload the tab after editing the file.

```sh
make dashboard-dev
make dashboard-dev UPSTREAM=http://127.0.0.1:18072 DASHDEV_LISTEN=127.0.0.1:9000
```

::: warning Dashboard actions affect the upstream
Blocks and unblocks are real API calls. Use the seed daemon while testing
write actions. Check the Content Security Policy on the actual daemon.
:::

## Dashboard tests

Run `go test ./web ./transport/http`. Add dashboard behaviour tests in
`web/dashboard_script_test.go`, which runs the page's JavaScript with Goja.
The asset tests in `transport/http/admin_assets_test.go` check the served HTML.

## The end-to-end suite

The suite needs Docker and sends requests through Angie to Guardian and a
demo backend. It allocates host ports and cleans up its stack after the run.

```sh
make e2e
go test -tags e2e -run '^TestWAFRuleDeny$' ./test/e2e/
make e2e-nft
```

`make e2e-nft` requires nftables and `NET_ADMIN`. Use the observed client IP
when testing a block, since requests from the host share a Docker gateway.

### Routine versus extended coverage

```sh
make e2e-extended
GUARDIAN_E2E_EXTENDED=1 go test -tags e2e -run '^TestStoreOutageFailOpen$' ./test/e2e/
make e2e-angie-soak
```

Run extended tests locally for changes to store recovery or protocol and
resource limits. Run the soak separately. Keep both out of CI, including
manual and scheduled jobs, and report their results separately from routine
E2E. See the [E2E policy](https://github.com/AngieGuardian/angie-guardian/blob/main/test/e2e/AGENTS.md).

## Build and package

```sh
make build
make wasm
make all
make clean
```

Create the GitLab Release to generate the tag. The tag pipeline builds,
smoke-tests, signs and publishes the archives and images. See
[Verify a Release](/guide/release-verification) to check the published files.

### Release signing setup

Use a dedicated GPG signing subkey and a separate Cosign key pair. Keep the
primary GPG private key offline. In GitLab, configure the variables as
protected, masked and hidden, with expansion disabled.

| Variable | Value |
| --- | --- |
| `RELEASE_GPG_PRIVATE_KEY_B64` | Single-line Base64 of the verified, passwordless signing-subkey export |
| `COSIGN_PRIVATE_KEY_B64` | Single-line Base64 of `cosign.key` |
| `COSIGN_PUBLIC_KEY_B64` | Single-line Base64 of `cosign.pub` |
| `GH_TOKEN` | Publisher token with Contents and Packages write access |

Generate the Cosign pair with `cosign generate-key-pair` and leave the
passphrase empty. The tag job supplies an empty `COSIGN_PASSWORD`. Confirm
the GHCR package is public after its first publication.

::: details Create and verify the GPG signing-subkey export

Create a signing-only subkey and copy its full fingerprint for the next step.

```sh
PRIMARY=E0C7C029005B0CE6A7438BD571D11FF23454B9D7
gpg --quick-add-key "$PRIMARY" ed25519 sign 2y
gpg --with-subkey-fingerprint --list-secret-keys "$PRIMARY"
```

Export only that subkey, then remove the passphrase from the temporary copy
in the isolated RAM-backed keyring.

```sh
SIGNING_SUBKEY=REPLACE_WITH_FULL_SIGNING_SUBKEY_FINGERPRINT
CI_KEY_DIR="$(mktemp -d --tmpdir=/dev/shm guardian-release-key.XXXXXX)"
chmod 700 "$CI_KEY_DIR"
mkdir -m 700 "$CI_KEY_DIR/gnupg"

gpg --armor --export-secret-subkeys "${SIGNING_SUBKEY}!" \
  > "$CI_KEY_DIR/protected-subkey.asc"
GNUPGHOME="$CI_KEY_DIR/gnupg" gpg --import \
  "$CI_KEY_DIR/protected-subkey.asc"

KEYGRIP=$(GNUPGHOME="$CI_KEY_DIR/gnupg" \
  gpg --batch --with-colons --with-keygrip --list-secret-keys \
    "$SIGNING_SUBKEY" \
  | awk -F: -v fpr="$SIGNING_SUBKEY" \
      '$1 == "fpr" { selected = ($10 == fpr); next }
       selected && $1 == "grp" { print $10; exit }')
test -n "$KEYGRIP"

# This is a local interactive step. Enter the current key passphrase, then
# leave the new passphrase empty and confirm the unprotected temporary copy.
export GPG_TTY=$(tty)
GNUPGHOME="$CI_KEY_DIR/gnupg" \
  gpg-connect-agent "PASSWD $KEYGRIP" /bye

GNUPGHOME="$CI_KEY_DIR/gnupg" gpg --armor \
  --export-secret-subkeys "${SIGNING_SUBKEY}!" \
  > guardian-release-signing-subkey.asc
chmod 600 guardian-release-signing-subkey.asc
```

Verify that the export signs without prompting. Put its single-line Base64
in `RELEASE_GPG_PRIVATE_KEY_B64`.

```sh
mkdir -m 700 "$CI_KEY_DIR/verify"
GNUPGHOME="$CI_KEY_DIR/verify" gpg --batch --import \
  guardian-release-signing-subkey.asc
printf 'Angie Guardian release signing test\n' > "$CI_KEY_DIR/probe.txt"
GNUPGHOME="$CI_KEY_DIR/verify" gpg --batch --yes \
  --local-user "${SIGNING_SUBKEY}!" --armor --detach-sign \
  --output "$CI_KEY_DIR/probe.txt.asc" "$CI_KEY_DIR/probe.txt"
GNUPGHOME="$CI_KEY_DIR/verify" gpg --batch --verify \
  "$CI_KEY_DIR/probe.txt.asc" "$CI_KEY_DIR/probe.txt"

base64 -w0 guardian-release-signing-subkey.asc; printf '\n'
```

After configuring the variables, delete the export and temporary keyring.
Keep an encrypted offline backup of the protected key.
:::

#### Key lifetime and rotation

Check the GPG subkey's expiry and renew it or replace it before that date.
Re-export and verify it after renewal, then update
`RELEASE_GPG_PRIVATE_KEY_B64`.

::: details Check or renew the GPG subkey

```sh
gpg --with-subkey-fingerprint --list-secret-keys "$PRIMARY"
```

```sh
SIGNING_SUBKEY=REPLACE_WITH_FULL_SIGNING_SUBKEY_FINGERPRINT
gpg --quick-set-expire "$PRIMARY" 2y "$SIGNING_SUBKEY"
```

:::

Rotate the Cosign private and public variables together. Previous releases
keep the public key they were signed with.

## Documentation

```sh
make docs-dev
make docs
```

The docs deploy from the default branch after docs changes. Update the
relevant guide and reference in the same change as the behaviour they describe.

## Reporting a security issue

Report vulnerabilities privately using the
[Security Policy](https://github.com/AngieGuardian/angie-guardian/blob/main/SECURITY.md).
