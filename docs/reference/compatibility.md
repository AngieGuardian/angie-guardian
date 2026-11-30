# Compatibility & Versioning

Guardian follows [semantic versioning](https://semver.org/). Patches fix bugs,
minor releases can add features, and major releases can require migration.

## Compatibility within a major version {#what-the-1x-line-guarantees}

Existing `guardian.yaml` settings, Angie integration, `guardiand` flags and
service signals stay compatible. The Admin API and Prometheus metrics may
grow while keeping existing routes, fields, metric names and labels usable.
Use those interfaces for automation.

Detection defaults, starter rules and optional Angie hardening settings may
change in any release. Set values explicitly when you need them to stay fixed.

## Upgrading

For a minor or patch upgrade, keep the signing keys and persistent store so
unexpired PoW tokens and stored state carry over.

If you rely on immediate rejection of definitive crawler identity mismatches,
set `verified_bots.spoof_action: deny` before upgrading. An omitted value
defaults to `continue` starting with the release that adds DuckDuckBot.

Upgrade replicas one at a time. Wait until all replicas support a new setting
or challenge format before enabling it. For major upgrades, read the
migration notes in the release before deploying.
