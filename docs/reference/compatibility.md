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

Upgrade replicas one at a time. Wait until all replicas support a new setting
or challenge format before enabling it. For major upgrades, read the
migration notes in the release before deploying.

## Upgrading from 1.9 to 2.0

**Update Angie before upgrading Guardian.** The new daemon trusts the request ID that Angie forwards. Apply these steps on every Angie instance that sends requests to Guardian:

1. Replace `angie-guardian.conf` and `angie-guardian-location.conf` with the copies in the 2.0.0 archive’s `deploy/` directory, or merge their changes into your local copies. Update `angie-json-log.conf` if you use the `guardian_json` access log. The installer preserves existing snippets that differ from the release.
2. Run `sudo angie -t && sudo systemctl reload angie` and wait for the old Angie workers to drain. Angie will then overwrite client-supplied request IDs on the auth subrequest.
3. Upgrade Guardian. To check correlation, [look up a new access-log request ID](/guide/admin#ip-lookup) for a retained decision on the replica that handled it.

The traffic observer is off by default. To enable it, select hosts or routes and set `traffic_pressure.mode` to `observe`. [Traffic observer guide](/guide/traffic-observer)
