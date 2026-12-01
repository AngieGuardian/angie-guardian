# Traffic observer

Use the observer to see when a host or route stays busier than usual. Each replica learns from its own traffic. Observation is off by default and has no enforcement effect.

## Enable observation

Set `traffic_pressure.mode` to `observe` and select up to 64 existing host or path policies. To pause observation, set the mode to `off` and keep your scopes.

```yaml
domains:
  shop.example.org:
    paths:
      /search: {}   # exact path; a trailing slash selects a prefix policy
traffic_pressure:
  mode: observe
  checkpoint_dir: /var/lib/guardian
  scopes:
    - {host: shop.example.org}
    - {host: shop.example.org, path: /search}
```

Guardian counts completed evaluations, including allows. A selected host’s total includes its selected routes.

## Read the dashboard

The **Traffic observer** panel shows the last complete minute and up to 32 completed observations. The same data is available from the authenticated `GET /admin/traffic-observer` endpoint. API timestamps use Unix minutes.

| State | Meaning |
|---|---|
| Learning | Guardian needs at least 30 observed minutes near the same UTC time on each of three prior days. It keeps up to 14 days of history. |
| Observing | The request rate exceeded the learned threshold for three consecutive minutes. The baseline stays fixed until recovery. |
| Normal | The baseline is ready. An active observation clears after five consecutive minutes below the midpoint between the expected rate and the entry threshold. |

**Allow share** shows how many evaluations allowed the request, as a percentage. IP and ASN counts display `≥256` at the limit. **ASN coverage** is the share of evaluations with a known ASN. Configure `geoip.asn_db` for ASN counts, even on routes without GeoIP enforcement.

A legitimate surge can also trigger an observation. Compare the same minutes with upstream latency, application errors and database load. Use CDN or provider protection for floods that saturate the network before traffic reaches Angie.

## History and metrics

Give each replica its own writable checkpoint directory. Guardian saves aggregate counts every five minutes and at graceful shutdown. To reset learning, stop the replica, move `traffic-observer.bin` out of that directory, then restart.

The `guardian_traffic_observer_*` Prometheus metrics expose request totals, expected rates, thresholds and active observations by domain and path. Sum request rates across replicas for the same scope. Interpret source counts and baselines per replica.
