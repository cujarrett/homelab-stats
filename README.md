# homelab-stats

Read-only JSON for the homelab section on [mattjarrett.dev](https://mattjarrett.dev). Every number comes from a fixed list of Prometheus and Loki queries, Cloudflare's analytics or [github-exporter](https://github.com/cujarrett/github-exporter), and nothing from a request reaches a query except the choice of range.

## Commands

| Command | What it does |
|---|---|
| `just ci` | Lint + test + build (run before pushing) |
| `just run` | Start the server locally on port 8080 |
| `just test` | Run tests with race detector |
| `just lint` | go mod tidy -diff + golangci-lint |

To run against the cluster from a laptop, port-forward both Prometheus instances and Loki, and point the app at them:

```bash
kubectl port-forward -n monitoring svc/monitoring-kube-prometheus-prometheus 19090:9090 &
kubectl port-forward -n monitoring svc/prometheus-cluster-availability 19091:9090 &
kubectl port-forward -n monitoring svc/loki 13100:3100 &
PROMETHEUS_URL=http://localhost:19090 AVAILABILITY_PROMETHEUS_URL=http://localhost:19091 LOKI_URL=http://localhost:13100 just run
```

## Endpoints

The site reaches these at `https://mattjarrett.dev/api/stats/...`. Its nginx forwards only that prefix, so nothing else here is public.

| Method | Path | Cached | Description |
|---|---|---|---|
| `GET` | `/healthz` | | Readiness probe |
| `GET` | `/stats/cluster?range=1d\|7d\|30d` | 1 min | Availability, outage dates, node, pod and app totals, CPU and memory per node, which public apps run on each node, network and disk throughput |
| `GET` | `/stats/platform` | 5 min | Platform resources running by type, and Launchpad workspace build times over 30 days |
| `GET` | `/stats/attacks` | 5 min | Scanner probes against the public sites in the last 30 days: totals, probes per 12 hours, the US cities they came from, the kinds of file they asked for, and which wall answered them, including the requests Cloudflare stopped first |
| `GET` | `/stats/automerge` | 10 min | Dependency PR merges per day, automatic and by hand, from 30 days before automerge went live. `merges` has one row per PR: when it merged, seconds open, and `1` when automatic |
| `GET` | `/stats/visitor` | never | The caller's own city, as Cloudflare wrote it on the request |

A failed refresh serves the last good answer, so a Prometheus restart does not empty the section. Every other `/stats` response carries `Cache-Control: public, max-age=60` for Cloudflare.

Outages are reported as a date. For the first 24 hours, the response also gives the clock hour, never the minute. Responses carry no guest workspace or pod names. Apps are named only from the `publicApps` list in `cluster.go`.

The last outage is searched for across everything the archive keeps. With none on record, the response gives the first day the archive watched for one.

Attack sources are reported as a city, with coordinates rounded to about 11 km. Responses carry no address, path or site.

## Environment variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `PORT` | No | `8080` | Listen port |
| `PROMETHEUS_URL` | No | `http://monitoring-kube-prometheus-prometheus.monitoring.svc.cluster.local:9090` | Main Prometheus |
| `AVAILABILITY_PROMETHEUS_URL` | No | `http://prometheus-cluster-availability.monitoring.svc.cluster.local:9090` | Long-term availability archive |
| `LOKI_URL` | No | `http://loki.monitoring.svc.cluster.local:3100` | Loki, for the Traefik access logs |
| `CLOUDFLARE_TOKEN_FILE` | No | `/secrets/cloudflare-token/CLOUDFLARE_TOKEN` | Cloudflare token with Zone Analytics Read. With no file, the attacks answer has no WAF count |
| `CLOUDFLARE_API_URL` | No | `https://api.cloudflare.com/client/v4` | Cloudflare API |
| `GITHUB_EXPORTER_URL` | No | `http://github-exporter.github-exporter.svc.cluster.local` | [github-exporter](https://github.com/cujarrett/github-exporter), for the merge counts |

## Deployment

Runs on the homelab cluster as an `Api` in the `homelab-stats` workspace. mattjarrett.dev and jerks.mattjarrett.dev proxy to it. Image: `ghcr.io/cujarrett/homelab-stats`. ARM64.
