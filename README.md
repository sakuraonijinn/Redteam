# redteam-lab

A small, local-first backend for authorized mobile red-team work on this
Arch/proot box. No systemd, no Docker: everything runs in the foreground.

## What it is now

- **Core** (`core/`): authenticated FastAPI app, shared SQLite store, a
  two-layer scope guard, task orchestration, JSON/CSV/markdown export, and a
  `TopologyBuilder` that turns scoped events, findings, verifications,
  recommendations and paired devices into a ranked, layered attack-surface graph.
- **engagementplug**: create an engagement with an authorized scope, submit
  scans as background tasks, follow progress over SSE, cancel tasks, and get a
  markdown report or a topology graph, summary and per-node evidence.
- **androidplug**: authenticated `POST /android/checkin` and
  `POST /android/result` ingest device ID, app list, root/emulator signals and
  findings from an Android agent into the same database.
- **Android agent** (`android-agent/`): a native, dependency-light APK that
  collects device posture/app inventory, queues posts offline, runs on a
  foreground service plus scheduled job, and generates posture findings. See
  [AndroidAgent.md](AndroidAgent.md); build with `make agent-apk`.
- **scannerplug**: an authenticated gRPC worker (`Scanner/StreamScan`) that
  streams progress to the Textual TUI. Both paths use the same `Scanner`: TCP
  discovery, exposed adb/emulator ports, TLS cert/hostname issues and weak HTTP
  headers. Findings go to the shared database.

The gRPC worker is kept for the TUI; the HTTP API runs scans in-process. Both
enforce the same scope rules.

## Safety model

1. **Token auth** on every data endpoint and on the gRPC stream. Get it with
   `make token` or set `REDTEAM_LAB_TOKEN`. It is never stored in `config.json`;
   the generated token lives in `data/.token` with mode 0600.
2. **Two-layer scope**: a target must be in `config.json`'s `allowed_subnets`
   **and**, for a real scan, in an active engagement's `scope`. Every target is
   checked again immediately before any socket is opened. Anything outside is
   rejected and never contacted. `127.0.0.1/32` is enabled by default for the
   sample; edit the clearlist to your own isolated lab subnet before scanning
   anything else.
3. **Dry-run by default**: the HTTP `dry_run` field defaults to `true`, and the
   gRPC `live` field defaults to `false`. An active scan needs both
   `live: true` (or `dry_run: false` over HTTP) and an active engagement.
4. **Bounded work**: caps on target count, target length, rate, connect timeout,
   concurrent tasks, hosts per subnet, and ingest payload size. The rate limiter
   is shared across threads.
5. **Local only**: bind to `127.0.0.1` (the default). Do not expose the backend
   or worker on a shared network; put TLS and token auth in front if you must.
   `make serve-lan` binds to `0.0.0.0` for a phone on a trusted local network;
   the bearer token still applies, but the traffic is plaintext.

## Setup

```sh
make setup        # creates .venv and installs requirements
make token        # prints the bearer token for curl/agents/TUI
```

Override the token with `REDTEAM_LAB_TOKEN=...` if you prefer.

## Run (foreground, separate terminals)

```sh
make server       # FastAPI backend on 127.0.0.1:7080
make worker       # gRPC scanner worker on 127.0.0.1:50051 (for the TUI)
make scan         # Textual TUI client
```

The TUI starts in dry-run mode. Enter comma-separated targets, set the rate
limit, enter an engagement ID for live scans, untick **Dry run** and press
**Start scan**. The gRPC client sends the token from `data/.token` automatically.

## HTTP workflow

All routes except `/health` require `Authorization: Bearer <token>`.

```sh
TOKEN=$(make token)

# 1. Create an engagement scoped to an authorized subnet.
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"phone lab","scope":["127.0.0.1/32"],"notes":"authorized test"}' \
  http://127.0.0.1:7080/engagements

# 2. Plan first (dry run).
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"targets":["127.0.0.1:8765"],"dry_run":true}' \
  http://127.0.0.1:7080/engagements/<id>/scan

# 3. Follow progress (SSE) or poll.
curl -N -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7080/tasks/<scan_id>/stream
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7080/tasks/<scan_id>

# 4. Go live only inside the engagement's scope.
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"targets":["127.0.0.1:8765"],"dry_run":false}' \
  http://127.0.0.1:7080/engagements/<id>/scan

# 5. Report and export.
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7080/engagements/<id>/report
curl -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:7080/export/json?engagement_id=<id>'
```

Other endpoints: `GET /engagements`, `GET /engagements/{id}`,
`POST /engagements/{id}/status` (`active`/`paused`/`closed`),
`POST /tasks/{id}/cancel`, `GET /android/devices`, `GET /scanner/status`.

### Topology graph

The graph is rebuilt idempotently from the engagement's scan events, findings,
verifications, recommendations and paired devices. Nodes carry a target
viability score
`TVS = 100 × scope_valid × exposure × confidence × freshness × signal_strength`,
so the phone can show the most promising in-scope targets first without treating
"nearby" as "authorized". Paired devices are trusted for posture; unapproved
subnet candidates are not.

```sh
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7080/engagements/<id>/topology
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7080/engagements/<id>/topology/summary
curl -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:7080/topology/nodes/finding%3A2'
```

`GET /topology` accepts an optional `limit` and returns `nodes`, `edges` and
`meta` (`node_count`, `edge_count`, `total_nodes`, `truncated`). Node IDs use
`path` syntax, so `finding:2` must be URL-encoded as `finding%3A2`. The detail
endpoint returns the node, its linked edges and its evidence findings.
`config.json`'s `max_graph_nodes` caps the graph (default `80`); older databases
gain the graph tables automatically.


### Verifier and purple-team triage

`core/verify.py` stores evidence-first verdicts and `core/triage.py` proposes
two recommendations per finding: `red_lane` (corroborate the signal) and
`defend_lane` (reduce the risk). Both are stored proposals; neither runs a
command or opens a socket. A human reviews and accepts them through the API.

```sh
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"verdict":"confirmed","confidence":0.9,"method":"rules",
       "checks":[{"name":"headers","result":"pass","detail":"nosniff missing"}],
       "evidence_refs":["finding:2"],"reason":"stored response headers"}' \
  http://127.0.0.1:7080/findings/2/verification

curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{}' http://127.0.0.1:7080/findings/2/triage

curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7080/findings/2/review
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7080/engagements/<id>/triage
```

`confidence` is 0..1; `method` is `rules`, `model`, `human` or `recheck`.
`checks` are bounded structured objects (`name`, `result`, `detail`), never
shell strings. `evidence_refs` must be `finding:<id>`, `event:<id>` or
`scan:<id>` from the same engagement, and a `confirmed` verdict needs at least
one real reference. Triage is idempotent: posting it twice returns the same
pair unless `{"force": true}` is sent. Priority uses severity, verdict,
confidence, freshness and exposure, and falls to zero outside an active
engagement.

Recommendation review is explicit:

```sh
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"accepted"}' \
  http://127.0.0.1:7080/recommendations/1/status

curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"closed","scan_id":"scan-1","evidence":"header restored"}' \
  http://127.0.0.1:7080/recommendations/1/recheck
```

Allowed statuses are `proposed`, `accepted`, `deferred`, `recheck` and
`closed`. Acceptance/recheck require an active in-scope engagement and a
`scan_id` belonging to it (or a short evidence note). Graph nodes pick up the
latest verdict, and control nodes appear for each recommendation. The phone
detail panel shows linked findings and the two lanes before any action.

### Phone app

`~/.config/omalauncher/widgets/redteam-map.owl` is the read-only OWL app for
the app drawer. It shows the graph on a Canvas, lets you pan, zoom, pick an
engagement and inspect a node's evidence; it never starts a scan. It calls
`scripts/owl_api.py`, which reads `data/.token` itself, so the token is never
stored in the widget file:

```sh
/root/redteam-lab/.venv/bin/python scripts/owl_api.py engagements
/root/redteam-lab/.venv/bin/python scripts/owl_api.py graph [engagement-id]
/root/redteam-lab/.venv/bin/python scripts/owl_api.py summary [engagement-id]
/root/redteam-lab/.venv/bin/python scripts/owl_api.py node <node-id>
/root/redteam-lab/.venv/bin/python scripts/owl_api.py review <finding-id>
/root/redteam-lab/.venv/bin/python scripts/owl_api.py triage [engagement-id]
```

The app is evidence-first: a finding's verdict (`confirmed`, `likely`,
`false_positive`) drives its color, and the detail panel shows the linked
findings and evidence before any action is proposed.

Android agents can send findings with an optional `engagement_id` so results
land in the same engagement:

```sh
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"device_id":"phone-1","engagement_id":"<id>","scan_id":"agent-1",
       "findings":[{"kind":"root-signal","severity":"high",
                    "target":"phone-1","evidence":"su binary present"}]}' \
  http://127.0.0.1:7080/android/result
```

## Verify

```sh
make test         # auth, scope, clearlist, engagements, tasks, DB, API and proto tests
make sample       # real scan of a temporary local HTTP server inside a sample engagement
make export-json  # findings.json
make export-csv   # findings.csv (spreadsheet-safe)
```

`GET /export/json` and `GET /export/csv` return the same data. CSV cells that
begin with spreadsheet formula characters are escaped with a leading `'`.

## Notes

- The protobuf descriptor is built at runtime from `protocol.proto`
  (`plugins/scannerplug/proto.py`), so no `protoc`/`grpcio-tools` step is needed
  on aarch64. The `live` and `engagement_id` fields are new; clients built for
  the old schema still compile but old clients omit `live`, so they dry-run.
- Findings live in `data/lab.sqlite3` (gitignored). The schema is migrated in
  place: existing databases gain engagement columns, verification,
  recommendation and graph tables without losing data.
- This is a lab backend, not a full pentest platform. The verifier, triage,
  topology, device-adoption capabilities and Echo-Quorum Consent share the
  same evidence model; live capability gating is still a later layer.
