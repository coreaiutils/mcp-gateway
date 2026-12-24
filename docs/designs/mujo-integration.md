# Composing `mcpgw` + `mujo`: Dual-Plane Isolation for Parallel Coding Agents

This design document specifies how [`mcpgw`](../../README.md) and [`mujo`](https://github.com/alexrios/mujo) compose cleanly as two independent static Go binaries—connected only by POSIX process execution, Unix Domain Sockets (UDS), and optional OpenTelemetry OTLP/HTTP export—to provide **both local filesystem reversibility and external tool mutation safety** for speculative parallel coding agents.

![mcpgw + mujo Dual-Plane Composition](../diagrams/mcpgw-mujo-integration.png)

---

## 1. Problem Statement

Parallel coding agents operate in a **speculative tree search** pattern: an orchestrator forks $N$ isolated workspaces, lets agents edit code, run compilers/test suites, and query external MCP tools (GitHub, Linear, Sentry, internal runbooks), then **discards ~90% of attempts** and **keeps ~10%** for merging and handoff.

Solving only half of this problem leaves a critical gap:

- **Filesystem isolation alone (`mujo` without `mcpgw`):** `mujo discard` cleanly reverses every local file edit via `umount + rm -rf` with zero CAS I/O, **but** any mutating external MCP call made by a doomed speculative run (opening a PR, commenting on an issue, modifying a ticket, triggering a webhook) cannot be rolled back. Meanwhile, $N$ parallel agents each spawn their own MCP servers ($O(N \times M)$ cold starts and duplicate upstream API calls) and pay $O(M)$ schema tokens on every turn.
- **MCP gateway alone (`mcpgw` without `mujo`):** `mcpgw` collapses $O(M)$ schemas to an $O(1)$ 2-tool surface (~382 tokens), shares one warm TTL+singleflight cache across clients, and enforces per-session read-only barriers (`daemon.ro.sock`), **but** cannot isolate concurrent filesystem edits, builds, or instant rollbacks across competing local agents.

Composing `mujo` and `mcpgw` solves both planes simultaneously with zero code coupling.

---

## 2. Why Composition Beats Merging

Merging `mcpgw` and `mujo` into a monolithic binary would be an architectural anti-pattern. Keeping them as two small, single-purpose Go binaries strictly dominates merging across four axes:

| Dimension | `mcpgw` (External Tool & Context Plane) | `mujo` (Workspace & Checkpoint Plane) | Why Separate Wins |
| :--- | :--- | :--- | :--- |
| **Core Responsibility** | MCP protocol proxy (`search_tools` + `execute`), BM25 discovery, virgin `goja` JS sandbox, TTL+singleflight cache, SHA-256 Context Firewall, policy engine + secret redactor, shared UDS/HTTP daemon. | Native Linux copy-on-write workspaces (`fuse-overlayfs`, kernel OverlayFS, Btrfs), `FICLONE` freeze, FastCDC + BLAKE3 + Zstd + AES-256-GCM 4 MiB CAS packs, 3-way auto-merge, S3 + PostgreSQL sync. | Clean separation of concerns; neither binary carries control loops, CLI flags, or error semantics from the other plane. |
| **Platform Matrix** | **macOS & Linux** (`darwin`/`linux`, `amd64`/`arm64`), pure Go (`CGO_ENABLED=0`), standard POSIX UDS + `flock`. | **Linux-only** (`fuse-overlayfs`, Linux OverlayFS/Btrfs `FICLONE`, `xattrs`, optional PostgreSQL 16 + S3). | macOS developers run `mcpgw` natively without dragging in Linux filesystem mounts, FUSE tooling, or DB drivers. |
| **Direct Dependencies (`go.mod`)** | `kong`, `goja`, `fsnotify`, `modelcontextprotocol/go-sdk`, `pelletier/go-toml/v2`, `segmentio/encoding`, `golang.org/x/oauth2`, `golang.org/x/sync`, `golang.org/x/term`, `gopkg.in/yaml.v3`. | `jackc/pgx/v5`, `klauspost/compress`, `zeebo/blake3`, `golang.org/x/sys`. | **Zero shared domain dependencies** (only the optional `go.opentelemetry.io/otel*` `v1.48.0` metrics SDK is shared for unified `otelcol` ingestion). Minimal binary size and supply-chain surface. |
| **Security Blast Radius** | Holds resolved upstream secrets (`${ENV_VAR}`, `secret://opq/<key>`, OAuth2 access tokens) in the host daemon; exposes `0600` `daemon.ro.sock` mechanical barrier to speculative agents. | Executes untrusted builds, compilers, and test binaries inside throwaway CoW mounts (`mujo exec`); holds optional CAS encryption / S3 / PG credentials only during explicit `commit`/`s3-push`. | Speculative code running inside `mujo exec` never shares address space, environment variables, or file descriptors with `mcpgw`'s credentialed upstream sessions—it talks only over `daemon.ro.sock`. |

The integration interface between the two planes is three narrow, version-independent contracts:

1. **POSIX CLI invocation** (`mujo fork` / `exec` / `commit` / `merge` / `discard`).
2. **Host Unix Domain Sockets** (`~/.mcp_gateway/daemon.ro.sock` for speculative read-only sessions; `~/.mcp_gateway/daemon.sock` for post-merge read-write promotion).
3. **Standard OTLP/HTTP metrics** (`OTEL_EXPORTER_OTLP_ENDPOINT` targeting a shared `otelcol`).

---

## 3. Speculative Parallel Agent Workflow

The workflow below runs $N$ speculative coding agents concurrently on one Linux host. Every speculative attempt gets an isolated CoW filesystem **and** a mechanically read-only MCP tool channel backed by a single shared host cache.

### Prerequisites

- Both binaries installed on `PATH` (for example `~/.local/bin/mcpgw` and `~/.local/bin/mujo`).
- `~/.mcp_gateway/gateway_manifest.yaml` configured and validated via `mcpgw doctor --self-test`.
- Required upstream secret environment variables exported in the host shell that starts `mcpgw serve` (not needed inside agent subshells).

### Step 1: Start the Host `mcpgw` Shared Daemon (Exposing Both RW and RO Sockets)

```bash
# Optional: enable unified OpenTelemetry metrics for both mcpgw and mujo
export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4318"

# Start one shared UDS daemon on the host with hot-reload.
# This creates BOTH:
#   ~/.mcp_gateway/daemon.sock    (0600, read-write)
#   ~/.mcp_gateway/daemon.ro.sock (0600, server-enforced ForceReadOnly barrier)
mcpgw serve \
  --manifest ~/.mcp_gateway/gateway_manifest.yaml \
  --transport uds \
  --watch &
```

> [!IMPORTANT]
> `mcpgw connect --read-only` automatically dials `~/.mcp_gateway/daemon.ro.sock`. On that socket, `internal/server` forces `ForceReadOnly: true` for the entire MCP session—an agent cannot bypass it via tool arguments, JS code, or prompt injection. Mutating calls are rejected with `ErrReadOnlyMode` unless `dry_run: true` is passed (which executes zero upstream RPCs and records the intended call in `dry_run_calls[]`).

### Step 2: Import Base Repository and Fork Parallel `mujo` Workspaces

```bash
# Import the base repository once into a local mujo CAS store
mujo init --store ./store --src ./repo --branch main

# Fork N throwaway Linux CoW workspaces sharing a read-only deps layer (optional)
for i in 1 2 3; do
  mujo fork \
    --store ./store \
    --branch "agent-${i}" \
    --ws "./ws-${i}" \
    --from main \
    --deps ./shared-deps
done
```

### Step 3: Run Parallel Speculative Agents over `mcpgw connect --read-only`

Configure each speculative agent's MCP server entry to launch `mcpgw connect --read-only` (preventing auto-start drift with `--no-auto-start` when the host daemon is already managed, or omitting it to auto-start on demand):

```json
{
  "mcpServers": {
    "personal-hybrid-gateway": {
      "command": "mcpgw",
      "args": [
        "connect",
        "--manifest", "/home/user/.mcp_gateway/gateway_manifest.yaml",
        "--read-only"
      ]
    }
  }
}
```

Launch the competing attempts in parallel inside their isolated CoW mounts:

```bash
# Run competing attempts concurrently; all share the host daemon's warm TTL+singleflight cache
# while being mechanically blocked from external mutations via daemon.ro.sock.
for i in 1 2 3; do
  mujo exec --ws "./ws-${i}" -- \
    run-coding-agent --mcp-config ./agent-ro-mcp.json --prompt "Fix issue #412 (strategy ${i})" &
done
wait
```

What happens across the $N$ concurrent agents:

- **Zero external side effects on failed runs:** Even if Agent 2 or Agent 3 hallucinates a mutating tool call (`github.create_pull_request`, `linear.update_issue`, `slack.post_message`), `daemon.ro.sock` blocks it before any upstream RPC fires.
- **Singleflight & TTL cache sharing:** When Agents 1, 2, and 3 all read the same GitHub issue, Sentry trace, or SRE runbook through `execute`, `mcpgw`'s `ResponseCache` coalesces concurrent misses into a **single** upstream RPC and serves subsequent reads from immutable shared entries wrapped in Copy-on-Write `goja` views (`0 allocs` on `PeekShared` / warm parallel hits).
- **Shared Context Firewall:** Large upstream logs or binary artifacts spill once to `~/.mcp_gateway/blobs/<sha256>.<ext>` (content-addressed dedup), keeping every agent's LLM context compact.

### Step 4: Discard Losers (~90%) and Commit + Merge the Winner (~10%)

```bash
# Suppose agent-1 passed all tests and agent-2 / agent-3 failed.
# 1. Discard failed workspaces immediately (umount + rm -rf, zero CAS I/O, zero external mutations):
mujo discard --ws ./ws-2
mujo discard --ws ./ws-3

# 2. Freeze and commit the winning workspace, then discard its mount so no FUSE mounts leak:
mujo commit --store ./store --branch agent-1 --ws ./ws-1 --queued --deltas
mujo discard --ws ./ws-1

# 3. Fail-first 3-way merge back into main (exits 1 with structured JSON conflicts on overlap):
mujo merge --store ./store --branch main --from agent-1 --policy fail

# 4. (Optional) Push immutable packs to S3 + PostgreSQL for cross-host CI or human handoff:
# mujo s3-push --store ./store --branch main --endpoint "$S3_URL" --bucket "${S3_BUCKET:-mujo-packs}" \
#   --pack-cache ./pcache --upload-workers 4 --pg-dsn "$PG_DSN"
```

### Step 5: Promote External Actions via Read-Write `mcpgw connect`

Only **after** `mujo merge --policy fail` succeeds (and local verification passes) does the orchestrator or promotion agent switch from `mcpgw connect --read-only` (`daemon.ro.sock`) to standard read-write `mcpgw connect` (`daemon.sock`):

```bash
# Promotion step uses the read-write socket (daemon.sock) on the SAME host daemon.
# Tip: run execute with dry_run: true first to inspect dry_run_calls[] before committing live mutations.
mcpgw connect --manifest ~/.mcp_gateway/gateway_manifest.yaml
```

When a mutating MCP call completes on `daemon.sock`, even with an error, `mcpgw` surgically invalidates only that upstream server's entries in the shared `ResponseCache` so the next wave of speculative agents immediately sees fresh external state.

Clean shutdown of the host daemon when the batch finishes:

```bash
mcpgw daemon stop
```

---

## 4. Unified OpenTelemetry Observability

Both `mcpgw` and `mujo` implement identical opt-in OpenTelemetry metrics initialization (`go.opentelemetry.io/otel` `v1.48.0`, `semconv/v1.26.0`, OTLP/HTTP via `otlpmetrichttp` with `sdkmetric.NewPeriodicReader`).

### Environment Configuration & Zero-Overhead Guarantee

| Environment Variable | Behavior |
| :--- | :--- |
| Both unset (default) | **Zero-overhead no-op:** `mcpgw` installs `noop.NewMeterProvider()` and guards `metrics.RecordRequest` with an inlineable `atomic.Bool` fast path measured at **0.264 ns/op, 0 B/op, 0 allocs/op** (`BenchmarkRecordRequest_Disabled`); `mujo` installs `noop.NewMeterProvider()`. Zero network I/O and zero background export goroutines. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` (e.g. `http://127.0.0.1:4318`) | Exports both `mcpgw.*` (`service.name="mcpgw"`, meter `"mcpgw"`) and `mujo.*` (`service.name="mujo"`, meter `"mujo"`) over OTLP/HTTP to the same `otelcol` instance. |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | Overrides only the metrics OTLP/HTTP endpoint (per standard OpenTelemetry SDK semantics). |

In `mcpgw serve`, OTel initialization failure logs a non-fatal warning to `stderr` and falls back to no-op metrics so an unreachable or misconfigured collector never disrupts local MCP serving. On clean shutdown (`SIGINT`/`SIGTERM`), `mcpgw serve` flushes buffered metrics with a 5-second timeout (`context.WithoutCancel`).

### `mcpgw.*` Metric Instruments (`internal/metrics/metrics.go`)

All 8 instruments are registered on `otel.Meter("mcpgw")` with resource attribute `service.name="mcpgw"`:

| Metric Name | Instrument Type | Unit | Attributes | Description |
| :--- | :--- | :--- | :--- | :--- |
| `mcpgw.requests` | `Int64Counter` | — | `tool` (`execute`, `search_tools`) | Total MCP gateway tool requests |
| `mcpgw.errors` | `Int64Counter` | — | `tool` (`execute`, `search_tools`) | Total MCP gateway tool request errors |
| `mcpgw.cache.hits` | `Int64Counter` | — | — | Total response cache hits |
| `mcpgw.cache.misses` | `Int64Counter` | — | — | Total response cache misses* |
| `mcpgw.blobs.offloads` | `Int64Counter` | — | — | Total large payload blob offloads |
| `mcpgw.tokens.saved` | `Int64Counter` | — | — | Total schema tokens saved relative to classic MCP tool exposure |
| `mcpgw.upstream.calls` | `Int64Counter` | — | — | Total upstream MCP tool calls executed |
| `mcpgw.request.duration` | `Float64Histogram` | `s` | `tool` (`execute`, `search_tools`) | Duration of MCP gateway tool requests in seconds |

*\*Note on `mcpgw.cache.misses`:* The instrument is registered and recorded whenever `metrics.RecordRequest` receives `cacheMisses > 0`. In the current `telemetry.Store.Record` forwarding path (`internal/telemetry/store.go`), `cacheMisses` is passed as `0` because `telemetry.Event` records aggregate `UpstreamRPCs` (which includes non-cacheable mutations) rather than cache misses separately.

### Companion `mujo.*` Metric Instruments (Same `otelcol` Instance)

Running `mujo` with the same `OTEL_EXPORTER_OTLP_ENDPOINT` emits 17 workspace/CAS instruments on `otel.Meter("mujo")` (`service.name="mujo"`):

- **Operations & Latency:** `mujo.exports`, `mujo.restores`, `mujo.compacts`, `mujo.export.duration` (`s`), `mujo.restore.duration` (`s`), `mujo.compact.duration` (`s`).
- **Bytes & Storage Hygiene:** `mujo.export.bytes_read` (`By`), `mujo.export.bytes_written` (`By`), `mujo.restore.bytes` (`By`), `mujo.packs.encrypted`, `mujo.cas.conflicts`, `mujo.pins.expired`.
- **S3 & Cache Efficiency:** `mujo.s3.heads`, `mujo.s3.gets`, `mujo.s3.puts`, `mujo.cache.hits`, `mujo.cache.misses`.

### Minimal Unified `otelcol` Receiver Snippet

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318

processors:
  batch: {}

exporters:
  prometheus:
    endpoint: 127.0.0.1:9464

service:
  pipelines:
    metrics:
      receivers: [otlp]
      processors: [batch]
      exporters: [prometheus]
```

Point both planes at `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318` to correlate workspace churn (`mujo.exports`, `mujo.export.duration`) against external tool cache amplification (`mcpgw.cache.hits` vs `mcpgw.upstream.calls`), token compression (`mcpgw.tokens.saved`), and Context Firewall offloads (`mcpgw.blobs.offloads`) in a single dashboard.

---

## 5. Trust Boundaries & Operational Tradeoffs

- **Same-UID socket boundary:** Both `daemon.sock` and `daemon.ro.sock` are created with `0600` permissions under the host user's UID. If a speculative agent inside `mujo exec` runs as the same OS user without network/mount namespace isolation, it only enforces the RO barrier cooperatively unless the orchestrator restricts filesystem visibility to `daemon.ro.sock` (for example, bind-mounting only `daemon.ro.sock` into a container/sandbox or running untrusted agent code under a separate UID/container).
- **Read-only classification precision:** `daemon.ro.sock` relies on `mcpgw`'s 5-stage read-only classifier (`mutating_tools` > `read_only_tools` > MCP `ReadOnlyHint` > `DestructiveHint` > name heuristics > default mutating). Audit unannotated upstreams and pin any hazardous tools in `mutating_tools` or `deny_tools` in `gateway_manifest.yaml`.
- **Shared blob visibility:** Context Firewall blobs under `~/.mcp_gateway/blobs/` are shared across clients of the same host daemon (`0600` files in `0700` dir); do not mix mutually untrusted tenants on one local daemon.
- **Always `mujo discard`:** `mujo commit` snapshots `upperdir` without unmounting `<ws>/merged`. Always run `mujo discard --ws <dir>` after both failed and committed runs so no `fuse-overlayfs` mounts leak.

---

## 6. Verification

```bash
# Verify mcpgw health, 5-step mock self-test, and metrics + full race test suite
mcpgw doctor --manifest mock --self-test
go vet ./...
CC="zig cc" CGO_ENABLED=1 go test -race -count=1 ./...

# Verify disabled OTel fast path (0.264 ns/op, 0 allocs/op)
go test -run=^$ -bench=BenchmarkRecordRequest_Disabled -benchmem ./internal/metrics

# Verify read-only socket enforcement (daemon.ro.sock blocks mutations while allowing reads)
go test -race -count=1 -run TestSharedDaemonReadOnlySocketIsolation ./internal/daemon
```
