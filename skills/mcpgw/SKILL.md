---
name: mcpgw
description: Configure, validate, troubleshoot, benchmark, and operate the mcpgw Code-Mode MCP Gateway (O(1) search_tools + execute surface, BM25 discovery, isolated goja JS sandbox, TTL response cache, SHA-256 blob store, and shared UDS/HTTP daemon). Activate when setting up or syncing MCP manifests, installing mcpgw into Claude Code/Codex/Cursor, running doctor/stats/bench diagnostics, launching read-only daemon sessions for parallel agents, or writing Code-Mode JavaScript scripts calling upstream MCP tools.
---

# mcpgw

`mcpgw` is a pure-Go Code-Mode MCP Gateway (manifest `v1.0`) that replaces `O(N)` upstream tool schemas with an **O(1) 2-tool MCP surface** (`search_tools` + `execute`, ~382 tokens), lazy singleflight upstream pooling (`stdio` / `http` / `sse`), a pure-Go `goja` JavaScript sandbox, a TTL response cache with per-server invalidation, a SHA-256 Context Firewall blob store, and a shared local UDS daemon (`daemon.sock` + companion `daemon.ro.sock`). All diagnostics log strictly to `stderr`.

## 1. Locate or Build the Static Binary

Use `mcpgw` if on `PATH`, otherwise `./bin/mcpgw`. If missing, build the pure-Go static binary (`CGO_ENABLED=0`, stripped):

```bash
command -v mcpgw || test -x ./bin/mcpgw || mise run build
```

## 2. Standard Setup & Verification Workflow

Default state paths live under `~/.mcp_gateway/` (`gateway_manifest.yaml`, `telemetry.jsonl`, `blobs/`, `daemon.sock`, `daemon.ro.sock`, `daemon.pid`, `daemon.log`). If `~/.mcp_gateway/gateway_manifest.yaml` is absent and `--manifest` is omitted, `serve`, `doctor`, and `bench` fall back to the built-in mock manifest (or pass `--manifest mock` explicitly).

```bash
# 1. Discover existing MCP client configs without spawning live upstreams
mcpgw init --from claude,codex,cursor,project --no-probe

# 2. Validate manifest, check env placeholders, and run the 5-step MCP self-test
mcpgw doctor --manifest ~/.mcp_gateway/gateway_manifest.yaml --self-test
# Optional: also ping configured live upstreams
mcpgw doctor --manifest ~/.mcp_gateway/gateway_manifest.yaml --live

# 3. Safely register mcpgw alongside existing MCP servers (writes timestamped .bak backups)
mcpgw install --client claude --mode alongside

# 4. Bridge stdio to the shared local UDS daemon (auto-starts daemon on demand)
mcpgw connect --manifest ~/.mcp_gateway/gateway_manifest.yaml
# Speculative / read-only session (routes through companion daemon.ro.sock):
mcpgw connect --manifest ~/.mcp_gateway/gateway_manifest.yaml --read-only

# 5. Inspect accumulated telemetry and run empirical benchmarks
mcpgw stats --since 24h
mcpgw bench --manifest ~/.mcp_gateway/gateway_manifest.yaml --skip-live
```

## 3. Verified Subcommands & Key Flags

Global flags on every command: `-v`/`--verbose` (debug logs to `stderr`), `--version`.

| Command | Key Flags (with Defaults) | Output / Behavior |
|---|---|---|
| `init` | `--from claude,codex,cursor,project`, `-o`/`--out ~/.mcp_gateway/gateway_manifest.yaml`, `--no-probe`, `--timeout 10s` | Scans client configs, replaces literal env values and recognized secrets in headers, args, and URLs with `${VAR}` placeholders, optionally probes upstreams, and writes manifest |
| `sync` | `-m`/`--manifest ~/.mcp_gateway/gateway_manifest.yaml`, `--from claude,codex,cursor,project`, `--no-probe`, `--timeout 10s`, `--dry-run` | Non-destructively merges newly discovered `upstream_servers`, preserving manual overrides and orphaned servers |
| `install` | `--client claude,codex,cursor`, `--mode alongside\|replace` (`alongside`), `--shared-daemon` / `--no-shared-daemon` (`true`), `-m`/`--manifest ~/.mcp_gateway/gateway_manifest.yaml`, `--socket`, `--binary`, `--server-name personal-hybrid-gateway`, `--dry-run` | Atomically updates Claude Code (`~/.claude.json`), Codex (`~/.codex/config.toml`), or Cursor (`~/.cursor/mcp.json`) with timestamped `.bak` backups |
| `serve` | `-m`/`--manifest`, `-t`/`--transport stdio\|http\|uds` (`stdio`), `--listen 127.0.0.1:7337`, `--socket`, `--bearer-token` (`MCPGW_BEARER_TOKEN`), `--watch`, `--read-only` | Runs gateway over `stdio`, UDS (`daemon.sock` + `daemon.ro.sock`), or Streamable HTTP (`/mcp`, `/healthz`, `/metrics`); `--watch` hot-reloads manifest via `fsnotify` |
| `connect` | `-m`/`--manifest`, `--socket` (`~/.mcp_gateway/daemon.sock`), `--no-auto-start`, `--log` (`~/.mcp_gateway/daemon.log`), `--start-timeout 10s`, `--watch`, `--read-only` | Bridges `stdin`/`stdout` JSON-RPC 2.0 to the shared UDS daemon, auto-starting it unless `--no-auto-start` and reconnecting on the next request if it stops; `--read-only` dials `daemon.ro.sock` |
| `daemon status`, `daemon stop` | `--socket` (`~/.mcp_gateway/daemon.sock`), `--json` (`status` only) | Shows the running daemon's PID, version, and files (exit code `1` if none runs), or stops it and waits. After an upgrade, `daemon stop` makes the next request start the new version |
| `doctor` | `-m`/`--manifest`, `--self-test`, `--live`, `--timeout 10s`, `--json` | Validates manifest and unset `${VAR}` placeholders, runs 5-step Code-Mode JSON-RPC self-test, and optionally pings live upstreams; exits `1` on failure |
| `bench` | `-m`/`--manifest`, `--json <path\|->`, `--skip-live`, `--timeout 10s`, `--warm-iterations 10`, `--cold-iterations 3` | Measures O(1) schema tokens, cold startup, warm cache hits, JS filtering, and `mcp.parallel`; emits Markdown (or stdout JSON with `--json -`) |
| `stats` | `--path` / `--db ~/.mcp_gateway/telemetry.jsonl`, `--since 24h` (`24h`, `7d`, `30d`, `all`, or Go duration), `--json` | Aggregates call counts, errors, upstream RPCs, `ResponseCache` hits, blob offloads, schema token savings, and P50/P95/Avg wall latency |

## 4. Code-Mode Usage Patterns

Clients interact with `mcpgw` exclusively through two MCP tools:

- **`search_tools`**: `{ query, server?, limit?, include_resources? }` — BM25 keyword search (use `query: "*"` to browse; `limit` defaults to `10`, max `50`). Returns TypeScript call stubs, `input_schema` (omitted from hits marked `truncated`: search for the `full_name`, such as `notion.notion-create-pages`, to get the complete tool), optional `resources[]`, and per-server `warnings[]` without failing discovery when one upstream is offline.
- **`execute`**: `{ code, dry_run?, timeout_ms? }` — Runs strict-mode JavaScript in a fresh single-use `goja` VM (timeout defaults to `gateway.sandbox_timeout` = `30s`, capped at `300000` ms; 256-frame call-stack cap; no Node/Web APIs like `fetch` or `fs`). Returns `{ result, logs?, offloaded?, dry_run?, dry_run_calls?, upstream_rpcs, cache_hits, blob_offloads, invalidated_servers?, wall_ms }`.

```javascript
// 1. Direct synchronous call on valid JS identifier server namespaces
const issues = mcp.github.list_issues({ repo: "core-platform", state: "open" });

// 2. Dynamic dispatch (required for hyphenated or computed server/tool names)
const items = mcp.call("my_server", "list-items", { limit: 20 });

// 3. Concurrent Go-side fan-out (default concurrency 8, max 16; fail-fast).
//    Prefer mcp.parallel over Promise.all (direct mcp.* calls block the single goja thread).
const [ghIssues, linearTasks] = mcp.parallel(
  [
    { call: "github.list_issues", args: { repo: "core-platform" } },
    { server: "linear", tool: "list_tasks", args: { team: "platform" } },
  ],
  { concurrency: 8 }
);
//    With { settled: true }, a failed call does not discard the others:
//    each item is { ok: true, value } or { ok: false, error }.

// 4. Read upstream MCP resources (returns text string, or blob descriptor for binary MIME)
const runbook = resources.read("sre_kb", "runbook://oncall");

// 5. Read SHA-256-verified Context Firewall blobs (relative <sha256>.<ext> path)
const rawText = blobs.read("a1b2c3...f0.txt");
const parsed = blobs.readJSON("d4e5f6...99.json");

// 6. Filter/aggregate inside the sandbox so only a compact summary crosses into LLM context
console.log("scanned:", ghIssues.length, linearTasks.length);
return {
  open_issues: ghIssues.filter((i) => i.priority === "P0").map((i) => i.number),
  task_count: linearTasks.length,
  runbook_bytes: runbook.length,
  blob_keys: Object.keys(parsed),
};
```

- Pass `dry_run: true` to `execute` before destructive batches: read-only calls run normally (or from cache) while mutating tools execute zero upstream RPCs and record their arguments in `dry_run_calls[]`.
- Outputs larger than `gateway.max_output_bytes` (default `16384` B) and binary/embedded upstream payloads offload automatically to `~/.mcp_gateway/blobs/<sha256>.<ext>` (readable via `blobs.read`/`blobs.readJSON` or MCP `resources/read` with `blob://{+path}`).

## 5. Critical Guardrails

- **Check before repeating a write after a daemon stop**: the error `the shared daemon stopped before answering` means the request may or may not have run. Read the current state before sending a mutating call again. The session itself recovers on the next request.
- **Check before repeating a write that got no answer**: `no answer within 15s (default_rpc_timeout)` means that a tool took too long, and a write may still have run. For a tool that is known to be slow, pass a `timeout_ms` above `gateway.sandbox_timeout`, which removes the limit per call.
- **Stdout JSON-RPC purity**: Never print diagnostics to `stdout` when running `mcpgw serve` (default `stdio`) or `mcpgw connect`. `mcpgw` initializes `slog` exclusively on `stderr` before CLI parsing so `stdout` carries byte-pure JSON-RPC 2.0 frames.
- **Never commit plaintext secrets in manifests**: Always use `${ENV_VAR}`, which also works in `args` and `url`. With opq 2.x, start the daemon with `opq exec -e VAR=<key> -- mcpgw serve --transport uds` because `secret://opq/<key>` needs an opq version that allows non-interactive `opq get`. Review the output of `init` for secrets in unknown formats. Remember `mcpgw init` rewrites *all* non-empty `env` entries (including non-secret config) to `${KEY}`, and unset `${ENV_VAR}` placeholders fail fast at runtime. `mcpgw install` leaves `.bak` backups of original client configs on disk—keep them private or remove once verified.
- **Ask the user to sign in**: `oauth: login required` means the server needs a login in the browser. If the error shows an `auth` block, add it to the manifest first. Then ask the user to run the `mcpgw auth login <server>` command from the error, and repeat the call afterwards. There is no need to restart the daemon.
- **Name inherited variables**: `stdio` servers receive only basic variables (`PATH`, `HOME`, locale, proxy, certificates), their `env` block, and the names in `inherit_env`. When a server fails to authenticate or uses the wrong account, check the `[INFO]` line of `mcpgw doctor` and add the missing name, for example `inherit_env: ["AWS_PROFILE", "AWS_CONFIG_FILE"]`. Avoid `["*"]`, which exposes every credential of the gateway.
- **Read-only isolation for speculative & parallel agents**: Run untrusted or speculative agent sessions (e.g., parallel `mujo fork` workers) through `mcpgw connect --read-only` (which dials `~/.mcp_gateway/daemon.ro.sock`) or `mcpgw serve --read-only`. Read-only sessions share the daemon's warm `ResponseCache` and upstream pool while mechanically blocking all non-`dry_run` mutations (server-enforced `ForceReadOnly`, un-overridable from MCP tool arguments).
- **Fail-closed HTTP serving**: `mcpgw serve --transport http` defaults to loopback (`127.0.0.1:7337`) and refuses non-loopback binds unless `--bearer-token` or `MCPGW_BEARER_TOKEN` is set (`Authorization: Bearer <token>` on `/mcp` and `/metrics`; `/healthz` returns minimal `{"status":"ok"}`). Stop a shared UDS daemon cleanly with `mcpgw daemon stop`.
- **Optional OpenTelemetry metrics**: Set `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`) to export `mcpgw.*` metrics (`mcpgw.requests`, `mcpgw.errors`, `mcpgw.cache.hits`, `mcpgw.cache.misses`, `mcpgw.blobs.offloads`, `mcpgw.tokens.saved`, `mcpgw.upstream.calls`, `mcpgw.request.duration`) via OTLP/HTTP to `otelcol` alongside `mujo.*`. When unset, metrics remain a zero-overhead no-op.
