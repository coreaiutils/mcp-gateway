# mcpgw Reference Manual

Complete technical reference for [`mcpgw`](../README.md) (manifest schema `v1.0`). For the quick tour and getting-started guide, start with the root [README.md](../README.md).

## Contents

- [MCP Tool Contract (`search_tools` and `execute`)](#mcp-tool-contract-search_tools-and-execute)
- [CLI Reference and Daemon Operations](#cli-reference-and-daemon-operations)
- [OpenTelemetry Metrics](#opentelemetry-metrics)
- [Manifest and Policy Reference (`v1.0`)](#manifest-and-policy-reference-v10)
- [Tradeoffs and Non-Goals](#tradeoffs-and-non-goals)
- [Security, Trust Boundaries, and Known Limitations](#security-trust-boundaries-and-known-limitations)
- [Global Invariants](#global-invariants)
- [Global Side Effects](#global-side-effects)
- [Historical Live 5-Server Benchmark and Methodology](#historical-live-5-server-benchmark-and-methodology)
- [System Verification and Platform Details](#system-verification-and-platform-details)

---

## MCP Tool Contract (`search_tools` and `execute`)

### `search_tools`

Discovers upstream tools and (optionally) resources using Okapi BM25 lexical full-text ranking (keyword matching, not vector embeddings; English and PT-BR diacritic-insensitive) over an inverted postings index of lazily fetched upstream tool names, descriptions, schema fields, and optional resources.

- **Arguments:** `query` (required; use `"*"` to browse), `server` (optional server filter), `limit` (default `10`, max `50`), `include_resources` (default `false`).
- **Response:** `{ query, server?, note?, tools[], resources?, warnings?, index_stats, wall_ms }`. Each tool hit includes a compact TypeScript stub (for example `github.list_issues({repo: string, state?: string}) // [read-only] ...`) and the tool's `input_schema`. Unreachable upstreams add entries to `warnings[]` without failing discovery.
- **Large tools:** if the catalog JSON of a tool exceeds 1000 bytes, its hit has `truncated: true`, no `input_schema`, and at most 200 characters of the description. The stub still lists the parameters. In that case, `note` explains how to get the rest.
- **Complete schema:** search for the full name, such as `notion.notion-create-pages`. The response then holds only that tool, with nothing omitted.

### `execute`

Runs a JavaScript program in a fresh single-use pure-Go [`goja`](https://github.com/dop251/goja) VM under `"use strict"` (fed by a lazy bare virgin VM reservoir with Clock-LRU bytecode caching, selective lazy globals, and Copy-on-Write cache views; zero-IIFE direct evaluation for pure bare expressions and single `return` statements, synchronous IIFE by default, or `async` IIFE when `await` is used; bare expressions return their value directly).

- **Arguments:** `code` (required), `dry_run` (optional boolean), `timeout_ms` (optional integer, defaults to `gateway.sandbox_timeout` = `30s`, capped at `300000` ms / 5 min).
- **Response:** `{ result, logs?, offloaded?, dry_run?, dry_run_calls?, upstream_rpcs, cache_hits, blob_offloads, invalidated_servers?, wall_ms }`.

Available sandbox globals (no Node/Web APIs such as `fetch`, `fs`, or `setTimeout`):

```js
// Synchronous tool call on a server namespace (valid JS identifiers only)
const issues = mcp.github.list_issues({ repo: "core-platform" });

// Dynamic dispatch (required for tool names with hyphens or computed names)
const out = mcp.call("my_server", "list-items", { limit: 20 });

// Concurrent Go-side execution (default concurrency 8, max 16; fail-fast on error)
const [a, b] = mcp.parallel(
  [
    { call: "github.list_issues", args: { repo: "core-platform" } },
    { server: "linear", tool: "list_tasks", args: { team: "platform" } }
  ],
  { concurrency: 8 }
);

// Keep the results that arrived when another call fails
const [open, team] = mcp.parallel(
  [{ call: "github.list_issues" }, { call: "linear.list_tasks" }],
  { settled: true }
);
if (!team.ok) console.warn(team.error); // "linear.list_tasks: HTTP 408 Request Timeout"

// Upstream MCP resources (returns text string, or blob ref map for binary MIME types)
const doc = resources.read("sre_kb", "runbook://oncall");

// SHA-256-verified blob reads (relative <sha256>.<ext> path from blobs_dir)
const raw = blobs.read("a1b2...f0.txt");
const parsed = blobs.readJSON("c3d4...99.json");

// Isolated log capture (console.log / warn / error only; capped at 200 lines)
console.log("matched:", issues.length);
return { count: issues.length, sample: a[0] };
```

- **Concurrency note:** `mcp.<server>.<tool>()` and `mcp.call()` block synchronously on the single `goja` thread. Wrapping them in `Promise.all([...])` runs them **sequentially**; use `mcp.parallel([...])` for concurrent upstream calls (with a synchronous warm-cache fast path and serialized JS VM access).
- **Partial results:** By default, one failed call makes `mcp.parallel` throw, and calls still running are cancelled. With `{ settled: true }`, every call runs to the end and each item is `{ ok: true, value }` or `{ ok: false, error }`, in the order of the specs. This includes calls blocked by policy and unknown servers. A malformed spec still throws, and so does running out of `timeout_ms`.
- **Limit per call:** An upstream call fails after `gateway.default_rpc_timeout`, including the time to reconnect to the server, and the program goes on. A `timeout_ms` above `gateway.sandbox_timeout` removes this limit, so a program can wait for a tool that is known to be slow. A write that gets no answer may still have run.
- **`dry_run: true` behavior:** Read-only tools execute normally (live or cached). Mutating tools perform zero upstream RPCs, record an entry in `dry_run_calls[]`, and return `{ dry_run: true, server, tool, args }`. Scripts that read real return fields from a mutating call (for example `ticket.id`) will see `undefined` or throw before reaching subsequent mutations.
- **Errors name the call:** A failed upstream call is reported as `<server>.<tool>: <error>`, or `resources.read(<server>): <error>`. When `execute` times out or is cancelled, the error lists the calls that were still running: `sandbox: execution timeout after 15s while waiting for github.list_issues (14.2s): context deadline exceeded`. The gateway does not add the arguments, but an upstream error may contain them.
- **Unlisted tools:** In read-only mode and with `dry_run: true`, a tool that the server does not list fails with the closest names: `jira.search_issue: the server lists no such tool; closest names: search_issues`. If the list cannot be read, the error says why. Otherwise the call goes to the server, because some servers accept tools that they do not list. To allow such a tool in read-only mode, add it to `read_only_tools`.
- **Context Firewall (two distinct mechanisms):**
  1. *In-sandbox JS filtering:* Your script filters or aggregates large upstream responses inside `goja` and returns only the small JSON summary.
  2. *Automatic blob offloading:* If the final JSON returned by `execute` exceeds `max_output_bytes` (default `16384` bytes), `mcpgw` writes it to `~/.mcp_gateway/blobs/<sha256>.<ext>` and returns `{ offloaded: true, blob_path, sha256, size_bytes, preview, hint }` with a UTF-8-safe 2,048-byte `preview`. Upstream image, audio, and all `EmbeddedResource` payloads (including text) always offload to `<sha256>.<ext>` (`{ blob_path, mime_type, sha256, size_bytes, uri? }`). Payloads exceeding `max_blob_bytes` (default 10 MiB) return an error rather than truncating. Clients can also read offloaded blobs over MCP `resources/read` via the `blob://{+path}` URI template.

---

## CLI Reference and Daemon Operations

Global flags on all commands: `-v`/`--verbose` (debug logs to `stderr`), `--version`.

By default, manifest-backed subcommands read and write `~/.mcp_gateway/gateway_manifest.yaml` (`stats` reads `~/.mcp_gateway/telemetry.jsonl`). If you omit `--manifest` and that default file does not exist, `serve`, `doctor`, and `bench` fall back to the built-in mock manifest (pass `--manifest mock` on `serve`, `doctor`, `bench`, or `connect` to select mock mode explicitly).

| Command | Purpose and Key Flags |
| :--- | :--- |
| `mcpgw init` | Scan local MCP configs (`--from claude,codex,cursor,project`), rewrite env values and recognized secrets in headers, arguments, and URLs to placeholders, optionally probe upstreams (`--no-probe`, `--timeout 10s`), and write a manifest (`-o`/`--out`, default `~/.mcp_gateway/gateway_manifest.yaml`). |
| `mcpgw sync` | Merge newly discovered `upstream_servers` into an existing manifest without overwriting manual overrides or removing orphaned servers. Literal secrets already in the manifest stay there: replace them by hand (`-m`/`--manifest`, `--from`, `--no-probe`, `--timeout 10s`, `--dry-run`). Does not write tools into the manifest. |
| `mcpgw install` | Atomically register `mcpgw` in `~/.claude.json`, `~/.codex/config.toml`, and `~/.cursor/mcp.json` with timestamped `.bak` backups (`--client claude,codex,cursor`, `--mode alongside\|replace`, `--shared-daemon` / `--no-shared-daemon`, `-m`/`--manifest`, `--socket`, `--binary`, `--server-name personal-hybrid-gateway`, `--dry-run`). |
| `mcpgw connect` | Bridge `stdio <-> UDS` and auto-start the shared daemon if unreachable (`-m`/`--manifest`, `--socket ~/.mcp_gateway/daemon.sock`, `--no-auto-start`, `--log ~/.mcp_gateway/daemon.log`, `--start-timeout 10s`, `--watch`, `--read-only`). |
| `mcpgw daemon status` / `stop` | Inspect or stop the shared UDS daemon (`--socket ~/.mcp_gateway/daemon.sock`; `status` also accepts `--json`). |
| `mcpgw auth login` / `status` / `logout` | Sign in to a remote server that uses OAuth, list stored logins, or remove one (`<server>`, `-m`/`--manifest`). See [Signing in to remote servers](#signing-in-to-remote-servers). |
| `mcpgw serve` | Run the gateway directly over `stdio`, `uds`, or `http` (`-m`/`--manifest`, `-t`/`--transport stdio\|http\|uds`, `--listen 127.0.0.1:7337`, `--socket`, `--bearer-token` / `MCPGW_BEARER_TOKEN`, `--watch`, `--read-only`). |
| `mcpgw doctor` | Validate manifest and env placeholders (`-m`/`--manifest`), run the 5-step mock self-test (`--self-test`), ping live upstreams (`--live`, `--timeout 10s`), or emit JSON (`--json`). |
| `mcpgw bench` | Run local schema, startup, cache, JS filtering, and `mcp.parallel` benchmarks (`-m`/`--manifest`, `--json <path\|->`, `--skip-live`, `--timeout 10s`, `--warm-iterations 10`, `--cold-iterations 3`). |
| `mcpgw stats` | Aggregate JSON Lines (JSONL) telemetry: call counts, upstream RPCs, `ResponseCache` hit counts (not hit rate), blob offloads, estimated token savings, and P50/P95/Avg latencies (`--path` / `--db ~/.mcp_gateway/telemetry.jsonl`, `--since 24h\|7d\|all`, `--json`). |

### Subcommand Behavior Notes

- **`init` and environment placeholders:** `--no-probe` skips connecting to upstreams during `init`. Manifest schema `v1.0` never stores a static tool list; upstream tools are always discovered lazily at runtime on the first `search_tools` or `execute` call. `mcpgw init` replaces every non-empty literal `env` value with `${KEY}` and secret-like HTTP headers with `${SERVER_HEADER}` or `Bearer ${SERVER_TOKEN}`. In `args`, it replaces values of secret-named flags (`--api-key`, `--token=...`), `KEY=value` assignments (as `KEY=${SERVER_KEY}`), `Header: value` pairs, and known token formats. In URLs, it replaces userinfo passwords and secret-named query parameters. Positional or URL path secrets in an unknown format are not detected, so review the generated manifest. Export URL values exactly as they appeared in the URL, including percent-encoding. Because `mcpgw connect` auto-spawns the background daemon inheriting the launching client's environment, export required variables in the shell or GUI environment that launches your MCP client (or inject them with `opq exec -e VAR=<key> -- mcpgw serve --transport uds`, or start `mcpgw serve --transport uds` manually from a shell where those variables are exported).
- **`doctor --self-test`:** Runs 5 in-memory JSON-RPC checks against the built-in mock manifest (`initialize`, `tools/list`, `search_tools`, `execute` parallel + cache hit, and `execute` mutation + per-server invalidation). Add `--live` to ping the live upstreams in your manifest. Unset `${VAR}` placeholders and `inherit_env` names emit `[WARN]` without failing `doctor`'s exit code. `doctor` also lists the names, never the values, of variables in its own environment that at least one `stdio` server does not receive.
- **`install` defaults and rollback:** `mcpgw install` defaults to `--client claude,codex,cursor`, `--mode alongside`, `--shared-daemon` (pass `--no-shared-daemon` for standalone `stdio` per client), and `--server-name personal-hybrid-gateway`. To roll back a config change, restore the timestamped backup printed by `install`:

```bash
cp ~/.claude.json.<UTC-timestamp>.bak ~/.claude.json
```

### HTTP Daemon and Shared UDS Lifecycle

- **HTTP endpoints (`mcpgw serve --transport http`):** Serves [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http) MCP on `/mcp`, JSON metrics on `/metrics`, and unauthenticated JSON health on `GET /healthz` (returning minimal `{"status":"ok"}`). Set `--bearer-token` or `MCPGW_BEARER_TOKEN` to require constant-time `Authorization: Bearer <token>` on `/mcp` and `/metrics`; non-loopback `--listen` addresses fail closed without a bearer token. Passing `--socket` alongside `--transport http` runs both HTTP and UDS listeners simultaneously.
- **Hot reload (`--watch`):** Watches the manifest directory via `fsnotify` (200 ms debounce) and reloads policy, redactor, and server changes without dropping unchanged upstream sessions, re-classifying cached tools from their original annotations and updated overrides. Invalid edits are logged and ignored.
- **Daemon files:** The UDS daemon listens on both `~/.mcp_gateway/daemon.sock` (`0600`) and a companion read-only socket `~/.mcp_gateway/daemon.ro.sock` (`0600`, used by `mcpgw connect --read-only`), writes `~/.mcp_gateway/daemon.pid` (`0600`), and holds `daemon.lock` (`LOCK_EX|LOCK_NB`). `daemon.spawn.lock` serializes concurrent auto-starts.
- **Daemon status and stop:** `mcpgw daemon status` shows the PID, version, and files of the running daemon, warns when its version differs from the installed one, and exits with code `1` if no daemon runs. `mcpgw daemon stop` waits for the daemon to finish. Prefer it to `kill` with `daemon.pid`: that file survives a crash, and the system may give its PID to another process. To apply an upgrade, install the new version and run `mcpgw daemon stop`; the next request starts the new daemon. Both commands accept `--socket` and only cover daemons that serve a Unix socket.
- **Daemon log:** When auto-started via `connect`, the daemon logs `stderr` to `~/.mcp_gateway/daemon.log`. Messages about each client session, including its end, appear only with `--verbose`, which `connect` passes on to a daemon that it starts. If the log is over 10 MiB when the daemon starts, it moves to `daemon.log.1`, replacing the previous copy.
- **Reconnection:** `mcpgw connect` keeps the client's session open when the daemon stops, so a restart or an upgrade does not require reconnecting the client. The next request starts a daemon again (or, with `--no-auto-start`, dials one that you started) and replays the client's `initialize`. A request that was already sent when the daemon stopped fails with a JSON-RPC error and is never resent, because a write may already have taken effect. If no daemon can be reached, the request fails and the following one tries again. A running `connect` process keeps its own version until the client restarts it.

---

## OpenTelemetry Metrics

`mcpgw` optionally exports OpenTelemetry metrics over OTLP/HTTP (`otlpmetrichttp`, `service.name="mcpgw"`, meter `"mcpgw"`) when either `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` is set:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4318"
mcpgw serve --transport uds --watch
```

- **Zero-overhead disabled fast path:** When both environment variables are unset, `internal/metrics` installs a no-op `MeterProvider` and short-circuits `RecordRequest` behind an inlineable `atomic.Bool` (**0.264 ns/op, 0 B/op, 0 allocs/op**, zero network I/O, zero background goroutines).
- **Non-fatal initialization and clean flush:** Invalid OTel configuration logs a warning to `stderr` and continues serving locally with no-op metrics; clean shutdown (`SIGINT`/`SIGTERM`) flushes buffered metrics with a 5-second timeout.
- **Exported `mcpgw.*` instruments:**
  - `mcpgw.requests` (counter, attribute `tool`)
  - `mcpgw.errors` (counter, attribute `tool`)
  - `mcpgw.cache.hits` (counter)
  - `mcpgw.cache.misses` (counter)
  - `mcpgw.blobs.offloads` (counter)
  - `mcpgw.tokens.saved` (counter)
  - `mcpgw.upstream.calls` (counter)
  - `mcpgw.request.duration` (histogram, unit `s`, attribute `tool`)

See [internal/metrics/README.md](../internal/metrics/README.md) and [docs/designs/mujo-integration.md](./designs/mujo-integration.md) for the full instrument schema and unified `otelcol` configuration.

---

## Manifest and Policy Reference (`v1.0`)

Server names under `upstream_servers` must match `^[A-Za-z_][A-Za-z0-9_]*$` so they are valid JavaScript identifiers under `mcp.<server>`.

```yaml
version: "1.0"
gateway:
  name: mcpgw
  blobs_dir: ~/.mcp_gateway/blobs
  telemetry_path: ~/.mcp_gateway/telemetry.jsonl
  daemon_socket: ~/.mcp_gateway/daemon.sock
  default_rpc_timeout: 15s        # limit for each upstream call
  sandbox_timeout: 30s
  max_output_bytes: 16384
  max_blob_bytes: 10485760
  default_cache_ttl: 5m0s
  max_cache_entries: 1000
  max_blob_dir_bytes: 268435456   # 256 MiB (oldest-first pruning)
  max_telemetry_bytes: 52428800   # 50 MiB (rotates to .1)

upstream_servers:
  blender:                      # example stdio server (replace with your own MCP server)
    transport: stdio            # stdio | http (Streamable HTTP) | sse
    mode: live                  # live | mock
    command: uvx
    args: ["blender-mcp"]
    env:
      BLENDER_HOST: "${BLENDER_HOST}"
    inherit_env: ["DISPLAY"]    # extra gateway variables the process receives; ["*"] passes all
    idle_timeout: 5m0s          # idle reaper scans every 30s (stdio, http, sse)
    startup_timeout: 15s
    max_restarts: 3             # set 0 to disable crash restarts
    cache_ttl: 5m0s             # overrides default_cache_ttl; set 0s to disable cache
    policy: allow               # allow | deny | dry_run_only
    read_only_tools: ["get_scene_info"]
    mutating_tools: []          # highest-priority override forcing mutating classification
    deny_tools: ["execute_blender_code"]

  remote_api:                   # example Streamable HTTP server
    transport: http
    mode: live
    url: https://mcp.example.com/mcp
    headers:
      X-Workspace-ID: "${WORKSPACE_ID}"
    auth:                       # optional: type none | bearer | oauth2
      type: bearer              # bearer uses token / token_env (or legacy bearer_token_env)
      token: "${REMOTE_API_TOKEN}"
      # For oauth2 client credentials: client_id, client_secret, token_url, scopes
      # For a login in the browser: type: oauth2, grant: authorization_code (optional client_id, client_secret, redirect_url, scopes)

policy:
  read_only: false              # global read-only toggle (also --read-only)
  default_action: allow         # allow | deny | dry_run_only
  redact_patterns: []           # extra regex patterns replaced with [REDACTED]
```

- **Policy precedence:**
  1. `upstream_servers.<name>.deny_tools` always denies.
  2. Effective server policy (`upstream_servers.<name>.policy`, falling back to `policy.default_action`, then `allow`) — `deny` blocks all tools on that server.
  3. Read-only tools are allowed.
  4. Mutating tools are blocked unless `dry_run: true` when global `read_only` (`--read-only`, `daemon.ro.sock`, or `policy.read_only: true`) or `dry_run_only` applies.
- **Strict YAML key validation:** Unknown keys at the top level or under `gateway:`, `policy:`, `upstream_servers.<name>:`, and `auth:` fail manifest loading closed so typos cannot silently disable policy rules. Whitelisted v3.5 legacy keys (such as `virtual_tables`, `precompiled_views`, `dag_actions`, and `vfs_mount_dir`) remain ignored for backward compatibility.
- **Child environment (`inherit_env`):** A `stdio` server does not receive the gateway's full environment, so it cannot read credentials meant for other servers. It receives:
  1. A base list: `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `TMPDIR`, `TZ`, `USER`, `LANG`, `LC_*`, the proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, in upper or lower case), and the certificate variables (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NODE_USE_SYSTEM_CA`).
  2. The gateway variables named in `inherit_env`. `["*"]` passes all of them.
  3. The server's `env` block, which wins over the other two.

  Name every variable that selects an account or a restricted configuration, such as `AWS_PROFILE`, `AWS_CONFIG_FILE`, or `KUBECONFIG`. Without it, the server can fall back to a default with broader access. `${VAR}` references in `env` and `args` read the gateway's environment and need no `inherit_env` entry. `mcpgw init` copies `env_vars` from Codex servers into `inherit_env`.
- **Secret placeholders:** `env`, `headers`, `auth`, `url`, and `args` (including extra `command` items) support `${ENV_VAR}` (fails fast if unset) and `secret://opq/<key>`. Placeholders in `args` also see variables declared in the same server's `env` block. In `args` and `url`, write `$${NAME}` to pass a literal `${NAME}`, for example to a shell script that sets its own variable. A `secret://` reference must be the whole value, so `--token=secret://...` is not resolved. Under `auth`, only `token` and `client_secret` accept references. Values resolved in `args` and `url` are redacted from errors, upstream stderr, and logs. Resolved arguments are visible to local process listings, so prefer `env` when the server supports it. `secret://opq/<key>` runs `opq get <key>` with a 10 s timeout. According to its help text, opq 2.x requires an interactive terminal for that call. In that case, start the daemon with `opq exec -e VAR=<key> -- mcpgw serve --transport uds` and reference `${VAR}`. Runtime resolution also has an internal `exec:<cmd>` provider that is disabled by default and has no CLI/manifest opt-in flag. During `init`/`sync` live probing, unset `${ENV_VAR}` expands to `""` and `secret://opq/` is not resolved.

---

### Signing in to remote servers

Some remote servers accept only users who approve the access in a browser. Declare the server without credentials:

```yaml
upstream_servers:
  linear:
    transport: http
    url: https://mcp.linear.app/mcp
    auth:
      type: oauth2
      grant: authorization_code
```

Then sign in once. The login needs [opq](https://github.com/coreaiutils/opq) in `PATH`, both in your terminal and in the program that starts the gateway:

```bash
mcpgw auth login linear
```

- **What is stored:** the refresh token (or the access token, if the server issues no refresh token) and the client registration, in one opq entry whose name starts with `mcpgw_oauth_linear_`. The gateway writes to that entry again when the server replaces the refresh token. Nothing goes into the manifest.
- **What the gateway holds:** only access tokens, in memory. It keeps them between sessions until they expire, so only the first connection waits for a new token, which can take several seconds. A helper process started by `opq exec` uses the refresh token.
- **Finding servers that need a login:** `mcpgw init` and `mcpgw doctor --live` show the `auth` block to add when a server without credentials asks for one. `mcpgw doctor` lists the servers with no stored login.
- **When a login is needed:** the call fails with the command to run. The gateway never opens the browser, and a running daemon uses a new login on the next call.
- **Changing the URL:** the login belongs to the server name and URL. After changing either, sign in again.
- **Signing out:** `mcpgw auth logout linear` removes the opq entry. An open session keeps its access token until the token expires or the session is idle for `idle_timeout`; later sessions need a new login. To revoke the access on the server, use the account settings there.

#### Servers that require your own app

GitHub, Slack, and other servers without dynamic client registration need an app that you create there. Name it in the manifest:

```yaml
upstream_servers:
  github:
    transport: http
    url: https://api.githubcopilot.com/mcp/
    auth:
      type: oauth2
      grant: authorization_code
      client_id: Iv1.example
      redirect_url: http://127.0.0.1:3118/callback
      scopes: ["read:user", "repo"]
```

- **`client_id`:** the ID of the app. `mcpgw auth login` asks for the client secret on the terminal, without showing it, and stores it with the login. To sign in without that question, set `client_secret: "${VAR}"`; only the login reads it, not the gateway.
- **`redirect_url`:** the callback registered in the app, on `127.0.0.1`, `localhost`, or `[::1]`, with a fixed port. Without it, mcpgw uses `http://127.0.0.1:<free port>/callback`, which works only if the server accepts any port.
- **`scopes`:** the permissions to request. Without it, mcpgw requests every scope that the server suggests, which can include write access.

After changing any of these fields, sign in again.

Limits: the server must support the `http` transport. If it issues no refresh token, the login lasts as long as its access token, and `mcpgw auth login` prints that date when there is one.

## Tradeoffs and Non-Goals

- **Client-side approval opacity:** Clients see only `search_tools` and `execute` (annotated `destructiveHint: true`), so client UIs cannot prompt or auto-approve individual upstream tools without relying on `mcpgw`'s policy layer.
- **Discovery round-trip and JS generation:** Cold sessions spend one `search_tools` turn before `execute`, and weaker models can emit invalid JavaScript.
- **MCP protocol subset:** Proxies `tools/*` and `resources/*` only (no `prompts/*`, `sampling/*`, or `roots/*`).
- **Local single-user scope:** Designed as a single-user local gateway, not a multi-tenant networked proxy.

---

## Security, Trust Boundaries, and Known Limitations

- **Read-only classification and overrides:** Tool classification runs in five stages:
  1. Manifest `mutating_tools` (highest priority; forces mutating even over upstream `ReadOnlyHint` or `read_only_tools`).
  2. Manifest `read_only_tools`.
  3. Upstream MCP `ReadOnlyHint` (trusted implicitly) and `DestructiveHint`.
  4. Word-boundary name heuristics (`writePrefixes` and any mutating verb token reject read-only; `query_*` is not auto-classified as read-only; `status`, `doctor`, `info`, and `look` require an exact match or suffix such as `_status`, avoiding false positives like `query_db` or `status_reset`).
  5. Default mutating (also used for unadvertised tools). Unannotated read tools like `sql_select` still default to mutating unless listed in `read_only_tools`. Manifest `--watch` hot-reload re-classifies all indexed tools from their original annotations and updated overrides.
- **Secret placeholder scrubbing and redactor scope:** `mcpgw init` rewrites *all* non-empty literal `env` entries (including non-secret config like `LOG_LEVEL`) to `${KEY}`, so unset non-secret variables will fail at runtime unless exported. `mcpgw install` leaves `.bak` backups on disk containing original client configs. At runtime, the secret redactor (`[REDACTED]`) scrubs `console.*` logs, `search_tools` warnings, `telemetry.jsonl` error strings, forwarded upstream `stderr`, and client-facing MCP errors (`execute`, `search_tools`, and `resources/read`). Tool success return values are intentionally not redacted so scripts can inspect structured data; sensitive payloads offloaded to blobs are protected by `0600` file permissions inside `0700` directories.
- **Sandbox CPU and call-stack limits (no Go heap cap):** `goja` enforces wall-clock timeouts (`sandbox_timeout` / `timeout_ms` up to 300 s), a `256`-frame call-stack limit (`SetMaxCallStackSize(256)`), and fails fast on unresolved promises. Because the Go runtime does not enforce a per-goroutine OS heap cap, a runaway allocation inside one `execute` call can still OOM-kill the shared daemon for all connected clients.
- **Same-UID shared daemon trust boundary:** UDS socket permissions (`0600`) isolate other OS users, not other processes running under your UID. All clients connected to the shared daemon share one response cache, upstream credential pool, and blob store (`blobs.read` is not scoped per client). Per-session read-only isolation is enforced via the companion `daemon.ro.sock` (`0600`) socket: `mcpgw connect --read-only` dials `daemon.ro.sock` (auto-starting the daemon if needed) and blocks mutations for that session even when sharing a read-write daemon.
- **Filesystem permissions:** `blobs/`, `telemetry.jsonl`, manifests saved via `manifest.Save()`, `daemon.pid`, and UDS sockets are created with `0700` directories and `0600` files.
- **HTTP bind guard and authentication:** `mcpgw serve --transport http` defaults to loopback (`127.0.0.1:7337`) with no authentication unless `--bearer-token` / `MCPGW_BEARER_TOKEN` is set, and fails closed if `--listen` binds any non-loopback address without a bearer token. `GET /healthz` is unauthenticated and returns only `{"status":"ok"}`. Put TLS in front of any non-loopback HTTP deployment.
- **Per-server cache invalidation and staleness:** Mutating calls evict *all* cached entries for the mutated server, even when the call fails or times out. External writes performed outside `mcpgw` remain cached until `cache_ttl` expires (set `cache_ttl: 0s` on volatile servers). If a timed-out mutation takes effect only after a later read, that read also stays cached until `cache_ttl` expires.
- **Bounded resources, offline cooldown, and safe crash retries:** `ResponseCache` is capped at `max_cache_entries` (default `1000`, using bounded tail expiry sweeps and $O(1)$ CLOCK/Second-Chance LRU eviction at capacity), `blobs/` maintains a lazy in-memory oldest-first min-heap index pruning oldest blobs above `max_blob_dir_bytes` (default `256 MiB`), `telemetry.jsonl` writes via an async single-writer channel and rotates to `telemetry.jsonl.1` at `max_telemetry_bytes` (default `50 MiB`) with $O(1)$ incremental all-time `Summary()` reads and non-blocking windowed scans, and the upstream pool stores RPC history in a bounded `1000`-entry ring buffer (`daemon.log` itself is not rotated automatically). Upstream session crashes honor explicit `max_restarts: 0` (default `3`) and only auto-retry read-only calls; non-idempotent mutating calls evict the crashed session without replaying. Unreachable servers in unfiltered `search_tools` enter a `30s` negative-cache cooldown (bypassed by an explicit `server` filter, direct call, or `--watch` reload).

---

## Global Invariants

- **O(1) Protocol Surface & Stdout Purity:** Client-facing MCP servers expose strictly two tools (`search_tools`, `execute`; ~382 tokens via shared `mcp.SchemaCache`, lock-free `tools/list` cache, and single-marshal tool handlers) regardless of upstream count. `slog` writes exclusively to `stderr` (initialized before CLI flag parsing), keeping `stdout` byte-pure for JSON-RPC 2.0 frames in `stdio` and `connect` modes.
- **Zero Eager Live Spawns:** Gateway initialization never spawns live upstream sessions (nor eager VM reservoir refill goroutines); upstream `stdio`/`http`/`sse` connections and tool discovery are deferred to first use via cancellation-isolated `singleflight`, with a 30s negative-cache cooldown isolating unreachable servers as warnings.
- **Strict Policy & Classification Precedence:** Tool read-only classification obeys `mutating_tools` > `read_only_tools` > MCP `ReadOnlyHint` > `DestructiveHint` > name-token heuristics > default mutating (consistently normalizing both `server__` and `server.` prefixes). Authorization obeys `deny_tools` > effective server/default policy > read-only pass > global/per-session read-only (`ForceReadOnly` / `daemon.ro.sock`) & `dry_run_only` enforcement, with CLI `--read-only` tracked separately from manifest `policy.read_only` across hot reloads.
- **No Unintended Secret Leakage or Mutation Replay:** Manifests never expand or persist raw secrets (`${ENV_VAR}` and `secret://opq/<key>` resolve only at runtime; `exec:` is disabled by default). All client-facing errors, `console.*` logs, `search_tools` warnings, telemetry errors, and forwarded upstream `stderr` pass through `policy.Redactor` (using a sound zero-false-negative prefilter and outermost `policy.RedactedError` fast-path skipping). Crashed upstream sessions auto-retry only read-only calls; mutating calls evict the dead session without replaying.
- **Sandboxed Execution & Context Firewall Integrity:** Every `execute` call runs in a fresh single-use `goja` VM (acquired from a lazily-activated bare virgin VM reservoir and discarded after one call for 100% prototype/global isolation, with a 256-frame call-stack cap, pooled wall-clock timeout cap of 300s via `vm.Interrupt`, selective lazy globals, and pure-Go race-free `mcp.parallel` capped at 16). Binary/embedded payloads and oversized JSON outputs spill to `0700`/`0600` SHA-256 blobs confined by `policy.SafeJoin` / `policy.SafeJoinCanonicalStat` (rejecting traversal and live/dangling symlinks) and verified by OOM-safe bounded SHA-256 reads.
- **Per-Server Cache Coherency & Bounded State:** `ResponseCache` coalesces concurrent read misses via cancellation-isolated `singleflight`, serves defensive deep copies (`EnsureLoaded`) or immutable shared references wrapped in Copy-on-Write `goja` views (`EnsureLoadedShared` / `PeekShared`), uses generation counters to reject stale writes across invalidations, and surgically invalidates only the mutated server after every attempted mutation. In-memory caches ($O(1)$ CLOCK/Second-Chance LRU), RPC history (1000 entries), blob storage (256 MiB oldest-first min-heap pruning), and telemetry logs (50 MiB `.1` rotation, 100k-event `:memory:` ring buffer) are all bounded.
- **Fail-Closed Network & Daemon Exclusivity:** Non-loopback HTTP binds fail closed without a bearer token (`ErrInsecureHTTPBind`, precomputed constant-time auth on `/mcp` and `/metrics`). Shared UDS daemons enforce single-instance exclusivity via `flock` (`daemon.lock`), serialize auto-start via cancellable progressive-backoff `daemon.spawn.lock`, and isolate read-only clients on the companion `daemon.ro.sock` socket.
- **Zero-Overhead Optional OpenTelemetry Metrics:** `internal/metrics` installs a no-op `MeterProvider` when both `OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` are unset, keeping `RecordRequest` at `0.264 ns/op` and `0 allocs/op` behind an inlineable `atomic.Bool`; OTel initialization errors log a non-fatal warning to `stderr` and never block local MCP serving.

---

## Global Side Effects

- **Local Filesystem (`~/.mcp_gateway/` & Client Configs):** Creates `0700` directories and `0600` files for manifests (`manifest.Save`), content-addressed blobs (`blobs/`, with lazy directory scanning and oldest-first eviction), async batched rotated telemetry (`telemetry.jsonl` / `.1`), and daemon runtime files (`daemon.sock`, `daemon.ro.sock`, `daemon.pid`, `daemon.lock`, `daemon.spawn.lock`, `daemon.log`). `mcpgw install` creates timestamped `.bak` backups and atomically rewrites `~/.claude.json`, `~/.codex/config.toml`, and `~/.cursor/mcp.json`.
- **Process & Subprocess Management:** Spawns lazy upstream `stdio` child processes (forwarding redacted `stderr` to `slog`), optional detached background daemon processes (`Setsid: true` via `connect`), external `opq get <key>` secret lookups (10s timeout), helpers that renew OAuth tokens (`opq list`, `opq exec`, `opq set`), and temporary sandbox/mock instances during `doctor --self-test` and `bench`.
- **Network & IPC Listeners / Outbound Calls:** Binds local UDS sockets and optional TCP HTTP listeners (`/mcp`, `/metrics`, `/healthz`); initiates outbound HTTP/SSE MCP RPCs and OAuth2 token requests to configured remote upstreams; opens a temporary loopback port and the browser during `mcpgw auth login`; when `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` is set, exports `mcpgw.*` metrics over OTLP/HTTP to the configured OpenTelemetry Collector.
- **Background Goroutines, Timers & File Watchers:** Runs an idle-session reaper and bounded catalog fan-out workers in `upstream.Pool`, an async single-writer flush goroutine in file-backed `telemetry.Store`, an optional periodic OTLP/HTTP metric reader goroutine in `internal/metrics` (flushed with a 5s timeout on `mcpgw serve` shutdown), a lazily-activated virgin VM reservoir refill goroutine, pooled timeout timers, and multi-miss `errgroup` workers in `sandbox.Gateway`, and a debounced `fsnotify` watcher when `--watch` is enabled.

---

## Historical Live 5-Server Benchmark and Methodology

`mcpgw` exposes a strictly `O(1)` 2-tool surface of **1,525 B (~382 tokens)** in `mcpgw bench`'s `tools/list` payload and `EstimateTokenFootprint()` (`mcpgw doctor --self-test` measures **1,583 B / ~396 tokens** including serialized `tools/list` fields, at `bytes / 4`). See [docs/designs/performance-roofline-proof.md](./designs/performance-roofline-proof.md) for the reproducible 53-benchmark suite (`mise run bench`), 10-run Mann-Whitney U before/after statistics, `mcpgw bench` comparison, and `pprof` roofline cycle-budget proof across all 9 runtime packages.

The historical live 5-server (81-tool) reference table below was collected locally against 3D modeling, video editing, CLI utility, and speech-to-text MCP servers prior to the tool-description compaction (when `tools/list` was 466 tokens):

| Metric | Provenance | Classic MCP | `mcpgw` Code-Mode | Comparison |
| :--- | :--- | :--- | :--- | :--- |
| Schema footprint (81 tools) | `[MEASURED - LIVE]` | 22,566 tok/turn | 466 tok/turn (2 tools) | 97.93% reduction (397,800 tok saved over 18 turns) |
| Projected 500-tool footprint | `[MODELED]` | 145,548 tok/turn | 466 tok/turn (`O(1)`) | 99.68% reduction (linear scaling from measured avg) |
| Cold gateway startup (5 live servers) | `[MEASURED - LIVE]` | 884.9 ms seq / 443.0 ms par | 0.33 ms (zero-spawn) | Defers upstream spawn (`42–772 ms`) to first call |
| Warm live RPC / cache hit | `[MEASURED - LIVE]` | 42–772 ms cold | 6.59 ms warm / 0.74 ms hit | Up to 322× faster (cold live call vs warm cache hit) |
| In-sandbox JS filtering (live tool) | `[MEASURED - LIVE]` | 142,456 B raw payload | 21 B JS-filtered summary | 99.99% reduction (JS filtering, not blob offload) |
| In-sandbox JS filtering (500-row logs) | `[MEASURED - MOCK]` | 153,483 B raw payload | 83 B JS-filtered (0.78 ms) | 99.95% reduction (synthetic mock payload) |
| Parallel wave (3 × 25 ms delay) | `[MEASURED - MOCK]` | 77.88 ms sequential | 25.86 ms (`mcp.parallel`) | 3.01× speedup (synthetic mock delay) |
| 18-operation end-to-end (E2E) session | `[MODELED]` | 49.21 s (18 turns) | 7.28 s (4 Code-Mode turns) | 85.21% faster (6.76×; 33.5% at equal 18 turns) |

Methodology notes:

- Cold startup (`0.33 ms`) measures gateway initialization with zero upstreams spawned; individual upstream startup latency is deferred to the first tool call on that server.
- Both filtering rows measure agent-written JavaScript filtering inside `execute` rather than automatic `max_output_bytes` blob offloading.
- The modeled E2E session combines measured local startup, token counts, and execution timings with fixed model parameters: `25,000 tok/s` prefill throughput, `1.8 s/turn` base inference latency, 18 Classic turns vs 4 Code-Mode turns.

Run your own benchmark locally (add `--skip-live` for a hermetic mock-only run):

```bash
mcpgw bench --manifest ~/.mcp_gateway/gateway_manifest.yaml --json ~/.mcp_gateway/bench_results.json
```

---

## System Verification and Platform Details

- **Platform requirements:** Go 1.27+ (per [go.mod](../go.mod)) to build from source; POSIX OS (Linux or macOS) for UDS sockets, POSIX `flock` lockfiles, and detached background daemon sessions (`Setsid`).
- **Installer options (`install.sh`):** [install.sh](../install.sh) supports `--dir=<path>` (`MCPGW_INSTALL_DIR`, default `~/.local/bin`), `--version=<vX.Y.Z|latest>` (`MCPGW_VERSION`), `--with-skill` (`MCPGW_SKILL_DIR`, default `~/.agents/skills/mcpgw`), and `GITHUB_TOKEN` for private or rate-limited downloads.
- **Static build flags:** `mise run build` and `mise run install` both build static stripped binaries with `CGO_ENABLED=0`, `-trimpath`, and `-ldflags="-s -w"` (`mise run install` writes into `GOBIN` / `GOPATH/bin`).
- **Verification commands:**
  - Full unit tests: `mise run test` (or `CGO_ENABLED=0 go test -count=1 ./...`)
  - Race-detector test suite: `mise run test-race` (auto-detects `gcc` or falls back to `CC="zig cc" CGO_ENABLED=1 go test -race -count=1 ./...`)
  - Microbenchmark suite: `mise run bench` (or `CGO_ENABLED=0 go test -run=^$ -bench=. -benchmem ./...`)
  - Static analysis: `mise run vet` / `mise run lint` (or `go vet ./...`)
  - Static binary build: `mise run build`
  - Clean build artifacts: `mise run clean`
  - End-to-end mock self-test: `./bin/mcpgw doctor --manifest mock --self-test`

### Related Documentation

- Root overview and quick start: [README.md](../README.md)
- CLI entrypoint architecture: [cmd/README.md](../cmd/README.md)
- Internal package blueprints: [internal/README.md](../internal/README.md)
- Design specifications sitemap: [docs/designs/SITEMAP.md](./designs/SITEMAP.md)
- Architecture diagrams: [docs/diagrams/](./diagrams/)
- Portable agent skill: [skills/mcpgw/SKILL.md](../skills/mcpgw/SKILL.md)
