# internal/upstream

## Overview
Persistent multiplexed upstream MCP client pool, transport session manager, and deterministic in-memory mock backend. `Pool` lazily spawns and reuses live upstream MCP sessions (stdio subprocess, Streamable HTTP, SSE, or custom in-memory transports) with precomputed per-server config entries, cancellation-isolated singleflight connection deduplication, bounded crash reconnection, bounded concurrent catalog fan-out, idle-timeout reaping, and lock-free secret redaction. `MockBackend` supplies deterministic SRE fixtures and test hooks for hermetic testing and self-tests.

## Interface
- `[pool.go:ErrUnknownServer]` — Returned when an operation targets a server name not present in pool configuration.
- `[pool.go:ErrPoolClosed]` — Returned when an operation is attempted on a closed `Pool`.
- `[pool.go:TransportFactory]` — Hook type supplying a custom `mcp.Transport` for a server.
- `[pool.go:PoolOption]` — Functional option type configuring `Pool`.
- `[pool.go:WithSecretResolver]`, `[pool.go:WithLogger]`, `[pool.go:WithMockBackend]`, `[pool.go:WithRPCTimeout]`, `[pool.go:WithTransportFactory]`, `[pool.go:WithOnResourceUpdated]`, `[pool.go:WithOnToolListChanged]`, `[pool.go:WithReaperInterval]`, `[pool.go:WithRedactor]` — Pool constructor options.
- `[pool.go:Pool]` — Persistent upstream MCP session pool with lazy singleflight dial, crash retry, bounded RPC ring buffer, and idle reaper.
- `[pool.go:NewPool]` — Constructs a `*Pool`, precomputes per-server config entries, and starts its background idle-reaper goroutine without spawning any upstreams eagerly.
- `[pool.go:ServersFromManifest]` — Converts `manifest.Manifest.UpstreamServers` into a cloned value map for `NewPool`/`UpdateServers`.
- `[pool.go:Pool.Mock]` — Returns the pool's `*MockBackend`.
- `[pool.go:Pool.RPCCount]` — Returns total recorded upstream RPC count.
- `[pool.go:Pool.SetRedactor]` — Atomically updates the `StringRedactor` (`atomic.Pointer`) used for upstream stderr forwarding and logs.
- `[pool.go:Pool.RPCHistory]` — Returns a chronological snapshot copy of up to 1000 recent RPC entries.
- `[pool.go:Pool.ActiveSessions]` — Returns sorted names of currently alive live sessions.
- `[pool.go:Pool.CallTool]` — Invokes an upstream tool with retry enabled on session crash.
- `[pool.go:Pool.CallToolWithRetry]` — Invokes an upstream tool with explicit `retryable` control (disabling retries for non-idempotent mutations).
- `[pool.go:Pool.IsMockServer]` — Reports whether a configured server runs in `"mock"` mode.
- `[pool.go:Pool.ListTools]`, `[pool.go:Pool.ListResources]`, `[pool.go:Pool.ReadResource]` — Single-server catalog/resource RPCs.
- `[pool.go:Pool.ListAllTools]`, `[pool.go:Pool.ListAllResources]` — Multi-server catalog aggregators with bounded concurrent fan-out (cap 8) and deterministic sorted output that skip failing/unsupported live servers.
- `[pool.go:Pool.Ping]` — Measures upstream liveness and round-trip latency.
- `[pool.go:Pool.UpdateServers]` — Atomically swaps precomputed server configs on hot-reload, closing removed/reconfigured sessions while keeping unchanged sessions warm.
- `[pool.go:Pool.Close]` — Idempotently cancels in-flight dials, stops the idle reaper, and closes all active sessions concurrently.
- `[session.go:SecretResolver]` — Interface for resolving `${ENV_VAR}` and `secret://` placeholders in env maps, arguments, URLs, and HTTP headers.
- `[session.go:StringRedactor]` — Interface for scrubbing secrets from forwarded upstream stderr lines and logs.
- `[session.go:SessionCallbacks]` — Notification callbacks (`OnToolListChanged`, `OnResourceUpdated`, `OnResourceListChanged`).
- `[session.go:Session]` — Wrapper around a persistent `*mcp.ClientSession` with liveness monitoring, idle tracking, and stderr isolation.
- `[session.go:DialSession]` — Establishes a persistent MCP session over stdio, Streamable HTTP, SSE, or custom transport.
- `[session.go:Session.CallTool]`, `[session.go:Session.ListTools]`, `[session.go:Session.ListResources]`, `[session.go:Session.ReadResource]`, `[session.go:Session.Ping]` — Session-level MCP RPC methods (with cursor pagination for list operations).
- `[session.go:Session.Alive]`, `[session.go:Session.Touch]`, `[session.go:Session.LastUsed]`, `[session.go:Session.WaitErr]`, `[session.go:Session.Close]` — Session lifecycle and health methods.
- `[mock.go:ErrUnknownTool]`, `[mock.go:ErrUnknownResource]` — Sentinel errors returned by `MockBackend`.
- `[mock.go:ResourceMeta]` — Aggregated upstream resource metadata descriptor.
- `[mock.go:MockToolHandler]` — Custom test handler signature for `MockBackend`.
- `[mock.go:MockBackend]` — Thread-safe deterministic in-memory upstream fixture backend.
- `[mock.go:NewMockBackend]` — Constructs a `*MockBackend` with precomputed SHA-256 fixtures (`github`, `linear`, `prometheus`, `slack`, `sre_kb`).
- `[mock.go:MockBackend.TamperResource]`, `[mock.go:MockBackend.ResetTamper]`, `[mock.go:MockBackend.SetToolDelay]`, `[mock.go:MockBackend.SetToolError]`, `[mock.go:MockBackend.SetResourceError]`, `[mock.go:MockBackend.RegisterToolHandler]` — Fault/tamper/latency/handler injection hooks.
- `[mock.go:MockBackend.CallTool]`, `[mock.go:MockBackend.ListTools]`, `[mock.go:MockBackend.ListResources]`, `[mock.go:MockBackend.ResourceMetas]`, `[mock.go:MockBackend.ReadResource]` — Deterministic mock MCP operations.

## Invariants
- `[pool.go:NewPool]`, `[pool.go:Pool.serverEntryAndSession]` & `[pool.go:Pool.getOrConnect]` — Upstream processes/connections are never dialed eagerly at startup; per-server `serverEntry` metadata (`isMock`, `idleTimeout`, `startupTimeout`, `maxRestarts`, `prefix`) is precomputed on `NewPool`/`UpdateServers` and fetched alongside any live session under a single `mu.RLock`; `getOrConnect` deduplicates concurrent dials via `sfGroup.DoChan` + `select` using `context.WithoutCancel(ctx)` bounded by `startupTimeout` and `poolCtx` (`Pool.Close()`) so one canceled caller never poisons coalesced waiters.
- `[pool.go:Pool.CallToolWithRetry]` & `[pool.go:Pool.withSessionRetry]` — Warm live RPC paths coalesce `Alive()` and `Touch()` checks via internal session methods (`[session.go:Session.callTool]`, `[session.go:Session.listTools]`, `[session.go:Session.listResources]`, `[session.go:Session.readResource]`, `[session.go:Session.ping]`) and shared `emptyArgsMap`; when `retryable` is `false` (mutating tools), a dead session is evicted without retrying so mutations cannot double-execute; when `retryable` is `true`, reconnection occurs only when the session itself died (never on normal MCP application errors) up to `maxRestarts` with exponential backoff (25ms capped at 1s).
- `[pool.go:Pool.CallToolWithRetry]` & `[pool.go:stripServerPrefix]` — Strips legacy `<server>__` namespace prefixes using the precomputed `entry.prefix` before invoking live upstream tools.
- `[pool.go:Pool.ListAllTools]` & `[pool.go:Pool.ListAllResources]` — Fan out concurrently across multiple live servers capped at `maxListConcurrency` (8) while returning deterministic sorted output and gracefully skipping failing or unsupported live servers.
- `[pool.go:Pool.recordRPC]` — Bounds in-memory RPC history to `maxRPCHistory` (1000) in a circular buffer so long-lived daemons do not leak memory.
- `[pool.go:Pool.UpdateServers]` — Compares connection configs via `[pool.go:sameConnectionConfig]` so unchanged live sessions stay warm across manifest hot-reloads.
- `[pool.go:Pool.ActiveSessions]` & `[pool.go:Pool.reapIdleSessions]` — Sorts session names outside `RLock` and performs idle-reaper logging and `Session.Close()` outside `Lock`.
- `[pool.go:Pool.SetRedactor]` & `[pool.go:poolRedactor]` — Stores the active `StringRedactor` in an `atomic.Pointer` so per-stderr-line forwarding performs zero mutex acquisitions.
- `[pool.go:Pool.Close]` & `[session.go:Session.Close]` — Idempotent via `sync.Once`; closed pools cancel `poolCtx` and reject further operations with `ErrPoolClosed`.
- `[session.go:buildStdioTransport]` — Pipes child stderr exclusively through an `io.Pipe` into `slog` (redacting lines via `StringRedactor` when configured) so gateway stdout stays byte-pure JSON-RPC.
- `[session.go:buildHTTPClient]` — Only wraps `http.RoundTripper` in `headerAuthRoundTripper` when custom headers or bearer auth are non-empty, pre-formatting `"Bearer "+token` once at client build time.
- `[session.go:Session.Ping]` — Falls back to a `tools/list` round-trip when an upstream returns `jsonrpc.CodeMethodNotFound` for `ping`.
- `[session.go:defaultEnvResolver.ResolveString]` — Fast-paths strings without `"${"`, expands `${ENV_VAR}` from process environment, and rejects `secret://` URIs unless a policy-backed `SecretResolver` is configured.
- `[mock.go:MockBackend]` — Race-safe via `sync.RWMutex`; returns deterministic payloads and `ReadOnlyHint` annotations matching live mode.

## Side Effects
- `[pool.go:NewPool]` & `[pool.go:Pool.idleReaperLoop]` — Spawns a background goroutine on a ticker (`reaperInterval`, default 30s) that closes and removes dead or idle sessions exceeding `IdleTimeout` (`[pool.go:Pool.reapIdleSessions]`).
- `[pool.go:Pool.ListAllTools]` & `[pool.go:Pool.ListAllResources]` — Spawns bounded concurrent goroutines (up to `maxListConcurrency` = 8) when querying multiple live servers.
- `[session.go:DialSession]` & `[session.go:buildStdioTransport]` — Spawns external OS subprocesses via `mcp.CommandTransport`, passes the child only `policy.ChildEnv` plus its `env` block, creates a stderr pipe + scanner goroutine, and spawns a `cs.Wait()` crash-monitor goroutine.
- `[session.go:buildHTTPClient]` — Opens outbound HTTP/SSE connections and, for `oauth2` auth, performs client-credentials token requests via `golang.org/x/oauth2/clientcredentials`. With `grant: authorization_code`, `[session.go:DialSession]` uses `oauth.Handler` instead.
- `[pool.go:Pool.CallToolWithRetry]`, `[pool.go:Pool.ListTools]`, `[pool.go:Pool.ListResources]`, `[pool.go:Pool.ReadResource]`, `[pool.go:Pool.Ping]` — Executes network/IPC RPCs, mutates `rpcCount` and `rpcHistory`, and updates session `lastUsed` timestamps.

## Verification
- Run: `go test -count=1 ./internal/upstream`
- Run: `go test -race -count=1 ./...`
