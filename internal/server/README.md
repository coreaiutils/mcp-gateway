# internal/server

## Overview
MCP 2025-06-18 server binding layer that exposes a shared `*sandbox.Gateway` over strictly 2 $O(1)$ Code-Mode tools (`search_tools` and `execute`) alongside `resources/list`, `resources/read`, and the `blob://{+path}` resource template. Multiple `*mcp.Server` sessions (stdio, UDS read-write, UDS read-only, Streamable HTTP) share one underlying gateway instance, a shared `mcp.SchemaCache`, and a pre-marshaled lock-free `tools/list` response cache; the package also provides the 5-step hermetic end-to-end JSON-RPC 2.0 self-test runner.

## Interface
- `[mcp.go:ServerName]` — Default MCP implementation name (`"mcpgw"`).
- `[mcp.go:ServerVersion]` — Version advertised during MCP `initialize` and by `--version`: the `-ldflags -X` value when set (releases), otherwise the module version recorded by the Go toolchain, or `devel`.
- `[mcp.go:ToolSearchTools]` — MCP tool name constant (`"search_tools"`).
- `[mcp.go:ToolExecute]` — MCP tool name constant (`"execute"`).
- `[mcp.go:Option]` — Functional option type configuring `GatewayServer`.
- `[mcp.go:WithLogger]` — Sets the structured `*slog.Logger` for server diagnostics.
- `[mcp.go:WithServerInfo]` — Overrides the advertised MCP server name and version.
- `[mcp.go:ServerOptions]` — Per-session server configuration (`ForceReadOnly`).
- `[mcp.go:GatewayServer]` — Coordinator binding one shared `*sandbox.Gateway` to one or more active `*mcp.Server` sessions.
- `[mcp.go:New]` — Constructs a `*GatewayServer` over `*sandbox.Gateway` with a shared `mcp.SchemaCache` (defaulting server name to `manifest.Gateway.Name` when set).
- `[mcp.go:GatewayServer.Gateway]` — Returns the underlying `*sandbox.Gateway`.
- `[mcp.go:GatewayServer.NewMCPServer]` — Creates a new `*mcp.Server` session with default `ServerOptions` and a deregistration cleanup callback.
- `[mcp.go:GatewayServer.NewMCPServerWithOptions]` — Creates a new `*mcp.Server` session with custom `ServerOptions` (e.g., `ForceReadOnly`) and a deregistration cleanup callback.
- `[mcp.go:GatewayServer.ServeStdio]` — Serves MCP JSON-RPC 2.0 over `os.Stdin`/`os.Stdout`.
- `[mcp.go:GatewayServer.ServeTransport]` — Runs a dedicated `*mcp.Server` session over an `mcp.Transport`.
- `[mcp.go:GatewayServer.ServeTransportWithOptions]` — Runs a dedicated `*mcp.Server` session with per-session `ServerOptions` over an `mcp.Transport`.
- `[mcp.go:GatewayServer.Refresh]` — Invalidates the cached `tools/list` snapshot, re-registers tools, and forces resource re-synchronization across all active `*mcp.Server` sessions after manifest hot-reload.
- `[mcp.go:SelfTestStep]` — Per-step result record for `RunSelfTest`.
- `[mcp.go:SelfTestReport]` — Aggregate report for the 5-step Code-Mode MCP self-test.
- `[mcp.go:RunSelfTest]` — Executes the 5-step JSON-RPC 2.0 end-to-end verification over in-memory transports.

## Invariants
- `[log.go:sdkLogHandler]` — Demotes the MCP SDK's `INFO` records to `DEBUG`, because it writes several for every client session. It also demotes the warnings and errors that only say that a session ended (`isRoutineClose`); all others keep their level.
- `[mcp.go:New]`, `[mcp.go:GatewayServer.NewMCPServerWithOptions]` & `[mcp.go:cloneToolsListWithRawSchemas]` — Attaches a shared `mcp.SchemaCache` across per-connection `*mcp.Server` instances so reflected `search_tools`/`execute` schemas resolve once; receiving middleware serves unpaginated `tools/list` from a lock-free `toolsListCache` (`atomic.Pointer[mcp.ListToolsResult]`) with pre-marshaled `json.RawMessage` schemas, copying the result struct per call because the SDK annotates it in place (cleared in `[mcp.go:GatewayServer.Refresh]`).
- `[mcp.go:GatewayServer.registerTools]`, `[mcp.go:GatewayServer.handleSearchTools]` & `[mcp.go:GatewayServer.handleExecute]` — Exposes strictly 2 $O(1)$ tools (`search_tools` with `ReadOnlyHint: true, IdempotentHint: true` and `execute` with `ReadOnlyHint: false, DestructiveHint: true`, ~382 tokens) using `any` as the Go SDK output type so `tools/list` omits verbose `outputSchema`; handlers return `(nil, res, nil)` so `go-sdk` marshals once (via `ExecuteResult.MarshalJSON` for `execute`) into both `StructuredContent` and `TextContent`.
- `[mcp.go:GatewayServer.NewMCPServerWithOptions]` — `ServerOptions.ForceReadOnly` enforces read-only execution on every `execute` call for that session without affecting sibling sessions sharing the same gateway; callers must invoke the returned `cleanup` callback to prevent session leaks in `GatewayServer.servers`.
- `[mcp.go:GatewayServer.NewMCPServerWithOptions]` & `[mcp.go:GatewayServer.syncManagedResources]` — Receiving middleware checks `ms.syncedVersion.Load() == gateway.ResourceVersion()+1` lock-free in $O(1)$ before `resources/list`, acquiring `managedServer.mu` to remove stale URIs and add newly discovered URIs in sorted order only when the catalog version advances (or when `Refresh` resets `syncedVersion` to `0`).
- `[mcp.go:WithLogger]` — Diagnostic loggers must write to stderr (never stdout) so stdio MCP JSON-RPC frames remain unpolluted; defaults to `io.Discard`.
- `[mcp.go:GatewayServer.redactError]` & `[mcp.go:GatewayServer.redactString]` — Tool/resource errors and resource-sync warning logs are passed through `gateway.RedactString` before emission, skipping redundant re-redaction only when the outermost error directly implements `IsRedacted() bool` returning `true`.
- `[mcp.go:GatewayServer.handleReadResource]` & `[mcp.go:isTextContent]` — Empty URIs, `upstream.ErrUnknownResource`, and `blobs.ErrNotFound` map to `mcp.ResourceNotFoundError`; `isTextContent` strips `; ...` MIME parameters before prefix/suffix matching (`text/*`, `application/json`, `+json`, `+xml`, binary types) to skip `utf8.Valid` scans on typed payloads.
- `[mcp.go:RunSelfTest]` — Asserts `initialize`, strictly 2 tools (`execute`, `search_tools`), `search_tools` BM25 hits, cold-to-warm `ResponseCache` hit verification (3 cold RPCs -> 0 warm RPCs, 3 cache hits), and surgical per-server mutation invalidation preserving sibling server cache and offloaded blobs.

## Side Effects
- `[mcp.go:GatewayServer.NewMCPServerWithOptions]` & `[mcp.go:GatewayServer.Refresh]` — Acquires `GatewayServer.mu` and per-session `managedServer.mu`, updates atomic `toolsListCache` and `syncedVersion`, registers/deregisters sessions, and mutates MCP tool/resource catalogs.
- `[mcp.go:GatewayServer.ServeStdio]` — Reads from `os.Stdin` and writes JSON-RPC 2.0 frames to `os.Stdout`.
- `[mcp.go:GatewayServer.handleSearchTools]`, `[mcp.go:GatewayServer.handleExecute]`, `[mcp.go:GatewayServer.handleReadResource]` — Delegates to `*sandbox.Gateway`, which may execute upstream RPCs, mutate caches/blobs, and append telemetry.
- `[mcp.go:RunSelfTest]` — Creates and removes a temporary directory (`mcpgw-selftest-*`) for isolated blobs/socket paths, seeds a blob on disk, and spawns a goroutine serving an in-memory MCP transport.

## Verification
- Run: `go test -count=1 ./internal/server`
- Run: `go test -race -count=1 ./...`
