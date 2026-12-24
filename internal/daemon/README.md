# internal/daemon

## Overview
Shared local daemon host and stdio-to-UDS client shim for `mcpgw`. The daemon multiplexes one `*server.GatewayServer` across concurrent Unix domain socket clients (on both a primary read-write socket and a companion read-only `.ro.sock`) and/or a Streamable HTTP listener exposing `/mcp`, `/healthz`, and `/metrics`. The shim (`ConnectStdio`) transparently bridges newline-delimited JSON-RPC 2.0 over stdio to the UDS daemon and reconnects when it restarts, optionally auto-starting it in the background with cancellable flock coordination and progressive backoff.

## Interface
- `[daemon.go:DefaultSocketPath]` — Default Unix domain socket path (`"~/.mcp_gateway/daemon.sock"`).
- `[daemon.go:DefaultHTTPListen]` — Default localhost HTTP bind address (`"127.0.0.1:7337"`).
- `[daemon.go:DefaultLogPath]` — Default stderr log file path for auto-started daemons (`"~/.mcp_gateway/daemon.log"`).
- `[daemon.go:DefaultShutdownGrace]` — Default graceful shutdown drain timeout (`5 * time.Second`).
- `[daemon.go:ErrAlreadyRunning]` — Returned when another daemon already holds the exclusive lockfile.
- `[daemon.go:ErrInsecureHTTPBind]` — Returned when `Config.HTTPListen` targets a non-loopback address without `Config.BearerToken`.
- `[daemon.go:ReadOnlySocketPath]` — Derives the companion read-only socket path (`*.ro.sock`) for a given primary socket path.
- `[daemon.go:ExpandPath]` — Expands a leading `~` or `~/` to the current user's home directory.
- `[daemon.go:Config]` — Configuration struct for UDS/HTTP listeners, lock/PID paths, bearer auth, logger, and shutdown grace period.
- `[daemon.go:HealthResponse]` — JSON response payload for `GET /healthz`.
- `[daemon.go:MetricsResponse]` — JSON response payload for `GET /metrics` aggregating uptime, client counts, cache/index/blob/upstream stats, and telemetry.
- `[daemon.go:Daemon]` — Shared daemon hosting UDS and/or Streamable HTTP MCP listeners.
- `[daemon.go:New]` — Validates `Config`, precomputes the bearer auth header bytes, and constructs a `*Daemon` around `*server.GatewayServer`.
- `[daemon.go:Daemon.Start]` — Binds configured UDS and/or HTTP listeners and starts accept/serve loops.
- `[daemon.go:Daemon.Run]` — Starts the daemon, blocks until `ctx` cancellation, and performs graceful `Shutdown`.
- `[daemon.go:Daemon.Shutdown]` — Idempotently drains active connections, closes listeners, removes socket/PID files, and releases the lockfile.
- `[daemon.go:Daemon.SocketPath]` — Returns the expanded primary UDS path.
- `[daemon.go:Daemon.ReadOnlySocketPath]` — Returns the expanded companion read-only UDS path.
- `[daemon.go:Daemon.HTTPAddr]` — Returns the bound TCP HTTP listener address.
- `[daemon.go:Daemon.ActiveClients]` — Returns the current count of connected UDS MCP clients.
- `[control.go:Inspect]`, `[control.go:Status]` & `[control.go:ErrNotRunning]` — Reports the PID, version, and files of the daemon behind a socket.
- `[control.go:Stop]` — Sends `SIGTERM` to that daemon and waits until it releases its lock.
- `[shim.go:DefaultStartTimeout]` — Default timeout waiting for an auto-started daemon socket (`10 * time.Second`).
- `[shim.go:DefaultDialTimeout]` — Default per-attempt UDS dial timeout (`2 * time.Second`).
- `[shim.go:ConnectOptions]` — Configuration for the stdio-to-UDS shim (socket, manifest, log, auto-start, read-only, extra args, logger).
- `[shim.go:ConnectStdio]` — Bridges `stdin`/`stdout` to the shared local UDS daemon, auto-starting it when configured and reconnecting if it stops.

## Invariants
- `[daemon.go:New]` — Requires a non-nil `*server.GatewayServer` and at least one of `SocketPath` or `HTTPListen`; precomputes `expectedAuthHeader []byte` once at construction.
- `[daemon.go:New]` & `[daemon.go:Daemon.startHTTP]` — Refuses with `ErrInsecureHTTPBind` to bind HTTP to any non-loopback host (`127.0.0.1`, `localhost`, `::1`) unless `BearerToken` is non-empty; `[daemon.go:Daemon.withBearerAuth]` validates `Authorization: Bearer <token>` using `subtle.ConstantTimeCompare` against the precomputed `expectedAuthHeader` (returning static `unauthorizedBody` on failure) on `/mcp` and `/metrics`, while `[daemon.go:Daemon.handleHealthz]` serves static `healthOKBody` unauthenticated.
- `[daemon.go:Daemon.Start]` & `[daemon.go:Daemon.startUDS]` — `Start` may only be called once and rolls back via `Shutdown` on partial startup failure; UDS startup enforces single-instance exclusivity with non-blocking `syscall.Flock(LOCK_EX|LOCK_NB)` (returning `ErrAlreadyRunning` on contention), removes stale sockets only while holding the lock, and sets `0o700` on the socket directory and `0o600` on lockfile, sockets, and PID file.
- `[daemon.go:Daemon.startUDS]` & `[daemon.go:Daemon.handleUDSConn]` — Connections accepted on the companion `.ro.sock` enforce `server.ServerOptions{ForceReadOnly: true}` per session.
- `[daemon.go:Daemon.Shutdown]` — Safe to call multiple times via `sync.Once`; bounds goroutine drain wait by `ctx` (or `ShutdownGrace`).
- `[shim.go:ConnectStdio]`, `[shim.go:ensureDaemonAndDial]`, `[shim.go:flockContext]` & `[shim.go:waitForDaemonReady]` — Requires non-nil `stdin` and `stdout`; serializes concurrent auto-start attempts with non-blocking `flock` + progressive backoff (`2ms -> 4ms -> 8ms -> 16ms -> 25ms`) honoring `ctx` and `startTimeout` cancellation on `daemon.spawn.lock`, re-dials and waits for a stopping daemon before spawning, launches the detached daemon with `Setsid: true`, `cmd.Stdout = nil` (zero stdout pollution), and `cmd.Stderr` redirected to `daemon.log`, and waits for socket readiness with the same progressive backoff.
- `[control.go:findDaemon]` — Trusts `daemon.pid` only while another process holds `daemon.lock`; `[daemon.go:Daemon.startUDS]` removes a leftover PID file as soon as it holds the lock.
- `[shim.go:openDaemonLog]` — Moves a log over 10 MiB to `daemon.log.1` before a daemon starts.
- `[shim.go:dialOrDaemonExit]` — Before spawning, waits until no process holds `daemon.lock` or a daemon accepts connections, because a stopping daemon closes its sockets before it releases the lock.
- `[bridge.go:bridgeStdio]` — Relays whole JSON-RPC messages and outlives daemon connections; returns when `stdin` ends (after `conn.CloseWrite()` and the daemon's remaining answers), when `stdout` fails, or when `ctx` ends.
- `[bridge.go:bridge.deliver]` — Reconnects only for requests, and resends a request only when its write was cut before the last byte. Delivered requests that lose their connection get a JSON-RPC error (`-32000`), which says whether the daemon stopped or the client closed `stdin` first, and are never resent.
- `[bridge.go:bridge.reconnect]` — Waits for the old connection's `receive` to finish, replays the client's `initialize` and `notifications/initialized`, drops the duplicate `initialize` answer, and announces `tools/list_changed` and `resources/list_changed`.

## Side Effects
- `[daemon.go:Daemon.startUDS]` & `[daemon.go:Daemon.Shutdown]` — Creates socket directory, acquires/releases `flock` on `daemon.lock`, binds/chmods/unlinks Unix sockets (`daemon.sock`, `daemon.ro.sock`), and writes/removes `daemon.pid`.
- `[daemon.go:Daemon.startHTTP]` & `[daemon.go:Daemon.acceptUDSLoop]` — Binds TCP/Unix listeners and spawns background goroutines for HTTP serving, UDS accept loops, and per-client MCP sessions.
- `[daemon.go:Daemon.handleMetrics]` — Reads live stats from the gateway's cache, BM25 index, blob store, upstream pool, and telemetry store.
- `[shim.go:ensureDaemonAndDial]`, `[shim.go:flockContext]` & `[shim.go:waitForDaemonReady]` — Creates socket/log directories, polls/acquires/releases `daemon.spawn.lock`, opens/appends `daemon.log`, spawns a detached background `mcpgw serve --transport uds` child process, and dials the target UDS until ready.
- `[shim.go:ConnectStdio]` & `[bridge.go:bridge.attach]` — Dials the Unix domain socket and runs one goroutine per connection to relay daemon messages, plus one that reads `stdin`.

## Verification
- Run: `go test -count=1 ./internal/daemon`
- Run: `go test -race -count=1 ./...`
