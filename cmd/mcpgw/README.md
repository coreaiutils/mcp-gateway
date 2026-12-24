# cmd/mcpgw

## Overview
Primary CLI entrypoint for the `mcpgw` Code-Mode MCP Gateway binary (`package main`). Uses Kong to dispatch subcommands for serving the gateway (`serve`), bridging stdio to the shared local UDS daemon (`connect`), discovering and syncing local MCP client configs (`init`, `sync`), installing `mcpgw` into client configs (`install`), validating health and running the 5-step self-test (`doctor`), running empirical benchmarks (`bench`), and inspecting JSONL telemetry (`stats`).

## Interface
- `[main.go:CLI]` — Root Kong command tree (`Serve`, `Connect`, `Daemon`, `Auth`, `Init`, `Sync`, `Install`, `Doctor`, `Bench`, `Stats`) with global `--verbose`/`-v` and `--version` flags.
- `[main.go:AppContext]` — Shared runtime context (`Ctx`, `Logger`) injected into every subcommand's `Run` method.
- `[main.go:main]` — Process entrypoint configuring stderr-only `slog`, parsing CLI flags, trapping `SIGINT`/`SIGTERM`, and executing the selected subcommand.
- `[cmd_serve.go:ServeCmd]` & `[cmd_serve.go:ServeCmd.Run]` — Initializes optional OpenTelemetry metrics (`metrics.Init`), runs the gateway over `stdio`, `uds`, or `http`, with optional `--watch` manifest hot-reload, `--read-only`, and `--bearer-token`, and flushes buffered OTel metrics on clean shutdown.
- `[cmd_connect.go:ConnectCmd]` & `[cmd_connect.go:ConnectCmd.Run]` — Bridges `os.Stdin`/`os.Stdout` to the shared local UDS daemon via `daemon.ConnectStdio`, reconnecting when the daemon restarts, with optional auto-start, `--watch`, and `--read-only`.
- `[cmd_daemon.go:DaemonCmd]`, `[cmd_daemon.go:DaemonStatusCmd.Run]` & `[cmd_daemon.go:DaemonStopCmd.Run]` — Reports on or stops the shared UDS daemon; `status` returns an error when none runs, while `stop` treats that as success.
- `[cmd_auth.go:AuthCmd]` — Signs in to servers that use OAuth (`login`), lists stored logins (`status`), and removes them (`logout`). The hidden `refresh` and `exchange` commands are the helpers of `internal/oauth`.
- `[cmd_init.go:InitCmd]` & `[cmd_init.go:InitCmd.Run]` — Scans local client configs (`claude`, `codex`, `cursor`, `project`), optionally probes live upstreams, and writes `gateway_manifest.yaml`.
- `[cmd_sync.go:SyncCmd]` & `[cmd_sync.go:SyncCmd.Run]` — Non-destructively merges newly discovered servers into an existing manifest with `--dry-run` preview support.
- `[cmd_install.go:InstallCmd]` & `[cmd_install.go:InstallCmd.Run]` — Atomically registers `mcpgw` into Claude Code, Codex CLI, or Cursor configs with timestamped `.bak` backups.
- `[cmd_doctor.go:DoctorCmd]` & `[cmd_doctor.go:DoctorCmd.Run]` — Validates manifest and env placeholders, runs the 5-step Code-Mode MCP self-test (`--self-test`), and optionally pings live upstreams (`--live`).
- `[cmd_bench.go:BenchCmd]` & `[cmd_bench.go:BenchCmd.Run]` — Runs Code-Mode benchmarks via `bench.Run` and outputs Markdown and/or JSON reports.
- `[cmd_stats.go:StatsCmd]` & `[cmd_stats.go:StatsCmd.Run]` — Aggregates and prints JSONL telemetry metrics over a configurable `--since` window.

## Invariants
- `[main.go:main]` — Configures the default `slog` logger on `os.Stderr` before argument parsing or command execution so diagnostic logs never pollute `os.Stdout` in stdio MCP mode; returns exit code 0 on `context.Canceled` and 1 on command errors.
- `[main.go:loadManifestForCommand]` — Explicit `"mock"` loads `manifest.DefaultManifest()`; an empty path loads `~/.mcp_gateway/gateway_manifest.yaml` when present or falls back to the built-in mock manifest with a stderr warning.
- `[cmd_serve.go:ServeCmd.Run]` — Initializes OpenTelemetry via `metrics.Init` (logging a non-fatal warning to `stderr` and continuing with no-op metrics if initialization fails, and flushing with a 5s `context.WithoutCancel` timeout on exit); effective read-only mode is `c.ReadOnly || m.Policy.ReadOnly`; `--watch` attaches `manifest.NewWatcher` only for file-backed manifests and calls `gw.ReloadManifest` followed by `mcpSrv.Refresh` on reload; transport is strictly `stdio`, `uds`, or `http`.
- `[cmd_connect.go:ConnectCmd.Run]` — Auto-starts the UDS daemon unless `--no-auto-start` is set, and routes to the companion `.ro.sock` when `--read-only` is set.
- `[cmd_sync.go:SyncCmd.Run]` — Preserves orphaned servers during merge and leaves the manifest untouched when `--dry-run` is set or `diff.HasChanges()` is false.
- `[cmd_install.go:InstallCmd.Run]` — Requires at least one target client and defaults `--binary` to `os.Executable()` (falling back to `"mcpgw"`).
- `[cmd_doctor.go:DoctorCmd.Run]` — Returns a non-nil error (`"doctor checks failed"`) if manifest loading/gateway init, any `--live` upstream ping, or `--self-test` fails; flags unset `${ENV_VAR}` placeholders via `[cmd_doctor.go:findMissingEnvVars]`.
- `[cmd_stats.go:parseSinceWindow]` — Accepts `"all"`, positive day counts (`<N>d`), or positive Go durations (`time.ParseDuration`).

## Side Effects
- `[main.go:main]` — Sets the process-global default `slog` logger, registers `SIGINT`/`SIGTERM` signal handlers, writes errors to `os.Stderr`, and calls `os.Exit`.
- `[cmd_serve.go:ServeCmd.Run]` — Initializes process-global OpenTelemetry metrics (`metrics.Init`, starting/flushing OTLP/HTTP export when `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` is set), initializes `*sandbox.Gateway` (blobs, telemetry, upstream pool), optionally watches manifest file changes, and binds stdio, UDS, or HTTP listeners.
- `[cmd_connect.go:ConnectCmd.Run]` — Dials the local UDS daemon, may spawn a detached background `mcpgw serve --transport uds` process, and streams `os.Stdin`/`os.Stdout`.
- `[cmd_auth.go:AuthLoginCmd.Run]` — Opens the browser, listens on a temporary loopback port, and writes an opq entry; `[cmd_auth.go:AuthLogoutCmd.Run]` deletes it.
- `[cmd_init.go:InitCmd.Run]` & `[cmd_sync.go:SyncCmd.Run]` — Reads local client config files, optionally probes live upstream MCP servers, writes `gateway_manifest.yaml`, and prints summaries to `os.Stdout`.
- `[cmd_install.go:InstallCmd.Run]` — Writes updated client config files and `.bak` backups on disk (unless `--dry-run`) and prints summaries to `os.Stdout`.
- `[cmd_doctor.go:DoctorCmd.Run]` — Optionally pings live upstreams, runs the in-memory self-test (creating/deleting a temp directory), stats the default daemon socket, and prints text or JSON to `os.Stdout`.
- `[cmd_bench.go:BenchCmd.Run]` — Executes benchmarks (optionally probing live upstreams), writes Markdown or JSON to `os.Stdout`, and optionally creates parent directories and writes a JSON report file on disk.
- `[cmd_stats.go:StatsCmd.Run]` — Opens and reads the JSONL telemetry file (`~/.mcp_gateway/telemetry.jsonl` by default) and prints text or JSON to `os.Stdout`.

## Verification
- Run: `go test -count=1 ./cmd/mcpgw`
- Run: `go test -race -count=1 ./...`
