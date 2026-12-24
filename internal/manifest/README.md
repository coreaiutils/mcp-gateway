# Manifest (`internal/manifest`)

## Overview
`internal/manifest` defines the declarative v1.0 YAML configuration schema (`Manifest`), strict parsing and validation, atomic persistence, built-in mock self-test defaults, and debounced hot-reload watching via `fsnotify`. It preserves raw secret placeholders (`${ENV_VAR}`, `secret://...`) untouched and remains backward-compatible with legacy SQL/VFS keys.

## Interface
- `[schema.go:CurrentVersion]` — Current manifest schema version (`"1.0"`), alongside default limit/path constants (`[schema.go:DefaultBlobsDir]`, `[schema.go:DefaultTelemetryPath]`, `[schema.go:DefaultDaemonSocket]`, `[schema.go:DefaultRPCTimeout]`, `[schema.go:DefaultSandboxTimeout]`, `[schema.go:DefaultMaxOutputBytes]`, `[schema.go:DefaultMaxBlobBytes]`, `[schema.go:DefaultCacheTTL]`, `[schema.go:DefaultIdleTimeout]`, `[schema.go:DefaultStartupTimeout]`, `[schema.go:DefaultMaxRestarts]`, `[schema.go:DefaultMaxCacheEntries]`, `[schema.go:DefaultMaxBlobDirBytes]`, `[schema.go:DefaultMaxTelemetryBytes]`).
- `[schema.go:Duration]` — YAML duration wrapper accepting Go duration strings or numeric seconds (`[schema.go:Duration.Duration]`, `[schema.go:Duration.UnmarshalYAML]`, `[schema.go:Duration.MarshalYAML]`).
- `[schema.go:CommandList]` — YAML command wrapper accepting either a scalar string or a string sequence (`[schema.go:CommandList.UnmarshalYAML]`, `[schema.go:CommandList.MarshalYAML]`).
- `[schema.go:Manifest]` — Top-level gateway configuration (`[load.go:Manifest.ApplyDefaults]`, `[load.go:Manifest.Validate]`).
- `[schema.go:GatewayConfig]` — Global runtime limits and paths (`[schema.go:GatewayConfig.UnmarshalYAML]`, `[schema.go:GatewayConfig.EffectiveRPCTimeout]`).
- `[schema.go:AuthConfig]` — HTTP/SSE authentication block (`none`, `bearer`, `oauth2`) retaining raw secret placeholders. `grant` selects client credentials or the login that `mcpgw auth login` stores (`[schema.go:UpstreamServer.UsesLogin]`).
- `[schema.go:UpstreamServer]` — Downstream MCP server configuration (`[schema.go:UpstreamServer.UnmarshalYAML]`, `[schema.go:UpstreamServer.EffectiveMaxRestarts]`, `[schema.go:UpstreamServer.FullCommand]`, `[schema.go:UpstreamServer.EffectiveAuth]`, `[schema.go:UpstreamServer.EffectiveCacheTTL]`).
- `[schema.go:PolicyConfig]` — Global security and regex redaction settings.
- `[schema.go:DefaultManifest]` — Returns the built-in mock self-test manifest (`github`, `linear`, `prometheus`, `slack`, `sre_kb`).
- `[load.go:ValidIdentifier]` / `[load.go:IsValidIdentifier]` — Strict JS-safe server identifier regex (`^[A-Za-z_][A-Za-z0-9_]*$`) and predicate.
- `[load.go:Load]` — Reads a YAML file from disk and delegates to `[load.go:Parse]`.
- `[load.go:Parse]` — Validates known YAML keys, decodes into `*Manifest`, applies defaults, and validates all constraints.
- `[load.go:Save]` — Validates and atomically writes a `*Manifest` to disk as YAML with `0600` permissions.
- `[watch.go:DefaultWatchDebounce]` — Default watcher debounce interval (`200ms`).
- `[watch.go:WatchOption]`, `[watch.go:WithDebounce]`, `[watch.go:WithLogger]` — Functional options for configuring `[watch.go:Watcher]`.
- `[watch.go:Watcher]`, `[watch.go:NewWatcher]`, `[watch.go:Watcher.Start]`, `[watch.go:Watcher.Close]` — Debounced parent-directory `fsnotify` watcher for live manifest reloads.

## Invariants
- `[load.go:Parse]` / `[load.go:Save]` — Raw secret placeholders (`${ENV_VAR}`, `secret://...`) are never expanded or mutated during parse or save.
- `[load.go:validateUnknownKeys]` — Unknown YAML keys in top-level, `gateway`, `policy`, `upstream_servers.*`, and `auth` mappings are rejected, while legacy v3.5 keys (`virtual_tables`, `precompiled_views`, `dag_actions`, `default_rpc_timeout_sec`, `vfs_mount_dir`, `sqlite_db_path`, `pin_tables`, `pin_views`, `semantic_match`) are accepted and ignored cleanly.
- `[schema.go:GatewayConfig.UnmarshalYAML]` / `[load.go:Manifest.ApplyDefaults]` — Explicit presence flags prevent `ApplyDefaults` from overwriting explicitly provided zero or negative YAML values so `[load.go:Manifest.Validate]` catches invalid bounds.
- `[load.go:Manifest.Validate]` — Enforces positive timeouts/byte/entry caps (`default_rpc_timeout`, `sandbox_timeout`, `max_output_bytes`, `max_blob_bytes`, `max_cache_entries`, `max_blob_dir_bytes`, `max_telemetry_bytes`, `startup_timeout`), non-negative `default_cache_ttl`/`idle_timeout`/`cache_ttl`/`max_restarts`, valid server identifiers (`[load.go:ValidIdentifier]`), valid transports (`stdio`, `http`, `sse`) with required `command` (live `stdio`) or `url` (live `http`/`sse`), valid modes (`live`, `mock`), valid policies (`""`, `allow`, `deny`, `dry_run_only`), valid auth types (`""`, `none`, `bearer`, `oauth2`), valid grants (`[load.go:validateGrant]`; `authorization_code` requires `http`, accepts no token, and limits `redirect_url` to a loopback address with a port), and compilable `policy.redact_patterns` regexes.
- `[schema.go:UpstreamServer.EffectiveMaxRestarts]` — Distinguishes an explicit `0` (disables restarts) from `nil` (falls back to `[schema.go:DefaultMaxRestarts]`).
- `[watch.go:NewWatcher]` / `[watch.go:Watcher.Start]` / `[watch.go:Watcher.Close]` — Requires a non-nil `onReload` callback; `Start` is idempotent and a no-op after `Close`; `Close` is idempotent and waits for the background loop to exit; invalid reloads are logged and ignored without invoking `onReload`.

## Side Effects
- `[load.go:Load]` — Reads manifest YAML from disk via `os.ReadFile`.
- `[load.go:Save]` — Creates parent directories (`0700`), writes a temporary file (`.mcpgw-manifest-*.tmp`) with `0600` permissions, and atomically renames it onto `path`.
- `[watch.go:NewWatcher]` — Opens an OS `fsnotify.Watcher` on the manifest's parent directory so atomic write-and-rename inode swaps remain tracked.
- `[watch.go:Watcher.Start]` — Spawns a background goroutine (`[watch.go:Watcher.loop]`) that debounces filesystem events, reloads the manifest via `[load.go:Load]`, logs via `slog.Logger`, and invokes `onReload`.
- `[watch.go:Watcher.Close]` — Cancels the watcher context, closes the `fsnotify.Watcher`, and blocks on `done` until the background goroutine exits.

## Verification
- Run: `go test -count=1 ./internal/manifest`
- Full suite (race detector): `go test -race -count=1 ./...`
