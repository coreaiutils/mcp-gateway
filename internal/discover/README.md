# Discover (`internal/discover`)

## Overview
`internal/discover` automates onboarding and synchronization between local MCP clients and `mcpgw`. It scans existing Claude Code, Codex CLI, Cursor, and project `.mcp.json` configurations while sanitizing raw secrets into `${KEY}` placeholders, concurrently probes live upstream MCP servers for tools and resources, synthesizes or non-destructively merges v1.0 manifests, and atomically installs `mcpgw` back into client configs with timestamped backups and round-trip verification.

## Interface
- `[discover.go:DefaultProbeTimeout]` (`10s`), `[discover.go:DefaultProbeConcurrency]` (`8`), `[discover.go:DefaultGatewayServerName]` (`"personal-hybrid-gateway"`) — Probing and installation defaults.
- `[discover.go:DiscoverOptions]` — Controls home/project directories, source filter (`claude`, `codex`, `cursor`, `project`), and explicit config path overrides.
- `[discover.go:DiscoveredServer]` — Normalized discovered server record with original/sanitized names and discovered/sanitized env keys.
- `[discover.go:DiscoveryResult]` — Aggregated discovered servers, scanned paths, and warnings (`[discover.go:DiscoveryResult.UpstreamMap]`).
- `[discover.go:ProbedServer]` — Live probe outcome (`Name`, `Tools`, `Resources`, `Error`, `Duration`).
- `[discover.go:TransportFactory]` / `[discover.go:ProbeOptions]` — Optional transport injection and concurrency/timeout configuration for probing.
- `[discover.go:DiffReport]` — Summary of added, kept, and orphaned servers from manifest merging (`[discover.go:DiffReport.HasChanges]`).
- `[discover.go:DiscoverConfigs]` — Scans local client configs and returns normalized, secret-sanitized server definitions.
- `[discover.go:ProbeServers]` / `[discover.go:ProbeServersWithOptions]` — Concurrently probes upstream MCP servers with bounded `errgroup` parallelism and per-server timeouts.
- `[discover.go:BuildManifest]` — Synthesizes a v1.0 `*manifest.Manifest` from discovered servers.
- `[discover.go:MergeManifest]` — Non-destructively merges newly discovered servers into an existing manifest while preserving existing servers, gateway settings, and policies.
- `[discover.go:SanitizeIdentifier]` — Converts arbitrary client server names into `manifest.ValidIdentifier`-compliant identifiers.
- `[install.go:InstallModeAlongside]` (`"alongside"`), `[install.go:InstallModeReplace]` (`"replace"`) — Client installation modes.
- `[install.go:InstallOptions]` — Configures atomic registration of `mcpgw` in Claude, Codex, or Cursor configs (including `SharedDaemon` and `DryRun`).
- `[install.go:InstallReport]` — Reports target path, backup path, command/args, and preserved/replaced servers.
- `[install.go:InstallClient]` — Atomically updates a client's JSON or TOML MCP configuration with backup creation and pre/post-write validation.

## Invariants
- `[discover.go:normalizeServer]` — Raw values in `env` blocks are never retained; non-empty values that are not already `${...}` or `secret://...` placeholders are replaced with `${KEY}`. Secret-looking HTTP headers (`auth`, `token`, `secret`, `key`, `cookie`, `password`, or `Bearer ...`) are likewise replaced with `${...}` placeholders.
- `[sanitize.go:secretSanitizer]` — Recognized secrets in arguments and URLs are replaced with `${...}` placeholders; distinct literals never share a variable.
- `[discover.go:isSelfGateway]` — Disabled entries and self-gateway entries (`personal-hybrid-gateway`, `mcpgw`, or binary `mcpgw`/`mcpgw.exe`) are skipped during discovery.
- `[discover.go:DiscoverConfigs]` — First-seen sanitized server name wins across scanned sources; missing config files are skipped silently while read/parse errors are appended to `DiscoveryResult.Warnings`; unsupported source names return an error.
- `[discover.go:MergeManifest]` — Non-destructive: existing servers, gateway limits, and policies are deep-cloned and preserved intact; servers missing from `discovered` are listed in `DiffReport.OrphanedServers` rather than deleted.
- `[discover.go:ProbeServersWithOptions]` — Non-positive `Timeout` and `Concurrency` default to `[discover.go:DefaultProbeTimeout]` and `[discover.go:DefaultProbeConcurrency]`; mock-mode servers return without spawning/connecting unless a custom `TransportFactory` is supplied; unsupported `resources/list` errors are ignored gracefully.
- `[install.go:InstallClient]` — Validates serialized JSON/TOML via `[install.go:validateConfigBytes]` both before writing and after re-reading from disk; `DryRun` never touches disk; existing target files are always backed up to `<configPath>.<UTC-timestamp>.bak` before replacement.

## Side Effects
- `[discover.go:DiscoverConfigs]` — Reads local client configuration files from disk (`~/.claude.json`, `~/.codex/config.toml`, `~/.cursor/mcp.json`, `.mcp.json`).
- `[discover.go:ProbeServersWithOptions]` — Spawns upstream `stdio` subprocesses (inheriting `os.Environ()` plus expanded `srv.Env`) or sends HTTP/SSE network requests (with expanded headers/bearer tokens from `os.LookupEnv`) to execute MCP `initialize`, `tools/list`, and `resources/list` RPCs.
- `[install.go:InstallClient]` — Reads the target client config, creates parent directories (`0755`), writes a timestamped `.bak` backup file, and atomically writes, `fsync`s, and renames a temporary file (`.mcpgw-config-*.tmp`) onto the target config path (skipped when `DryRun` is true).

## Verification
- Run: `go test -count=1 ./internal/discover`
- Full suite (race detector): `go test -race -count=1 ./...`
