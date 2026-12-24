# mcpgw

*One gateway, two tools, zero context bloat.*

> Replace tens of thousands of MCP schema tokens per turn with a fixed 2-tool interface (~382 tokens), lazy server startup, and sub-millisecond warm execution.

## Overview

`mcpgw` is a standalone pure-Go (`CGO_ENABLED=0`) gateway that sits between MCP clients (Claude Code, Codex CLI, Cursor) and your upstream MCP servers.

Classic MCP clients launch every configured server at startup and stuff every tool's JSON Schema into every prompt. As your toolset grows, you pay for tools you aren't even using, in startup latency, token cost, and cluttered context. `mcpgw` fixes that with four simple ideas:

- **Discover on demand**: `search_tools` searches your configured servers by keyword and returns compact TypeScript stubs only when the agent needs them.
- **Chain & filter in JS**: `execute` runs short JavaScript snippets in a fresh sandboxed VM, letting the agent call multiple tools and trim responses before anything hits the prompt.
- **Start lazy & cache reads**: upstream `stdio`, HTTP, and SSE servers start only on first use, share one local daemon across clients, and serve repeated reads from a TTL cache that clears on writes.
- **Keep huge payloads out of the prompt**: oversized outputs and binary files spill automatically to local SHA-256 blobs on disk, returning a small preview and handle instead of blowing up context.

![mcpgw Architecture](docs/diagrams/mcpgw-architecture.png)

## Quick Start

Install the prebuilt static binary (Linux or macOS) and bundled agent skill:

```bash
curl -fsSL https://raw.githubusercontent.com/coreaiutils/mcp-gateway/main/install.sh | sh -s -- --with-skill
```

Or via Homebrew (macOS and Linux):

```bash
brew install --cask coreaiutils/tap/mcpgw
```

Or build from source (requires Go 1.27+):

```bash
mise run build
mkdir -p ~/.local/bin && install -m 0755 ./bin/mcpgw ~/.local/bin/mcpgw
```

Then import your existing MCP configs, verify the setup, and register `mcpgw`:

```bash
# 1. Import existing client configs into ~/.mcp_gateway/gateway_manifest.yaml
mcpgw init --from claude,codex --no-probe

# 2. Validate your manifest and run the built-in self-test
mcpgw doctor --self-test

# Discover the upstream catalog with ping and tools/list
mcpgw doctor --live --json

# 3. Register mcpgw safely alongside your existing servers (saves a .bak backup)
mcpgw install --client claude --mode alongside

# 4. Once verified, optionally replace direct upstream entries across clients
mcpgw install --client claude,codex,cursor --mode replace
```

Plain `doctor` validates the manifest offline. Its JSON field `indexed_tools` is
`null` when live discovery is pending or incomplete. Use `doctor --live` for a
fresh total and per-server counts. Each server shares one timeout across ping
and tool listing. A failed check returns a nonzero exit status. A count of
zero means discovery completed with an empty catalog.

`mcpgw init` replaces literal secrets it recognizes in `env`, headers, arguments, and URLs with `${VAR}` placeholders, and prints the variables to export. Review the manifest for secrets under unusual names. Make sure those variables are exported in the environment that launches your client. A `stdio` server receives only basic variables such as `PATH` and `HOME`, its own `env` block, and the names in its `inherit_env` list; `mcpgw doctor` shows what is kept from it. See the [Reference Manual](./docs/reference.md) for all CLI commands, manifest options, and policy rules.

## What the Agent Actually Sees

Instead of burning five LLM turns to fetch, cross-reference, and filter data, the agent runs one short script through `execute`:

```js
// Run independent calls concurrently in Go instead of waiting turn by turn
const [issues, tasks] = mcp.parallel([
  { call: "github.list_issues", args: { repo: "core-platform", state: "open" } },
  { call: "linear.list_tasks", args: { team: "platform" } }
]);

// Chain another call and inspect an offloaded JSON blob inside the sandbox
const deploy = mcp.ci.latest_deploy({ service: "api" });
const report = blobs.readJSON(deploy.report_blob);

// Return only the compact summary back to the model
return { openIssues: issues.length, tasks: tasks.length, failedChecks: report.failed };
```

## Performance at a Glance

| Metric | Measured | What It Means |
| :--- | :--- | :--- |
| Fixed tool schema (`tools/list`) | **382 tokens** (1,525 B) | **99.75% smaller** than 500 classic MCP tools (`O(1)`) |
| Cold gateway startup | **0.12 ms** | Zero upstream servers spawned at launch |
| Warm cache hit (`execute`) | **4.0 µs** | In-process sandbox hit across 500 indexed tools |
| `mcpgw bench` warm median | **12 µs** | End-to-end cached execution (`0.012 ms`, 50 iterations) |
| Parallel fan-out (`mcp.parallel`) | **3.00× speedup** | 3 × 25 ms upstream calls finish in 25.95 ms |

See [Performance & Roofline Proof](./docs/designs/performance-roofline-proof.md) for the full 53-benchmark suite, statistical methodology, and `pprof` breakdown (or run `mcpgw bench --skip-live` locally).

## Composing with `mujo`

When running speculative parallel coding agents, pair `mcpgw` with [`mujo`](https://github.com/alexrios/mujo) as two independent binaries: `mujo` gives each worker a fast throwaway filesystem fork on Linux, while one shared `mcpgw` daemon serves every worker through `mcpgw connect --read-only` so speculative runs share warm caches without mutating external systems. Only the winning, merged run switches back to read-write access.

![mcpgw + mujo Composition](docs/diagrams/mcpgw-mujo-integration.png)

See [docs/designs/mujo-integration.md](./docs/designs/mujo-integration.md) for the full parallel workflow and unified collector configuration.

## Optional Telemetry (OTel)

Set `OTEL_EXPORTER_OTLP_ENDPOINT` to export `mcpgw.*` request, cache, blob, and token-savings metrics over OTLP/HTTP:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4318"
mcpgw serve --transport uds --watch
```

When `OTEL_EXPORTER_OTLP_ENDPOINT` is unset, `mcpgw` uses the OpenTelemetry no-op meter provider with zero network I/O and zero runtime overhead.

## Developers and Maintainers

### Package Layout

![mcpgw Package and Component Architecture](docs/diagrams/mcpgw-components.png)

```text
mcp-gateway/
├── cmd/mcpgw/          # CLI entrypoint (serve, connect, init, sync, install, doctor, bench, stats)
├── internal/
│   ├── server/         # Client-facing MCP server (search_tools + execute) and self-test
│   ├── sandbox/        # Sandboxed JS runtime, Context Firewall, and Code-Mode orchestration
│   ├── daemon/         # Shared UDS daemon (read-write + read-only sockets) and HTTP transport
│   ├── upstream/       # Lazy upstream MCP session pool (stdio, Streamable HTTP, SSE)
│   ├── index/          # In-memory BM25 tool/resource search and read-only classification
│   ├── cache/          # In-memory TTL response cache with per-server write invalidation
│   ├── blobs/          # SHA-256 content-addressed blob store with bounded disk pruning
│   ├── policy/         # Tool allow/deny/dry-run engine, secret redactor, and path guards
│   ├── manifest/       # Strict v1.0 YAML manifest loader, saver, and hot-reload watcher
│   ├── discover/       # Local MCP config scanner and atomic client installer
│   ├── telemetry/      # Async rotated JSONL event log and CLI stats aggregation
│   ├── metrics/        # Optional OpenTelemetry OTLP/HTTP metrics (zero-overhead no-op default)
│   └── bench/          # Built-in mcpgw bench suite
├── skills/mcpgw/       # Portable agent skill (SKILL.md)
└── docs/               # Reference manual, design specs, performance proof, and diagrams
```

### Tasks

```bash
mise run build       # static binary (CGO_ENABLED=0) -> bin/mcpgw
mise run test        # run unit tests across all packages
mise run test-race   # run tests with Go's race detector (gcc or zig cc)
mise run bench       # run Go microbenchmarks across packages
mise run vet         # run go vet ./... (alias: mise run lint)
mise run install     # install static binary into GOBIN / GOPATH/bin
mise run clean       # remove compiled binaries in bin/
```

Tasks and toolchain versions are defined in [mise.toml](./mise.toml).

### Core Invariants

1. **Fixed 2-tool surface & clean `stdio`**: clients always see only `search_tools` and `execute`, and all logs go strictly to `stderr` so `stdout` stays byte-pure JSON-RPC.
2. **Lazy startup & safe retries**: upstream servers start only on first use; crashed sessions auto-retry read-only calls, never non-idempotent mutations.
3. **Strict policy & secret hygiene**: deny rules and read-only mode always override tool hints, secrets resolve only at runtime, and errors/logs are redacted automatically.
4. **Isolated sandbox & bounded state**: every `execute` call runs in a fresh single-use JS VM with timeouts, while caches, blobs, and telemetry logs enforce hard size caps.
5. **Fail-closed networking**: HTTP mode refuses non-loopback binds without a bearer token, and local state stays restricted to the current user (`0700`/`0600`).

### Documentation Index

| Area | Document | Summary |
| :--- | :--- | :--- |
| Reference Manual | [./docs/reference.md](./docs/reference.md) | Full tool contract, CLI flags, manifest/policy YAML, security model, invariants, and live benchmarks |
| CLI Entrypoint | [./cmd/README.md](./cmd/README.md) | Executable CLI wiring for `cmd/mcpgw` |
| Core Packages | [./internal/README.md](./internal/README.md) | Package contracts across all 14 `internal/*` packages |
| Design Sitemap | [./docs/designs/SITEMAP.md](./docs/designs/SITEMAP.md) | Index of design specs, reference docs, and architecture diagrams |
| Performance Proof | [./docs/designs/performance-roofline-proof.md](./docs/designs/performance-roofline-proof.md) | 53-benchmark suite, Mann-Whitney U proofs, and `pprof` roofline analysis |
| `mujo` Integration | [./docs/designs/mujo-integration.md](./docs/designs/mujo-integration.md) | Dual-plane parallel agent workflow and unified OpenTelemetry setup |
| Agent Skill | [./skills/mcpgw/SKILL.md](./skills/mcpgw/SKILL.md) | Portable skill for setting up, operating, and scripting `mcpgw` |

## License

Copyright 2026 Alex Rios.

`mcpgw` is licensed under the [Apache License 2.0](LICENSE): free for personal and commercial use, modification, and distribution, with attribution required via [NOTICE](NOTICE).
