# Design Documents Sitemap

Index of architecture, performance, and integration design documents for `mcpgw`.

| Document | Status | Date | Scope |
|---|---|---|---|
| [performance-roofline-proof.md](./performance-roofline-proof.md) | Approved | 2026-12-12 | Statistically rigorous 53-benchmark suite (`n=10`, P-core pinned), Mann-Whitney U before/after proofs, hardware/runtime roofline floors, and `pprof` cycle-budget decomposition across all 9 runtime packages. |
| [mujo-integration.md](./mujo-integration.md) | Approved | 2026-12-13 | Dual-plane composition of `mcpgw` + `mujo` without merging: speculative parallel agent workflow (`daemon.ro.sock` + `mujo fork`/`discard`/`merge`), security blast-radius isolation, and unified OpenTelemetry (`otelcol`) observability. |

## Reference Documentation

- [reference.md](../reference.md) — Complete `mcpgw` reference manual: `search_tools` & `execute` contract, CLI & daemon lifecycle, OpenTelemetry instruments, `v1.0` manifest & policy schema, security & trust boundaries, global invariants/side effects, and historical 5-server live benchmarks.

## Architecture Diagrams

Editable Excalidraw sources and offline-rendered `.svg` / `.png` exports live in [docs/diagrams/](../diagrams/):

- [mcpgw-architecture.png](../diagrams/mcpgw-architecture.png) ([source](../diagrams/mcpgw-architecture.excalidraw), [SVG](../diagrams/mcpgw-architecture.svg)) — System and request-flow architecture (`O(1)` 2-tool surface, BM25 index, virgin `goja` VM reservoir, Context Firewall, lazy singleflight upstream pool, UDS/HTTP daemon, optional OTel).
- [mcpgw-components.png](../diagrams/mcpgw-components.png) ([source](../diagrams/mcpgw-components.excalidraw), [SVG](../diagrams/mcpgw-components.svg)) — Acyclic Go package dependency DAG (`cmd/mcpgw` and 13 `internal/*` packages), highlighting the lock-free hot path and zero-internal-dependency leaf foundation.
- [mcpgw-mujo-integration.png](../diagrams/mcpgw-mujo-integration.png) ([source](../diagrams/mcpgw-mujo-integration.excalidraw), [SVG](../diagrams/mcpgw-mujo-integration.svg)) — Dual-plane composition of `mujo` (Linux CoW disk reversibility + CAS) and `mcpgw` (host RO external tool barrier + shared cache) with unified `otelcol`.
