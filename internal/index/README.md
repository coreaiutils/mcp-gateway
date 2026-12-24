# Index (`internal/index`)

## Overview
`internal/index` provides a thread-safe, pure-Go, zero-SQLite inverted Okapi BM25 search index for upstream MCP tools and resources. It normalizes tool names (`server__` and `server.` prefixes), auto-classifies read-only vs. mutating/destructive behavior with manifest override precedence, generates compact TypeScript-style invocation stubs, tracks classic catalog byte size and catalog version lock-free in $O(1)$, and supplies strictly $O(1)$ descriptions for the gateway's `search_tools` and `execute` MCP surface.

## Interface
- `[index.go:ToolEntry]` — Indexed upstream MCP tool metadata (`Server`, `Name`, `FullName`, `Description`, `InputSchema`, `ReadOnly`, `Destructive`, `TSStub`).
- `[index.go:ResourceEntry]` — Indexed upstream MCP resource metadata (`Server`, `URI`, `Name`, `Description`, `MimeType`).
- `[index.go:SearchHit]` — Ranked tool or resource match returned by `Index.Search` and `Index.SearchFiltered`.
- `[index.go:IndexStats]` — Distinct counts of indexed `Servers`, `Tools`, and `Resources`.
- `[index.go:Index]` — Thread-safe in-memory inverted BM25 index of upstream tools and resources.
- `[index.go:New]` — Constructs an empty `*Index`.
- `[index.go:Index.Version]` — Returns a lock-free monotonically increasing counter incremented on any index mutation.
- `[index.go:Index.ClassicSchemaBytes]` — Returns the lock-free $O(1)$ precomputed JSON array byte length of all indexed classic tool schemas (`0` when empty).
- `[index.go:Index.ConfigureFromManifest]` — Replaces per-server `read_only_tools` and `mutating_tools` overrides from a `*manifest.Manifest` and re-classifies all already-indexed tools from their raw MCP annotations.
- `[index.go:Index.SetServerReadOnlyTools]` — Sets or clears explicit read-only overrides for a server and re-classifies its indexed tools.
- `[index.go:Index.SetServerMutatingTools]` — Sets or clears explicit mutating overrides (highest priority) for a server and re-classifies its indexed tools.
- `[index.go:Index.UpsertServerTools]` — Replaces indexed tools for a server, normalizing `server__` and `server.` prefixes, classifying read-only/destructive flags, generating TypeScript stubs, and tallying classic schema bytes outside the write lock.
- `[index.go:Index.UpsertServerResources]` — Replaces indexed resources for a server and updates the $O(1)$ URI map.
- `[index.go:Index.RemoveServer]` — Deletes all indexed tools and resources for a server.
- `[index.go:Index.GetTool]` — Looks up a single tool by server and bare, `server__tool`, or `server.tool` name.
- `[index.go:Index.GetResourceByURI]` — Performs an $O(1)$ lookup of an indexed upstream resource by URI.
- `[index.go:Index.ListServers]` — Returns sorted server names currently represented in the index.
- `[index.go:Index.ListServerTools]` — Returns a defensive copy of indexed tools for a server.
- `[index.go:Index.AllTools]` — Returns all indexed tools across all servers in deterministic sorted order.
- `[index.go:Index.AllResources]` — Returns all indexed resources across all servers in deterministic sorted order.
- `[index.go:Index.Stats]` — Returns distinct server, tool, and resource counts lock-free in $O(1)$.
- `[index.go:Index.Search]` — Ranks indexed tools and resources using Okapi BM25 (`k1=1.5`, `b=0.75`) by delegating to `SearchFiltered(..., true)`.
- `[index.go:Index.SearchFiltered]` — Ranks indexed tools (and optionally resources when `includeResources` is true) over the inverted BM25 postings index with Unicode case-folding, PT-BR/EN diacritic stripping, deterministic $O(\log V)$ binary-search prefix fallback, exact-match boosts, and deterministic browse mode for empty or `"*"` queries.
- `[index.go:Index.FindByFullName]` — Returns the complete hit for an exact `server.tool` name.
- `[index.go:SearchHit.Truncate]` — Drops the schema and shortens the description of a tool above `maxFullHitBytes`. The `Search` methods always return complete hits.
- `[index.go:BuildSearchToolsDescription]` — Returns the compact fixed $O(1)$ description string for `search_tools`.
- `[index.go:BuildExecuteDescription]` — Returns the compact fixed $O(1)$ description string for `execute` (naming `mcp.call`, `mcp.parallel`, `resources.read`, `blobs.read`, and `blobs.readJSON`).

## Invariants
- `[index.go:classifyTool]` — Read-only classification strictly follows precedence: `mutating_tools` override (`ReadOnly=false`) > `read_only_tools` override (`ReadOnly=true`) > MCP `ReadOnlyHint` > MCP `DestructiveHint` (`ReadOnly=false, Destructive=true`) > name-token mutating verb / write-prefix / read-exact / read-prefix / read-suffix heuristics, defaulting to `ReadOnly=false`.
- `[index.go:normalizeToolName]` & `[index.go:Index.GetTool]` — Strips leading `server__` and `server.` prefixes consistently (case-insensitively) across overrides, upserts, and lookups.
- `[index.go:Index.ConfigureFromManifest]` — Raw MCP tool annotations are retained in `toolAnnotations` so override updates cleanly re-classify already-indexed tools via `[index.go:Index.reclassifyServerLocked]`.
- `[index.go:Index.UpsertServerTools]` / `[index.go:Index.UpsertServerResources]` — Heavy preparation (`schemaToMap`, `classifyTool`, `generateTSStub`, sorting, and byte-exact `[index.go:computeServerSchemaElemBytes]` via `segmentio/encoding/json`) executes outside `mu.Lock` (re-classifying under lock if `overrideGen` changed concurrently); nil entries and blank `Name`/`URI` entries are skipped, empty slices delete the server's map entries, stored entries are deterministically sorted, and `version`/`classicSchemaBytes`/`cachedStats` update atomically.
- `[index.go:Index.SearchFiltered]` & `[index.go:Index.Search]` — Non-positive `limit` defaults to `10`; empty or `"*"` queries return deterministic browse entries with score `1.0`; query tokenization uses zero-alloc stack-backed `[index.go:tokenizeAppend]` with ASCII fast paths preserving PT-BR/Unicode diacritic folding; prefix fallback (`len(qt) >= 3`) uses deterministic $O(\log V)$ binary search over sorted `vocab`; hoisted exact `server`/`name`/`full_name` boosts use $O(1)$ maps; broad queries (`len(touched) > limit*2 && limit <= 128`) use $O(M \log K)$ partial min-heap top-$K$ selection; ties break deterministically by `Server` then `Name`.
- `[index.go:Index.Stats]`, `[index.go:Index.ClassicSchemaBytes]`, & `[index.go:Index.Version]` — Served lock-free in $O(1)$ via atomics (`cachedStats`, `classicSchemaBytes`, `version`).
- `[index.go:generateTSStub]` — TypeScript stubs emit required properties before optional properties (both sorted), cap displayed properties at 8 (`maxStubProps`), enum values at 4 (`maxStubEnumDisplay`), and descriptions at 120 runes (`maxStubDescRunes`).
- `[index.go:BuildSearchToolsDescription]` / `[index.go:BuildExecuteDescription]` — Gateway tool descriptions stay strictly $O(1)$ regardless of indexed upstream tool count.

## Side Effects
- `[index.go:Index]` — Acquires `sync.RWMutex` write locks (`mu.Lock`) in `ConfigureFromManifest`, `SetServerReadOnlyTools`, `SetServerMutatingTools`, `UpsertServerTools`, `UpsertServerResources`, `RemoveServer`, and `[index.go:Index.ensureBuilt]`; acquires read locks (`mu.RLock`) on read and search paths.
- `[index.go:Index.SearchFiltered]` — Lazily rebuilds internal inverted BM25 structures (`docs`, `postings`, precomputed `idf` and `bm25Norm`, sorted `vocab`, exact boost maps, and `avgLen`) under write lock via `[index.go:Index.ensureBuilt]` whenever `dirty` is set, and borrows/resets a pooled `searchScratch` from `scratchPool` under `mu.RLock`.
- No disk, network, or subprocess side effects; all state is in-memory.

## Verification
- Run: `go test -count=1 ./internal/index`
- Full suite (race detector): `go test -race -count=1 ./...`
