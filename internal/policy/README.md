# Policy

## Overview
`internal/policy` enforces gateway security boundaries across four concerns: tool authorization (`allow`, `deny`, `dry_run_only`, `deny_tools`, and global read-only mode), confined filesystem path joining against traversal and symlink escapes (including canonical-base fast paths), prefiltered regex/key-based secret redaction for logs and telemetry, and lazy in-memory secret resolution (`${ENV_VAR}`, `secret://opq/<key>`, and opt-in `exec:<cmd>`).

## Interface
- `[policy.go:ErrToolDenied]` — sentinel error when a tool or server is denied by policy or `deny_tools`.
- `[policy.go:ErrActionDenied]` — alias for `ErrToolDenied`.
- `[policy.go:ErrReadOnlyMode]` — sentinel error when a mutating tool is invoked without `dry_run=true` in read-only mode.
- `[policy.go:ErrDryRunOnly]` — sentinel error when a `dry_run_only` mutating tool is invoked without `dry_run=true`.
- `[policy.go:ErrInvalidPolicy]` — sentinel error when a server or default policy specifies an unrecognized mode.
- `[policy.go:ErrPathTraversal]` — sentinel error when a path attempts to escape its confined base directory.
- `[policy.go:ViolationError]` — structured authorization failure (`Server`, `Tool`, `Policy`, `Reason`, `Err`) with `[policy.go:ViolationError.Error]` and `[policy.go:ViolationError.Unwrap]`.
- `[policy.go:Engine]` — tool authorization policy evaluator initialized via `[policy.go:NewEngine]`, exposing `[policy.go:Engine.IsReadOnly]` and `[policy.go:Engine.EvaluateTool]`.
- `[policy.go:SafeJoin]` — joins `baseDir` and `relPath` while verifying confinement inside the canonical `baseDir`.
- `[policy.go:SafeJoinCanonical]` — joins an already canonical `canonicalBase` and `relPath` with identical confinement and live/dangling symlink rejection as `SafeJoin`, skipping redundant `/` -> `canonicalBase` `EvalSymlinks` ancestor walks.
- `[policy.go:SafeJoinCanonicalStat]` — behaves identically to `SafeJoinCanonical` and additionally returns the leaf `os.FileInfo` observed during `os.Lstat` when the final component is an existing non-symlink entry (`nil` otherwise), avoiding redundant `os.Stat` syscalls on hot paths.
- `[redact.go:RedactedPlaceholder]` — replacement token (`"[REDACTED]"`) used by `Redactor`.
- `[redact.go:RedactedError]` — interface (`error` + `IsRedacted() bool`) implemented by errors already scrubbed by a `Redactor` so downstream layers can skip redundant re-redaction on the outermost error.
- `[redact.go:Redactor]` — concurrency-safe secret scrubber constructed via `[redact.go:NewRedactor]` or `[redact.go:DefaultRedactor]`, exposing `[redact.go:Redactor.RedactString]` and `[redact.go:Redactor.RedactMap]`.
- `[secrets.go:ErrEnvVarNotSet]` — sentinel error when a `${ENV_VAR}` placeholder is absent from the environment.
- `[secrets.go:ErrExecDisabled]` — sentinel error when an `exec:<cmd>` reference is used without opt-in.
- `[secrets.go:ErrInvalidSecretRef]` — sentinel error for malformed/unsupported `secret://` references, empty `exec:` commands, or invalid env keys.
- `[secrets.go:ErrSecretResolveFailed]` — sentinel error when an external secret provider command fails.
- `[secrets.go:CommandRunner]` — function type executing an external secret command and returning stdout bytes.
- `[secrets.go:EnvLookup]` — function type matching `os.LookupEnv`.
- `[secrets.go:SecretOption]` — functional option for `SecretResolver`: `[secrets.go:WithCommandRunner]`, `[secrets.go:WithEnvLookup]`, `[secrets.go:WithAllowExec]`, `[secrets.go:WithOPQBinary]`, `[secrets.go:WithCommandTimeout]`.
- `[secrets.go:SecretResolver]` — lazy in-memory secret resolver constructed via `[secrets.go:NewSecretResolver]`, exposing `[secrets.go:SecretResolver.ResolveString]` and `[secrets.go:SecretResolver.ResolveEnv]`.
- `[expand.go:Expander]` — Resolves references in arguments and URLs (`$${NAME}` is a literal `${NAME}`) and redacts the resolved values from errors and logs.
- `[childenv.go:ChildEnv]` — filters the gateway environment to what a `stdio` server receives (base list plus `inherit_env`); `[childenv.go:ChildReceives]` answers for one name, and `[childenv.go:InheritAll]` (`"*"`) passes everything.

## Invariants
- Authorization precedence: `NewEngine` pre-normalizes `defaultAction` once; `EvaluateTool` fast-paths canonical policy strings and checks (1) `srvCfg.DenyTools` (zero-alloc ASCII case-insensitive raw or `server__`/`server.`-stripped match via `[policy.go:isDeniedTool]`, `[policy.go:stripServerPrefixFold]`, `[policy.go:equalFoldFast]`, with Unicode fallback) -> `ErrToolDenied`; (2) effective policy (`srvCfg.Policy` -> `Engine.defaultAction` -> `"allow"`) validating `"allow"`, `"deny"`, `"dry_run_only"` (else `ErrInvalidPolicy`, `"deny"` -> `ErrToolDenied`); (3) read-only tools are permitted if not denied; (4) mutating tools fail with `ErrReadOnlyMode` when `(globalReadOnly || e.IsReadOnly()) && !dryRun`, and `ErrDryRunOnly` when `pol == "dry_run_only" && !dryRun` (`[policy.go:NewEngine]`, `[policy.go:Engine.EvaluateTool]`).
- Non-leaking error formatting: `ViolationError.Error` includes only metadata (`Err`, `Server`, `Tool`, `Policy`, `Reason`) and never tool arguments; `Unwrap` preserves sentinel matching (`[policy.go:ViolationError.Error]`, `[policy.go:ViolationError.Unwrap]`).
- Strict path confinement: `SafeJoin`, `SafeJoinCanonical`, and `SafeJoinCanonicalStat` share `[policy.go:parseSafeRelSegments]` (stack `[16]string` segment buffer + zero-alloc single-segment fast path) and `[policy.go:safeJoinSegments]` (zero-alloc absolute `[policy.go:isWithinBase]`), rejecting empty inputs, NUL bytes, absolute `relPath`, any `".."` segment, paths resolving to `baseDir` itself, and any live or dangling symlink resolving outside canonical `baseDir` (`[policy.go:SafeJoin]`, `[policy.go:SafeJoinCanonical]`, `[policy.go:SafeJoinCanonicalStat]`, `[policy.go:resolveCanonicalPath]`).
- Sound prefiltered concurrent redaction: all 10 built-in regex rules compile once in package `init()` so `DefaultRedactor()` and empty `NewRedactor()` return a shared singleton with zero allocations; `RedactString` runs a mathematically sound, zero-false-negative single-pass 8-byte bitmask LUT prefilter (`[redact.go:scanBuiltinTriggers]`, `[redact.go:checkTriggerAt]`, `[redact.go:checkKVTrigger]`, `[redact.go:matchKeywordBack]`) handling Go RE2 `(?i)` non-ASCII `unicode.SimpleFold` folds (`U+212A` `'K'`, `U+017F` `'ſ'`) and gating each triggered built-in/custom rule on `MatchString` before `ReplaceAllString`; `RedactMap` uses a zero-alloc ASCII sensitive-key scanner (`[redact.go:isSensitiveKey]`) with Unicode fallback and deep-copies maps/slices without mutating inputs (`[redact.go:NewRedactor]`, `[redact.go:DefaultRedactor]`, `[redact.go:Redactor.RedactString]`, `[redact.go:Redactor.RedactMap]`).
- Safe secret resolution defaults: `NewSecretResolver` disables `exec:<cmd>` (`ErrExecDisabled`) unless `WithAllowExec(true)` is set, enforces `defaultCommandTimeout` (10s) when `ctx` has no deadline, rejects empty/flag-like/whitespace `opq` keys, performs single-pass `${ENV_VAR}` expansion (preventing recursive expansion), and returns a fresh slice in `ResolveEnv` without mutating `baseEnv` (`[secrets.go:NewSecretResolver]`, `[secrets.go:SecretResolver.ResolveString]`, `[secrets.go:SecretResolver.ResolveEnv]`, `[secrets.go:validateOPQKey]`).
- No secret output in command errors: `defaultCommandRunner` intentionally omits subprocess `stdout` and `stderr` from returned errors (`[secrets.go:defaultCommandRunner]`).

## Side Effects
- Filesystem metadata inspection: `SafeJoin`, `SafeJoinCanonical`, `SafeJoinCanonicalStat`, and `resolveCanonicalPath` call `filepath.Abs`, `filepath.EvalSymlinks`, `os.Lstat`, and `os.Readlink` (`[policy.go:SafeJoin]`, `[policy.go:SafeJoinCanonical]`, `[policy.go:SafeJoinCanonicalStat]`, `[policy.go:resolveCanonicalPath]`).
- Environment lookups: `SecretResolver.ResolveString` reads environment variables via `os.LookupEnv` (or injected `EnvLookup`) (`[secrets.go:NewSecretResolver]`, `[secrets.go:SecretResolver.ResolveString]`).
- External subprocess execution: `defaultCommandRunner` spawns `<opqBin> get <key>` for `secret://opq/<key>` and `sh -c <cmd>` for opt-in `exec:<cmd>` via `exec.CommandContext` (`[secrets.go:defaultCommandRunner]`, `[secrets.go:SecretResolver.ResolveString]`).

## Verification
- Run: `go test -count=1 ./internal/policy`
- Run: `go test -race -count=1 ./...`
