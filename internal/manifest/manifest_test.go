package manifest

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

const v35LegacyFixtureYAML = `
version: "3.5"
gateway:
  name: "v35-compat-gateway"
  vfs_mount_dir: "~/.mcp_gateway/vfs"
  sqlite_db_path: ":memory:"
  default_rpc_timeout_sec: 15.0

upstream_servers:
  github:
    transport: "stdio"
    mode: "mock"
    command: ["npx", "-y", "@modelcontextprotocol/server-github"]
    env:
      GITHUB_PERSONAL_ACCESS_TOKEN: "${GITHUB_TOKEN}"
  linear:
    transport: "http"
    mode: "mock"
    url: "https://mcp.linear.app/sse"
    bearer_token_env: "LINEAR_API_KEY"

virtual_tables:
  github_issues:
    server: "github"
    upstream_tool: "github__list_issues"
    pushdown_column: "repo"
    default_partition: "core-platform"
    ttl_seconds: 300
    columns:
      id: "INTEGER PRIMARY KEY"
      repo: "TEXT"

precompiled_views:
  v_issues_tasks: "SELECT 1"

dag_actions:
  linear__update_task_status:
    server: "linear"
    invalidates_table: "linear_tasks"
    signature: "linear__update_task_status(task_ids, status)"
`

func TestParseV35LegacyCompat(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_SHOULD_NEVER_BE_EXPANDED")

	m, err := Parse([]byte(v35LegacyFixtureYAML))
	if err != nil {
		t.Fatalf("Parse v3.5 legacy fixture failed: %v", err)
	}

	if m.Version != "3.5" {
		t.Errorf("version = %q, want 3.5", m.Version)
	}
	if got := m.Gateway.EffectiveRPCTimeout(); got != 15*time.Second {
		t.Errorf("EffectiveRPCTimeout() = %v, want 15s", got)
	}
	if m.Gateway.BlobsDir != DefaultBlobsDir {
		t.Errorf("BlobsDir = %q, want %q", m.Gateway.BlobsDir, DefaultBlobsDir)
	}
	if m.Gateway.TelemetryPath != DefaultTelemetryPath {
		t.Errorf("TelemetryPath = %q, want %q", m.Gateway.TelemetryPath, DefaultTelemetryPath)
	}
	if m.Gateway.SandboxTimeout.Duration() != DefaultSandboxTimeout {
		t.Errorf("SandboxTimeout = %v, want %v", m.Gateway.SandboxTimeout.Duration(), DefaultSandboxTimeout)
	}
	if m.Gateway.MaxOutputBytes != DefaultMaxOutputBytes {
		t.Errorf("MaxOutputBytes = %d, want %d", m.Gateway.MaxOutputBytes, DefaultMaxOutputBytes)
	}
	if m.Gateway.MaxBlobBytes != DefaultMaxBlobBytes {
		t.Errorf("MaxBlobBytes = %d, want %d", m.Gateway.MaxBlobBytes, DefaultMaxBlobBytes)
	}
	if m.Gateway.DefaultCacheTTL.Duration() != DefaultCacheTTL {
		t.Errorf("DefaultCacheTTL = %v, want %v", m.Gateway.DefaultCacheTTL.Duration(), DefaultCacheTTL)
	}

	// Raw secret placeholder must remain unexpanded.
	gh := m.UpstreamServers["github"]
	if gh.Env["GITHUB_PERSONAL_ACCESS_TOKEN"] != "${GITHUB_TOKEN}" {
		t.Errorf("secret placeholder was mutated: %q", gh.Env["GITHUB_PERSONAL_ACCESS_TOKEN"])
	}
	bin, args := gh.FullCommand()
	if bin != "npx" || !reflect.DeepEqual(args, []string{"-y", "@modelcontextprotocol/server-github"}) {
		t.Errorf("FullCommand() = (%q, %v), want (npx, [-y @modelcontextprotocol/server-github])", bin, args)
	}

	// Legacy bearer_token_env promoted by EffectiveAuth().
	linAuth := m.UpstreamServers["linear"].EffectiveAuth()
	if linAuth == nil || linAuth.Type != "bearer" || linAuth.TokenEnv != "LINEAR_API_KEY" {
		t.Errorf("EffectiveAuth() = %+v, want bearer/LINEAR_API_KEY", linAuth)
	}
}

func TestLoadWorkstationV35ManifestIfPresent(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("cannot resolve home dir")
	}
	p := filepath.Join(home, "mcp-gateway", "gateway_manifest.yaml")
	if _, err := os.Stat(p); os.IsNotExist(err) {
		t.Skipf("workstation manifest %s not present", p)
	}

	m, err := Load(p)
	if err != nil {
		t.Fatalf("Load(%s) failed: %v", p, err)
	}
	if len(m.UpstreamServers) < 5 {
		t.Errorf("expected at least 5 upstream servers, got %d", len(m.UpstreamServers))
	}
	if m.Gateway.EffectiveRPCTimeout() != 15*time.Second {
		t.Errorf("EffectiveRPCTimeout() = %v, want 15s", m.Gateway.EffectiveRPCTimeout())
	}
}

func TestV10FeaturesAndSaveRoundTrip(t *testing.T) {
	const v10YAML = `
version: "1.0"
gateway:
  name: "mcpgw-v1"
  blobs_dir: "~/.mcp_gateway/blobs"
  telemetry_path: "~/.mcp_gateway/telemetry.jsonl"
  daemon_socket: "~/.mcp_gateway/daemon.sock"
  default_rpc_timeout: "20s"
  sandbox_timeout: "45s"
  max_output_bytes: 32768
  max_blob_bytes: 20971520
  default_cache_ttl: "10m"

upstream_servers:
  github:
    transport: "stdio"
    mode: "live"
    command: "npx"
    args: ["-y", "@modelcontextprotocol/server-github"]
    env:
      GITHUB_TOKEN: "secret://opq/github_pat"
    idle_timeout: "10m"
    startup_timeout: "25s"
    max_restarts: 5
    cache_ttl: "2m"
    read_only_tools: ["custom_inspect"]
    deny_tools: ["delete_repository"]
    policy: "dry_run_only"
  opq:
    transport: "stdio"
    mode: "live"
    command: ["/usr/local/bin/opq", "mcp"]
    cache_ttl: "0s"

policy:
  read_only: false
  default_action: "allow"
  redact_patterns:
    - "ghp_[A-Za-z0-9]{36}"
`

	m, err := Parse([]byte(v10YAML))
	if err != nil {
		t.Fatalf("Parse v1.0 failed: %v", err)
	}

	if m.Version != "1.0" {
		t.Fatalf("Version = %q, want 1.0", m.Version)
	}
	if m.Gateway.SandboxTimeout.Duration() != 45*time.Second {
		t.Errorf("SandboxTimeout = %v, want 45s", m.Gateway.SandboxTimeout.Duration())
	}
	if m.Gateway.MaxOutputBytes != 32768 {
		t.Errorf("MaxOutputBytes = %d, want 32768", m.Gateway.MaxOutputBytes)
	}
	if m.Gateway.MaxBlobBytes != 20971520 {
		t.Errorf("MaxBlobBytes = %d, want 20971520", m.Gateway.MaxBlobBytes)
	}
	if m.Gateway.DefaultCacheTTL.Duration() != 10*time.Minute {
		t.Errorf("DefaultCacheTTL = %v, want 10m", m.Gateway.DefaultCacheTTL.Duration())
	}

	gh := m.UpstreamServers["github"]
	bin, args := gh.FullCommand()
	if bin != "npx" || !reflect.DeepEqual(args, []string{"-y", "@modelcontextprotocol/server-github"}) {
		t.Errorf("FullCommand() = (%q, %v)", bin, args)
	}
	if gh.Env["GITHUB_TOKEN"] != "secret://opq/github_pat" {
		t.Errorf("secret:// placeholder altered: %q", gh.Env["GITHUB_TOKEN"])
	}
	if gh.EffectiveCacheTTL(m.Gateway.DefaultCacheTTL.Duration()) != 2*time.Minute {
		t.Errorf("github EffectiveCacheTTL = %v, want 2m", gh.EffectiveCacheTTL(m.Gateway.DefaultCacheTTL.Duration()))
	}
	if !reflect.DeepEqual(gh.ReadOnlyTools, []string{"custom_inspect"}) {
		t.Errorf("ReadOnlyTools = %v", gh.ReadOnlyTools)
	}
	if !reflect.DeepEqual(gh.DenyTools, []string{"delete_repository"}) {
		t.Errorf("DenyTools = %v", gh.DenyTools)
	}
	if gh.Policy != "dry_run_only" {
		t.Errorf("Policy = %q, want dry_run_only", gh.Policy)
	}

	// Explicit cache_ttl: "0s" overrides default TTL to disable caching.
	opq := m.UpstreamServers["opq"]
	if opq.EffectiveCacheTTL(m.Gateway.DefaultCacheTTL.Duration()) != 0 {
		t.Errorf("opq EffectiveCacheTTL = %v, want 0", opq.EffectiveCacheTTL(m.Gateway.DefaultCacheTTL.Duration()))
	}

	// Save and reload round-trip preserves secrets & structure.
	outPath := filepath.Join(t.TempDir(), "sub", "manifest.yaml")
	if err := Save(outPath, m); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	rawSaved, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile saved manifest: %v", err)
	}
	if !strings.Contains(string(rawSaved), "secret://opq/github_pat") {
		t.Errorf("saved manifest lost secret:// placeholder")
	}

	reloaded, err := Load(outPath)
	if err != nil {
		t.Fatalf("Load saved manifest failed: %v", err)
	}
	if reloaded.Gateway.Name != "mcpgw-v1" || reloaded.UpstreamServers["github"].Policy != "dry_run_only" {
		t.Errorf("reloaded manifest lost expected fields")
	}
}

func TestVersionDefaultAndLegacyTolerance(t *testing.T) {
	t.Parallel()

	omitted, err := Parse([]byte(`
upstream_servers:
  gh: { transport: stdio, mode: mock }
`))
	if err != nil {
		t.Fatalf("Parse omitted version failed: %v", err)
	}
	if CurrentVersion != "1.0" || omitted.Version != CurrentVersion {
		t.Fatalf("omitted version = %q (CurrentVersion = %q), want 1.0", omitted.Version, CurrentVersion)
	}

	legacy, err := Parse([]byte(`
version: "5.0"
upstream_servers:
  gh: { transport: stdio, mode: mock }
`))
	if err != nil {
		t.Fatalf("Parse legacy 5.0 version failed: %v", err)
	}
	if legacy.Version != "5.0" {
		t.Fatalf("legacy version = %q, want 5.0", legacy.Version)
	}
}

func TestDefaultManifestValid(t *testing.T) {
	m := DefaultManifest()
	if m.Version != CurrentVersion {
		t.Fatalf("DefaultManifest().Version = %q, want %q", m.Version, CurrentVersion)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("DefaultManifest().Validate() failed: %v", err)
	}
	for _, srv := range []string{"github", "linear", "prometheus", "slack", "sre_kb"} {
		if _, ok := m.UpstreamServers[srv]; !ok {
			t.Errorf("DefaultManifest missing server %q", srv)
		}
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "invalid server identifier",
			yaml: `
upstream_servers:
  "bad-server;name": { transport: stdio, mode: mock }
`,
			wantErr: "invalid identifier",
		},
		{
			name: "live stdio without command",
			yaml: `
upstream_servers:
  gh:
    transport: stdio
    mode: live
`,
			wantErr: "requires non-empty command",
		},
		{
			name: "live http without url",
			yaml: `
upstream_servers:
  remote:
    transport: http
    mode: live
`,
			wantErr: "requires non-empty url",
		},
		{
			name: "unsupported server policy",
			yaml: `
upstream_servers:
  gh:
    transport: stdio
    mode: mock
    policy: yolo
`,
			wantErr: "unsupported policy",
		},
		{
			name: "negative server cache_ttl",
			yaml: `
upstream_servers:
  gh:
    transport: stdio
    mode: mock
    cache_ttl: "-5s"
`,
			wantErr: "cache_ttl must be non-negative",
		},
		{
			name: "zero sandbox_timeout",
			yaml: `
gateway:
  sandbox_timeout: "0s"
upstream_servers:
  gh: { transport: stdio, mode: mock }
`,
			wantErr: "sandbox_timeout must be positive",
		},
		{
			name: "non-positive max_output_bytes",
			yaml: `
gateway:
  max_output_bytes: 0
upstream_servers:
  gh: { transport: stdio, mode: mock }
`,
			wantErr: "max_output_bytes must be positive",
		},
		{
			name: "inherit_env entry with a value",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock, inherit_env: ["TOKEN=x"] }
`,
			wantErr: "inherit_env[0]",
		},
		{
			name: "inherit_env entry with a placeholder",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock, inherit_env: ["*", "${TOKEN}"] }
`,
			wantErr: "inherit_env[1]",
		},
		{
			name: "invalid policy.default_action",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock }
policy:
  default_action: bogus
`,
			wantErr: "policy.default_action",
		},
		{
			name: "invalid redact pattern regex",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock }
policy:
  redact_patterns: ["[unclosed"]
`,
			wantErr: "redact_patterns",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestWatcherHotReloadAndInvalidRejection(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "gateway_manifest.yaml")

	initial := DefaultManifest()
	initial.Gateway.Name = "gen-1"
	if err := Save(manifestPath, initial); err != nil {
		t.Fatalf("Save initial: %v", err)
	}

	const debounce = 50 * time.Millisecond
	reloadedCh := make(chan *Manifest, 4)
	var reloadCount atomic.Int32
	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	w, err := NewWatcher(
		manifestPath,
		func(m *Manifest) {
			reloadCount.Add(1)
			reloadedCh <- m
		},
		WithDebounce(debounce),
		WithLogger(logger),
	)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	defer func() {
		if err := w.Close(); err != nil {
			t.Errorf("Watcher.Close: %v", err)
		}
	}()

	// waitReload returns once want is loaded. A slow machine can spread writes and
	// events past the debounce window, so reloads named in stale may come first.
	waitReload := func(want string, stale ...string) {
		t.Helper()
		timeout := time.After(2 * time.Second)
		for {
			select {
			case got := <-reloadedCh:
				if got.Gateway.Name == want {
					return
				}
				if !slices.Contains(stale, got.Gateway.Name) {
					t.Fatalf("reloaded Gateway.Name = %q, want %q", got.Gateway.Name, want)
				}
			case <-timeout:
				t.Fatalf("timed out waiting for reload of %q; logs:\n%s", want, logBuf.String())
			}
		}
	}

	// Trigger two rapid valid saves; debounce should coalesce into a reload with "gen-2b".
	savesStart := time.Now()
	m2a := DefaultManifest()
	m2a.Gateway.Name = "gen-2a"
	if err := Save(manifestPath, m2a); err != nil {
		t.Fatalf("Save gen-2a: %v", err)
	}
	m2b := DefaultManifest()
	m2b.Gateway.Name = "gen-2b"
	if err := Save(manifestPath, m2b); err != nil {
		t.Fatalf("Save gen-2b: %v", err)
	}

	// Coalescing is only guaranteed when both saves fit in one debounce window.
	if time.Since(savesStart) < debounce {
		waitReload("gen-2b")
	} else {
		waitReload("gen-2b", "gen-2a")
	}

	// Write an invalid manifest; callback must NOT fire and watcher must stay alive.
	if err := os.WriteFile(manifestPath, []byte("upstream_servers:\n  \"bad;srv\":\n    mode: live\n"), 0o644); err != nil {
		t.Fatalf("write invalid manifest: %v", err)
	}

	rejectDeadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logBuf.String(), "ignoring invalid manifest reload") {
		if time.Now().After(rejectDeadline) {
			t.Fatalf("timed out waiting for invalid reload warning; logs:\n%s", logBuf.String())
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Subsequent valid save must still reload cleanly.
	m3 := DefaultManifest()
	m3.Gateway.Name = "gen-3"
	if err := Save(manifestPath, m3); err != nil {
		t.Fatalf("Save gen-3: %v", err)
	}

	// Any callback for the invalid manifest would arrive first and fail here.
	waitReload("gen-3", "gen-2b")
}

func TestUnknownKeyRejectionAndLegacyCompat(t *testing.T) {
	t.Parallel()

	// Legacy v3.5 top-level and gateway keys remain whitelisted and parse cleanly.
	const legacyCompatYAML = `
version: "3.5"
gateway:
  name: "legacy-ok"
  vfs_mount_dir: "~/.mcp_gateway/vfs"
  sqlite_db_path: ":memory:"
  pin_tables: ["github_issues"]
  pin_views: ["v_issues"]
  semantic_match: true
  default_rpc_timeout_sec: 12
upstream_servers:
  gh:
    transport: stdio
    mode: mock
virtual_tables:
  t1: {}
precompiled_views:
  v1: "SELECT 1"
dag_actions:
  a1: {}
`
	if _, err := Parse([]byte(legacyCompatYAML)); err != nil {
		t.Fatalf("legacy v3.5 compat YAML should parse cleanly, got: %v", err)
	}

	// Unknown keys fail closed with clear error naming the offending key.
	rejectCases := []struct {
		name    string
		yaml    string
		wantKey string
	}{
		{
			name: "policy deny_servers rejected",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock }
policy:
  deny_servers: ["gh"]
`,
			wantKey: "deny_servers",
		},
		{
			name: "policy deny_tools rejected",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock }
policy:
  deny_tools: ["delete_repo"]
`,
			wantKey: "deny_tools",
		},
		{
			name: "policy read_only_servers rejected",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock }
policy:
  read_only_servers: ["gh"]
`,
			wantKey: "read_only_servers",
		},
		{
			name: "upstream server typo rejected",
			yaml: `
upstream_servers:
  gh:
    transport: stdio
    mode: mock
    max_restart: 2
`,
			wantKey: "max_restart",
		},
		{
			name: "upstream auth unknown key rejected",
			yaml: `
upstream_servers:
  remote:
    transport: http
    mode: mock
    auth:
      type: bearer
      bearer_token: "oops"
`,
			wantKey: "bearer_token",
		},
		{
			name: "gateway unknown key rejected",
			yaml: `
gateway:
  name: "gw"
  unknown_cap: 123
upstream_servers:
  gh: { transport: stdio, mode: mock }
`,
			wantKey: "unknown_cap",
		},
		{
			name: "top-level unknown key rejected",
			yaml: `
polcy:
  read_only: true
upstream_servers:
  gh: { transport: stdio, mode: mock }
`,
			wantKey: "polcy",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error for unknown key %q, got nil", tc.wantKey)
			}
			if !strings.Contains(err.Error(), "unknown") || !strings.Contains(err.Error(), tc.wantKey) {
				t.Errorf("error = %q, want unknown key %q mentioned", err.Error(), tc.wantKey)
			}
		})
	}
}

func TestMaxRestartsZeroMutatingToolsAndResourceCaps(t *testing.T) {
	t.Parallel()

	const rawYAML = `
version: "1.0"
gateway:
  name: "caps-test"
  max_cache_entries: 2500
  max_blob_dir_bytes: 104857600
  max_telemetry_bytes: 10485760
upstream_servers:
  no_restart:
    transport: stdio
    mode: mock
    max_restarts: 0
    mutating_tools: ["get_and_reset", "status_reset"]
  default_restart:
    transport: stdio
    mode: mock
`
	m, err := Parse([]byte(rawYAML))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if m.Gateway.MaxCacheEntries != 2500 {
		t.Errorf("MaxCacheEntries = %d, want 2500", m.Gateway.MaxCacheEntries)
	}
	if m.Gateway.MaxBlobDirBytes != 104857600 {
		t.Errorf("MaxBlobDirBytes = %d, want 104857600", m.Gateway.MaxBlobDirBytes)
	}
	if m.Gateway.MaxTelemetryBytes != 10485760 {
		t.Errorf("MaxTelemetryBytes = %d, want 10485760", m.Gateway.MaxTelemetryBytes)
	}

	nr := m.UpstreamServers["no_restart"]
	if nr.MaxRestarts == nil || *nr.MaxRestarts != 0 {
		t.Fatalf("no_restart.MaxRestarts = %v, want non-nil 0", nr.MaxRestarts)
	}
	if nr.EffectiveMaxRestarts() != 0 {
		t.Errorf("no_restart.EffectiveMaxRestarts() = %d, want 0", nr.EffectiveMaxRestarts())
	}
	if !reflect.DeepEqual(nr.MutatingTools, []string{"get_and_reset", "status_reset"}) {
		t.Errorf("MutatingTools = %v", nr.MutatingTools)
	}

	dr := m.UpstreamServers["default_restart"]
	if dr.MaxRestarts != nil {
		t.Errorf("default_restart.MaxRestarts = %v, want nil", dr.MaxRestarts)
	}
	if dr.EffectiveMaxRestarts() != DefaultMaxRestarts {
		t.Errorf("default_restart.EffectiveMaxRestarts() = %d, want %d", dr.EffectiveMaxRestarts(), DefaultMaxRestarts)
	}

	// Save & Load round-trip must preserve explicit max_restarts: 0 and mutating_tools.
	outPath := filepath.Join(t.TempDir(), "nested", "gateway_manifest.yaml")
	if err := Save(outPath, m); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Verify 0700 parent dir and 0600 file permissions.
	dirInfo, err := os.Stat(filepath.Dir(outPath))
	if err != nil {
		t.Fatalf("stat parent dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("manifest parent dir perm = %04o, want 0700", perm)
	}
	fileInfo, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat manifest file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("manifest file perm = %04o, want 0600", perm)
	}

	reloaded, err := Load(outPath)
	if err != nil {
		t.Fatalf("Load after Save failed: %v", err)
	}
	if got := reloaded.UpstreamServers["no_restart"].EffectiveMaxRestarts(); got != 0 {
		t.Errorf("reloaded no_restart.EffectiveMaxRestarts() = %d, want 0", got)
	}
	if got := reloaded.UpstreamServers["default_restart"].EffectiveMaxRestarts(); got != DefaultMaxRestarts {
		t.Errorf("reloaded default_restart.EffectiveMaxRestarts() = %d, want %d", got, DefaultMaxRestarts)
	}
	if !reflect.DeepEqual(reloaded.UpstreamServers["no_restart"].MutatingTools, []string{"get_and_reset", "status_reset"}) {
		t.Errorf("reloaded MutatingTools = %v", reloaded.UpstreamServers["no_restart"].MutatingTools)
	}

	// Negative max_restarts and zero resource caps must be rejected.
	for _, tc := range []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "negative max_restarts",
			yaml: `
upstream_servers:
  gh: { transport: stdio, mode: mock, max_restarts: -1 }
`,
			wantErr: "max_restarts must be non-negative",
		},
		{
			name: "zero max_cache_entries",
			yaml: `
gateway: { max_cache_entries: 0 }
upstream_servers:
  gh: { transport: stdio, mode: mock }
`,
			wantErr: "max_cache_entries must be positive",
		},
		{
			name: "zero max_blob_dir_bytes",
			yaml: `
gateway: { max_blob_dir_bytes: 0 }
upstream_servers:
  gh: { transport: stdio, mode: mock }
`,
			wantErr: "max_blob_dir_bytes must be positive",
		},
		{
			name: "zero max_telemetry_bytes",
			yaml: `
gateway: { max_telemetry_bytes: 0 }
upstream_servers:
  gh: { transport: stdio, mode: mock }
`,
			wantErr: "max_telemetry_bytes must be positive",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Parse(%s): got %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestAuthGrant(t *testing.T) {
	const yamlFmt = "version: \"1.0\"\nupstream_servers:\n  s:\n    transport: %s\n    url: https://mcp.example/mcp\n    auth: {%s}\n"
	tests := []struct {
		transport, auth string
		wantErr         string
		usesLogin       bool
	}{
		{"http", "type: oauth2, grant: authorization_code", "", true},
		{"http", "type: oauth2, grant: authorization_code, scopes: [read]", "", true},
		{"http", "type: oauth2, grant: client_credentials, client_id: a, token_url: https://x/t", "", false},
		{"http", "type: oauth2, client_id: a, token_url: https://x/t", "", false},
		{"http", "type: oauth2, grant: password", "unsupported auth.grant", false},
		{"http", "type: bearer, grant: authorization_code, token_env: T", "requires auth.type oauth2", false},
		{"sse", "type: oauth2, grant: authorization_code", "requires the http transport", false},
		{"http", "type: oauth2, grant: authorization_code, token_url: https://x/t", "does not accept", false},
		{"http", "type: oauth2, grant: authorization_code, client_id: a, client_secret: '${S}'", "", true},
		{"http", "type: oauth2, grant: authorization_code, client_secret: '${S}'", "requires auth.client_id", false},
		{"http", "type: oauth2, grant: authorization_code, redirect_url: 'http://localhost:3118/callback'", "", true},
		{"http", "type: oauth2, grant: authorization_code, redirect_url: 'http://127.0.0.1:3118'", "", true},
		{"http", "type: oauth2, grant: authorization_code, redirect_url: 'http://localhost/callback'", "must look like", false},
		{"http", "type: oauth2, grant: authorization_code, redirect_url: 'http://0.0.0.0:3118/callback'", "must look like", false},
		{"http", "type: oauth2, grant: authorization_code, redirect_url: 'https://evil.example:3118/callback'", "must look like", false},
		{"http", "type: oauth2, client_id: a, token_url: https://x/t, redirect_url: 'http://localhost:3118/'", "requires auth.grant", false},
	}
	for _, tt := range tests {
		m, err := Parse(fmt.Appendf(nil, yamlFmt, tt.transport, tt.auth))
		if tt.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("%s, %s: error %v, want %q", tt.transport, tt.auth, err, tt.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s, %s: %v", tt.transport, tt.auth, err)
		} else if got := m.UpstreamServers["s"].UsesLogin(); got != tt.usesLogin {
			t.Errorf("%s: UsesLogin = %v", tt.auth, got)
		}
	}
}
