package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/blobs"
	"github.com/coreaiutils/mcp-gateway/internal/cache"
	"github.com/coreaiutils/mcp-gateway/internal/index"
	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/coreaiutils/mcp-gateway/internal/telemetry"
	"github.com/coreaiutils/mcp-gateway/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	segjson "github.com/segmentio/encoding/json"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

const (
	defaultSearchLimit     = 10
	maxSearchLimit         = 50
	defaultIndexParallel   = 8
	maxSandboxTimeoutMS    = 300_000
	defaultOffloadPreview  = 2048
	defaultOfflineCooldown = 30 * time.Second
)

// Option customizes a Gateway created via NewGateway.
type Option func(*gatewayOptions)

type gatewayOptions struct {
	logger          *slog.Logger
	poolOpts        []upstream.PoolOption
	cacheOpts       []cache.Option
	globalReadOnly  bool
	secretResolver  upstream.SecretResolver
	telemetryStore  *telemetry.Store
	offlineCooldown time.Duration
}

// WithLogger configures the structured logger (must write to stderr or io.Discard, never stdout).
func WithLogger(l *slog.Logger) Option {
	return func(o *gatewayOptions) {
		if l != nil {
			o.logger = l
		}
	}
}

// WithPoolOptions appends upstream.PoolOption overrides (e.g., WithTransportFactory, WithMockBackend).
func WithPoolOptions(opts ...upstream.PoolOption) Option {
	return func(o *gatewayOptions) {
		o.poolOpts = append(o.poolOpts, opts...)
	}
}

// WithCacheOptions appends cache.Option overrides (e.g., WithClock for deterministic TTL tests).
func WithCacheOptions(opts ...cache.Option) Option {
	return func(o *gatewayOptions) {
		o.cacheOpts = append(o.cacheOpts, opts...)
	}
}

// WithGlobalReadOnly enforces global read-only mode, blocking all non-dry-run mutating tool calls.
func WithGlobalReadOnly(readOnly bool) Option {
	return func(o *gatewayOptions) {
		o.globalReadOnly = readOnly
	}
}

// WithSecretResolver overrides the secret resolver passed to the upstream pool.
func WithSecretResolver(r upstream.SecretResolver) Option {
	return func(o *gatewayOptions) {
		if r != nil {
			o.secretResolver = r
		}
	}
}

// WithTelemetryStore injects a pre-opened telemetry store instead of opening manifest.Gateway.TelemetryPath.
func WithTelemetryStore(store *telemetry.Store) Option {
	return func(o *gatewayOptions) {
		if store != nil {
			o.telemetryStore = store
		}
	}
}

// WithOfflineCooldown overrides the negative-cache cooldown duration before SearchTools
// re-dials a previously unreachable upstream server (defaults to 30s).
func WithOfflineCooldown(d time.Duration) Option {
	return func(o *gatewayOptions) {
		if d > 0 {
			o.offlineCooldown = d
		}
	}
}

// SearchToolsRequest specifies parameters for Gateway.SearchTools.
type SearchToolsRequest struct {
	Query            string `json:"query" jsonschema:"Search query or '*' to browse."`
	Server           string `json:"server,omitempty" jsonschema:"Optional server filter."`
	Limit            int    `json:"limit,omitempty" jsonschema:"Max hits (default 10)."`
	IncludeResources bool   `json:"include_resources,omitempty" jsonschema:"Also include MCP resources."`
}

const truncatedToolsNote = "Tools marked truncated omit input_schema and part of the description. " +
	"Before calling one, search for its full_name to get both."

// SearchToolsResult is the compact discovery payload returned by Gateway.SearchTools.
type SearchToolsResult struct {
	Query      string            `json:"query"`
	Server     string            `json:"server,omitempty"`
	Note       string            `json:"note,omitempty"`
	Tools      []index.SearchHit `json:"tools"`
	Resources  []index.SearchHit `json:"resources,omitempty"`
	Warnings   []string          `json:"warnings,omitempty"`
	IndexStats index.IndexStats  `json:"index_stats"`
	WallMS     float64           `json:"wall_ms"`
}

// ExecuteRequest specifies parameters for Gateway.Execute.
type ExecuteRequest struct {
	Code          string `json:"code" jsonschema:"JS program calling mcp.<server>.<tool>(args) or mcp.parallel(specs)."`
	DryRun        bool   `json:"dry_run,omitempty" jsonschema:"Preview mutations without calling upstreams."`
	TimeoutMS     int    `json:"timeout_ms,omitempty" jsonschema:"Optional timeout in ms."`
	ForceReadOnly bool   `json:"-"` // Server-enforced per-session read-only override; never exposed in JSON/MCP schema.
}

// DryRunCall describes a mutating tool call intercepted while dry_run=true.
type DryRunCall struct {
	Server string         `json:"server"`
	Tool   string         `json:"tool"`
	Args   map[string]any `json:"args,omitempty"`
}

// ExecuteResult is the structured execution payload returned by Gateway.Execute.
type ExecuteResult struct {
	Result             any          `json:"result"`
	Logs               []string     `json:"logs,omitempty"`
	Offloaded          bool         `json:"offloaded,omitempty"`
	DryRun             bool         `json:"dry_run,omitempty"`
	DryRunCalls        []DryRunCall `json:"dry_run_calls,omitempty"`
	UpstreamRPCs       int          `json:"upstream_rpcs"`
	CacheHits          int          `json:"cache_hits"`
	BlobOffloads       int          `json:"blob_offloads"`
	InvalidatedServers []string     `json:"invalidated_servers,omitempty"`
	WallMS             float64      `json:"wall_ms"`

	// rawResultJSON caches the Context Firewall's pre-marshaled JSON bytes for Result
	// so MarshalJSON splices them verbatim without re-marshaling Result.
	rawResultJSON json.RawMessage
}

// MarshalJSON encodes ExecuteResult using segmentio/encoding/json, splicing pre-marshaled
// Context Firewall bytes verbatim when available so server/go-sdk never re-marshal Result.
func (r ExecuteResult) MarshalJSON() ([]byte, error) {
	rawRes := r.rawResultJSON
	if len(rawRes) == 0 {
		var err error
		rawRes, err = segjson.Marshal(r.Result)
		if err != nil {
			return nil, err
		}
	}

	buf := make([]byte, 0, len(rawRes)+160)
	buf = append(buf, `{"result":`...)
	buf = append(buf, rawRes...)

	if len(r.Logs) > 0 {
		buf = append(buf, `,"logs":`...)
		var err error
		buf, err = segjson.Append(buf, r.Logs, segjson.EscapeHTML)
		if err != nil {
			return nil, err
		}
	}
	if r.Offloaded {
		buf = append(buf, `,"offloaded":true`...)
	}
	if r.DryRun {
		buf = append(buf, `,"dry_run":true`...)
	}
	if len(r.DryRunCalls) > 0 {
		buf = append(buf, `,"dry_run_calls":`...)
		var err error
		buf, err = segjson.Append(buf, r.DryRunCalls, segjson.EscapeHTML|segjson.SortMapKeys)
		if err != nil {
			return nil, err
		}
	}
	buf = append(buf, `,"upstream_rpcs":`...)
	buf = strconv.AppendInt(buf, int64(r.UpstreamRPCs), 10)
	buf = append(buf, `,"cache_hits":`...)
	buf = strconv.AppendInt(buf, int64(r.CacheHits), 10)
	buf = append(buf, `,"blob_offloads":`...)
	buf = strconv.AppendInt(buf, int64(r.BlobOffloads), 10)

	if len(r.InvalidatedServers) > 0 {
		buf = append(buf, `,"invalidated_servers":`...)
		var err error
		buf, err = segjson.Append(buf, r.InvalidatedServers, segjson.EscapeHTML)
		if err != nil {
			return nil, err
		}
	}
	buf = append(buf, `,"wall_ms":`...)
	var err error
	buf, err = segjson.Append(buf, r.WallMS, 0)
	if err != nil {
		return nil, err
	}
	buf = append(buf, '}')
	return buf, nil
}

type offlineFailure struct {
	failedAt time.Time
	reason   string
}

type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string    { return e.msg }
func (e *redactedError) Unwrap() error    { return e.err }
func (e *redactedError) IsRedacted() bool { return true }

var _ policy.RedactedError = (*redactedError)(nil)

// serverEntry stores pre-normalized, immutable per-server config inside gatewaySnapshot.
type serverEntry struct {
	cfg         manifest.UpstreamServer
	isMock      bool
	cacheTTL    time.Duration
	mutatingSet map[string]struct{}
	readOnlySet map[string]struct{}
}

// gatewaySnapshot is an immutable config/policy/redactor/server-map snapshot swapped
// atomically on NewGateway and ReloadManifest so hot-path reads require zero locks.
type gatewaySnapshot struct {
	manifest          *manifest.Manifest
	policy            *policy.Engine
	redactor          *policy.Redactor
	servers           map[string]*serverEntry
	serversLower      map[string]string
	sortedServers     []string
	mockServers       []string
	effectiveReadOnly bool
	maxOutputBytes    int
	sandboxTimeout    time.Duration
	rpcTimeout        time.Duration
	defaultCacheTTL   time.Duration
}

func buildGatewaySnapshot(
	m *manifest.Manifest,
	pol *policy.Engine,
	redactor *policy.Redactor,
	cliReadOnly bool,
) *gatewaySnapshot {
	maxOut := m.Gateway.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = manifest.DefaultMaxOutputBytes
	}
	sandboxTimeout := m.Gateway.SandboxTimeout.Duration()
	if sandboxTimeout <= 0 {
		sandboxTimeout = manifest.DefaultSandboxTimeout
	}
	defaultTTL := m.Gateway.DefaultCacheTTL.Duration()

	n := len(m.UpstreamServers)
	servers := make(map[string]*serverEntry, n)
	serversLower := make(map[string]string, n)
	sortedServers := make([]string, 0, n)
	var mockServers []string

	for name, srv := range m.UpstreamServers {
		if srv == nil {
			continue
		}
		isMock := strings.EqualFold(strings.TrimSpace(srv.Mode), "mock")
		entry := &serverEntry{
			cfg:      *srv,
			isMock:   isMock,
			cacheTTL: srv.EffectiveCacheTTL(defaultTTL),
		}
		if len(srv.MutatingTools) > 0 {
			set := make(map[string]struct{}, len(srv.MutatingTools))
			for _, t := range srv.MutatingTools {
				if norm := normalizeToolOverrideName(name, t); norm != "" {
					set[norm] = struct{}{}
				}
			}
			entry.mutatingSet = set
		}
		if len(srv.ReadOnlyTools) > 0 {
			set := make(map[string]struct{}, len(srv.ReadOnlyTools))
			for _, t := range srv.ReadOnlyTools {
				if norm := normalizeToolOverrideName(name, t); norm != "" {
					set[norm] = struct{}{}
				}
			}
			entry.readOnlySet = set
		}
		servers[name] = entry
		serversLower[strings.ToLower(name)] = name
		sortedServers = append(sortedServers, name)
		if isMock {
			mockServers = append(mockServers, name)
		}
	}
	sort.Strings(sortedServers)
	sort.Strings(mockServers)

	return &gatewaySnapshot{
		manifest:          m,
		policy:            pol,
		redactor:          redactor,
		servers:           servers,
		serversLower:      serversLower,
		sortedServers:     sortedServers,
		mockServers:       mockServers,
		effectiveReadOnly: cliReadOnly || pol.IsReadOnly(),
		maxOutputBytes:    maxOut,
		sandboxTimeout:    sandboxTimeout,
		rpcTimeout:        m.Gateway.EffectiveRPCTimeout(),
		defaultCacheTTL:   defaultTTL,
	}
}

func (s *gatewaySnapshot) targetServersForSearch(serverFilter string) ([]string, error) {
	if serverFilter != "" {
		if _, ok := s.servers[serverFilter]; ok {
			return []string{serverFilter}, nil
		}
		if canon, ok := s.serversLower[strings.ToLower(serverFilter)]; ok {
			return []string{canon}, nil
		}
		return nil, fmt.Errorf("%w: %q", upstream.ErrUnknownServer, serverFilter)
	}
	return s.sortedServers, nil
}

// Gateway is the core Code-Mode MCP runtime uniting lazy upstream multiplexing,
// BM25 tool discovery, isolated goja JavaScript execution, TTL response caching,
// SHA-256 blob offloading, policy authorization, secret redaction, and telemetry.
type Gateway struct {
	snap atomic.Pointer[gatewaySnapshot]

	pool            *upstream.Pool
	cache           *cache.ResponseCache
	blobs           *blobs.Store
	index           *index.Index
	telemetry       *telemetry.Store
	ownsTelemetry   bool
	logger          *slog.Logger
	cliReadOnly     bool // CLI/option --read-only override; kept separate from manifest policy.read_only
	offlineCooldown time.Duration

	// Hot-path atomic guards eliminating global mutex acquisition in steady state.
	offlineCount    atomic.Int32
	allToolsIndexed atomic.Bool
	allResIndexed   atomic.Bool

	// Goja bytecode program cache & lazily-activated single-use virgin VM reservoir.
	progCache programCache
	vmRes     *vmReservoir

	// mu protects only mutable indexing/cooldown state and serializes ReloadManifest updates.
	mu             sync.RWMutex
	indexedServers map[string]bool
	indexedRes     map[string]bool
	offlineServers map[string]offlineFailure
	indexSF        singleflight.Group
	resIndexSF     singleflight.Group
	closeOnce      sync.Once
}

// NewGateway initializes a Code-Mode Gateway from m without spawning any live upstream
// subprocesses. Mock servers are bootstrapped into the in-memory index immediately;
// live servers are discovered and connected lazily on demand via singleflight.
func NewGateway(ctx context.Context, m *manifest.Manifest, opts ...Option) (*Gateway, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cfg := gatewayOptions{
		logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		secretResolver:  policy.NewSecretResolver(),
		offlineCooldown: defaultOfflineCooldown,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	var cloned *manifest.Manifest
	if m == nil {
		cloned = manifest.DefaultManifest()
	} else {
		cloned = cloneManifest(m)
		cloned.ApplyDefaults()
		if err := cloned.Validate(); err != nil {
			return nil, fmt.Errorf("sandbox: invalid manifest: %w", err)
		}
	}

	polEngine := policy.NewEngine(cloned.Policy)
	redactor, err := policy.NewRedactor(cloned.Policy.RedactPatterns)
	if err != nil {
		return nil, fmt.Errorf("sandbox: compile redactor: %w", err)
	}

	blobStore, err := blobs.NewStoreWithLimit(cloned.Gateway.BlobsDir, cloned.Gateway.MaxBlobBytes, cloned.Gateway.MaxBlobDirBytes)
	if err != nil {
		return nil, fmt.Errorf("sandbox: init blob store: %w", err)
	}

	telStore := cfg.telemetryStore
	ownsTel := false
	if telStore == nil {
		telStore, err = telemetry.OpenWithMaxBytes(cloned.Gateway.TelemetryPath, cloned.Gateway.MaxTelemetryBytes)
		if err != nil {
			return nil, fmt.Errorf("sandbox: open telemetry store: %w", err)
		}
		ownsTel = true
	}

	cacheOpts := make([]cache.Option, 0, len(cfg.cacheOpts)+1)
	cacheOpts = append(cacheOpts, cache.WithMaxEntries(cloned.Gateway.MaxCacheEntries))
	cacheOpts = append(cacheOpts, cfg.cacheOpts...)
	respCache := cache.NewResponseCache(cacheOpts...)
	idx := index.New()
	idx.ConfigureFromManifest(cloned)

	initialSnap := buildGatewaySnapshot(cloned, polEngine, redactor, cfg.globalReadOnly)

	gw := &Gateway{
		cache:           respCache,
		blobs:           blobStore,
		index:           idx,
		telemetry:       telStore,
		ownsTelemetry:   ownsTel,
		logger:          cfg.logger,
		cliReadOnly:     cfg.globalReadOnly,
		offlineCooldown: cfg.offlineCooldown,
		vmRes:           newVMReservoir(),
		indexedServers:  make(map[string]bool, len(initialSnap.servers)),
		indexedRes:      make(map[string]bool, len(initialSnap.servers)),
		offlineServers:  make(map[string]offlineFailure),
	}
	gw.snap.Store(initialSnap)

	poolOpts := make([]upstream.PoolOption, 0, len(cfg.poolOpts)+6)
	poolOpts = append(poolOpts,
		upstream.WithLogger(cfg.logger),
		upstream.WithRPCTimeout(cloned.Gateway.EffectiveRPCTimeout()),
		upstream.WithSecretResolver(cfg.secretResolver),
		upstream.WithRedactor(redactor),
		upstream.WithOnToolListChanged(func(server string) {
			gw.invalidateServerIndex(server)
		}),
		upstream.WithOnResourceUpdated(func(server, _ string) {
			gw.cache.InvalidateServer(server)
		}),
	)
	poolOpts = append(poolOpts, cfg.poolOpts...)

	gw.pool = upstream.NewPool(upstream.ServersFromManifest(cloned), poolOpts...)

	// Bootstrap deterministic mock servers into the index immediately (zero live spawns, zero RPCs).
	gw.bootstrapMockServers(initialSnap)

	return gw, nil
}

// bootstrapMockServers populates the BM25 index for all mock servers in snap without holding g.mu
// during index writes, then updates indexed server bookkeeping briefly under g.mu.
func (g *Gateway) bootstrapMockServers(snap *gatewaySnapshot) {
	if snap == nil || g.pool == nil {
		return
	}
	mock := g.pool.Mock()
	bootstrapped := make([]string, 0, len(snap.mockServers))
	for _, name := range snap.mockServers {
		if tools := mock.ListTools(name); len(tools) > 0 {
			g.index.UpsertServerTools(name, tools)
		}
		if resources := mock.ListResources(name); len(resources) > 0 {
			g.index.UpsertServerResources(name, resources)
		}
		bootstrapped = append(bootstrapped, name)
	}

	g.mu.Lock()
	curSnap := g.snap.Load()
	for _, name := range bootstrapped {
		if _, exists := curSnap.servers[name]; exists {
			g.indexedServers[name] = true
			g.indexedRes[name] = true
		}
	}
	g.recomputeAllIndexedLocked(curSnap)
	g.mu.Unlock()
}

func (g *Gateway) recomputeAllIndexedLocked(snap *gatewaySnapshot) {
	if snap == nil {
		snap = g.snap.Load()
	}
	allTools := true
	allRes := true
	for name := range snap.servers {
		if !g.indexedServers[name] {
			allTools = false
		}
		if !g.indexedRes[name] {
			allRes = false
		}
		if !allTools && !allRes {
			break
		}
	}
	g.allToolsIndexed.Store(allTools)
	g.allResIndexed.Store(allRes)
}

func (g *Gateway) invalidateServerIndex(server string) {
	g.mu.Lock()
	delete(g.indexedServers, server)
	delete(g.indexedRes, server)
	if _, ok := g.offlineServers[server]; ok {
		delete(g.offlineServers, server)
		g.offlineCount.Store(int32(len(g.offlineServers)))
	}
	g.recomputeAllIndexedLocked(g.snap.Load())
	g.mu.Unlock()
}

// ResourceVersion returns a monotonically increasing catalog version counter from the index.
func (g *Gateway) ResourceVersion() uint64 {
	if g == nil || g.index == nil {
		return 0
	}
	return g.index.Version()
}

// RedactString scrubs known secret patterns from s using the active policy redactor.
func (g *Gateway) RedactString(s string) string {
	snap := g.snap.Load()
	if snap == nil || snap.redactor == nil {
		return s
	}
	return snap.redactor.RedactString(s)
}

func (g *Gateway) redactError(err error) error {
	if err == nil {
		return nil
	}
	// Only skip re-redacting when the outermost error directly carries RedactedError,
	// never via errors.As, so newly wrapped outer messages are always scrubbed.
	if re, ok := err.(policy.RedactedError); ok && re.IsRedacted() {
		return err
	}
	orig := err.Error()
	redacted := g.RedactString(orig)
	return &redactedError{msg: redacted, err: err}
}

func (g *Gateway) clearOfflineCooldown(server string) {
	if g.offlineCount.Load() == 0 {
		return
	}
	g.mu.Lock()
	if _, ok := g.offlineServers[server]; ok {
		delete(g.offlineServers, server)
		g.offlineCount.Store(int32(len(g.offlineServers)))
	}
	g.mu.Unlock()
}

func (g *Gateway) checkOfflineCooldown(server string, now time.Time) (string, bool) {
	if g.offlineCount.Load() == 0 || g.offlineCooldown <= 0 {
		return "", false
	}
	g.mu.RLock()
	fail, ok := g.offlineServers[server]
	g.mu.RUnlock()
	if !ok {
		return "", false
	}
	if now.Sub(fail.failedAt) < g.offlineCooldown {
		return fail.reason, true
	}
	return "", false
}

func (g *Gateway) recordOfflineFailure(server string, err error) string {
	reason := g.RedactString(err.Error())
	g.mu.Lock()
	g.offlineServers[server] = offlineFailure{
		failedAt: time.Now(),
		reason:   reason,
	}
	g.offlineCount.Store(int32(len(g.offlineServers)))
	g.mu.Unlock()
	return reason
}

// SearchTools lazily indexes matching live upstream servers concurrently (tolerating unreachable
// servers cleanly with warnings) and ranks matching tools/resources using pure-Go BM25.
func (g *Gateway) SearchTools(ctx context.Context, req SearchToolsRequest) (*SearchToolsResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()

	limit := req.Limit
	if limit <= 0 {
		limit = defaultSearchLimit
	}
	if limit > maxSearchLimit {
		limit = maxSearchLimit
	}

	snap := g.snap.Load()
	serverFilter := strings.TrimSpace(req.Server)
	targets, err := snap.targetServersForSearch(serverFilter)
	if err != nil {
		redactedErr := g.redactError(err)
		g.recordTelemetry(ctx, "search_tools", elapsedMS(start), 0, 0, 0, redactedErr)
		return nil, redactedErr
	}

	var warnings []string

	// Lock-free fast path when every target server is already indexed.
	needIndexCheck := true
	if serverFilter == "" {
		if !req.IncludeResources && g.allToolsIndexed.Load() {
			needIndexCheck = false
		} else if req.IncludeResources && g.allToolsIndexed.Load() && g.allResIndexed.Load() {
			needIndexCheck = false
		}
	}

	if needIndexCheck {
		if serverFilter != "" && g.offlineCount.Load() > 0 {
			// Explicit server filter clears cooldown so the caller can probe/recover immediately.
			g.clearOfflineCooldown(targets[0])
		}

		var pending []string
		g.mu.RLock()
		for _, name := range targets {
			if !g.indexedServers[name] || (req.IncludeResources && !g.indexedRes[name]) {
				pending = append(pending, name)
			}
		}
		g.mu.RUnlock()

		if len(pending) > 0 {
			now := time.Now()
			indexOne := func(callCtx context.Context, name string) (string, error) {
				if serverFilter == "" {
					if reason, inCooldown := g.checkOfflineCooldown(name, now); inCooldown {
						return fmt.Sprintf("server %q tools unavailable (cached offline): %s", name, reason), nil
					}
				}
				if idxErr := g.EnsureServerIndexed(callCtx, name); idxErr != nil {
					if ctx.Err() != nil {
						return "", ctx.Err()
					}
					reason := g.recordOfflineFailure(name, idxErr)
					g.logger.Warn("lazy tool indexing failed for server", "server", name, "err", reason)
					return fmt.Sprintf("server %q tools unavailable: %s", name, reason), nil
				}
				g.clearOfflineCooldown(name)
				if req.IncludeResources {
					if resErr := g.ensureServerResourcesIndexed(callCtx, name); resErr != nil {
						if ctx.Err() != nil {
							return "", ctx.Err()
						}
						g.logger.Debug("lazy resource indexing skipped for server", "server", name, "err", g.RedactString(resErr.Error()))
					}
				}
				return "", nil
			}

			if len(pending) == 1 {
				warn, idxErr := indexOne(ctx, pending[0])
				if idxErr != nil {
					redactedErr := g.redactError(idxErr)
					g.recordTelemetry(ctx, "search_tools", elapsedMS(start), 0, 0, 0, redactedErr)
					return nil, redactedErr
				}
				if warn != "" {
					warnings = append(warnings, warn)
				}
			} else {
				var warnMu sync.Mutex
				eg, egCtx := errgroup.WithContext(ctx)
				eg.SetLimit(defaultIndexParallel)
				for _, srvName := range pending {
					name := srvName
					eg.Go(func() error {
						warn, idxErr := indexOne(egCtx, name)
						if idxErr != nil {
							return idxErr
						}
						if warn != "" {
							warnMu.Lock()
							warnings = append(warnings, warn)
							warnMu.Unlock()
						}
						return nil
					})
				}
				if err := eg.Wait(); err != nil {
					redactedErr := g.redactError(err)
					g.recordTelemetry(ctx, "search_tools", elapsedMS(start), 0, 0, 0, redactedErr)
					return nil, redactedErr
				}
				if len(warnings) > 1 {
					sort.Strings(warnings)
				}
			}
		}
	}

	stats := g.index.Stats()
	var (
		toolHits     []index.SearchHit
		resourceHits []index.SearchHit
	)
	exactHit, exact := g.index.FindByFullName(targets, strings.TrimSpace(req.Query))
	if exact {
		toolHits = []index.SearchHit{exactHit}
	} else if !req.IncludeResources {
		rawHits := g.index.SearchFiltered(req.Query, serverFilter, limit, false)
		if len(rawHits) == 0 {
			toolHits = []index.SearchHit{}
		} else {
			toolHits = rawHits
		}
	} else {
		fetchLimit := max(limit*2, limit+stats.Resources)
		rawHits := g.index.SearchFiltered(req.Query, serverFilter, fetchLimit, true)
		toolHits = make([]index.SearchHit, 0, min(limit, len(rawHits)))
		for _, h := range rawHits {
			switch h.Kind {
			case "tool":
				if len(toolHits) < limit {
					toolHits = append(toolHits, h)
				}
			case "resource":
				if len(resourceHits) < limit {
					resourceHits = append(resourceHits, h)
				}
			}
		}
	}

	var note string
	if !exact {
		for i := range toolHits {
			if toolHits[i].Truncate() {
				note = truncatedToolsNote
			}
		}
	}

	wallMS := elapsedMS(start)
	res := &SearchToolsResult{
		Query:      req.Query,
		Server:     serverFilter,
		Note:       note,
		Tools:      toolHits,
		Resources:  resourceHits,
		Warnings:   warnings,
		IndexStats: stats,
		WallMS:     wallMS,
	}

	g.recordTelemetry(ctx, "search_tools", wallMS, 0, 0, 0, nil)
	return res, nil
}

// EnsureServerIndexed discovers a server's tools through the shared lazy index.
func (g *Gateway) EnsureServerIndexed(ctx context.Context, server string) error {
	if g.allToolsIndexed.Load() {
		if _, exists := g.snap.Load().servers[server]; exists {
			return nil
		}
	}
	g.mu.RLock()
	if g.indexedServers[server] {
		g.mu.RUnlock()
		return nil
	}
	g.mu.RUnlock()

	if _, exists := g.snap.Load().servers[server]; !exists {
		return fmt.Errorf("%w: %q", upstream.ErrUnknownServer, server)
	}

	_, err := cache.Share(ctx, &g.indexSF, server, func() (struct{}, error) {
		g.mu.RLock()
		if g.indexedServers[server] {
			g.mu.RUnlock()
			return struct{}{}, nil
		}
		g.mu.RUnlock()

		tools, listErr := g.pool.ListTools(ctx, server)
		if listErr != nil {
			return struct{}{}, listErr
		}

		g.index.UpsertServerTools(server, tools)
		g.mu.Lock()
		curSnap := g.snap.Load()
		if _, exists := curSnap.servers[server]; exists {
			g.indexedServers[server] = true
		}
		g.recomputeAllIndexedLocked(curSnap)
		g.mu.Unlock()
		return struct{}{}, nil
	})
	return err
}

func (g *Gateway) ensureServerResourcesIndexed(ctx context.Context, server string) error {
	if g.allResIndexed.Load() {
		if _, exists := g.snap.Load().servers[server]; exists {
			return nil
		}
	}
	g.mu.RLock()
	if g.indexedRes[server] {
		g.mu.RUnlock()
		return nil
	}
	g.mu.RUnlock()

	if _, exists := g.snap.Load().servers[server]; !exists {
		return fmt.Errorf("%w: %q", upstream.ErrUnknownServer, server)
	}

	_, err := cache.Share(ctx, &g.resIndexSF, server, func() (struct{}, error) {
		g.mu.RLock()
		if g.indexedRes[server] {
			g.mu.RUnlock()
			return struct{}{}, nil
		}
		g.mu.RUnlock()

		resources, listErr := g.pool.ListResources(ctx, server)
		if listErr != nil {
			return struct{}{}, listErr
		}

		g.index.UpsertServerResources(server, resources)
		g.mu.Lock()
		curSnap := g.snap.Load()
		if _, exists := curSnap.servers[server]; exists {
			g.indexedRes[server] = true
		}
		g.recomputeAllIndexedLocked(curSnap)
		g.mu.Unlock()
		return struct{}{}, nil
	})
	return err
}

// ReloadManifest hot-reloads manifest configuration atomically without dropping unchanged
// live upstream sessions or cached blobs.
func (g *Gateway) ReloadManifest(ctx context.Context, next *manifest.Manifest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if next == nil {
		return errors.New("sandbox: nil manifest")
	}

	cloned := cloneManifest(next)
	cloned.ApplyDefaults()
	if err := cloned.Validate(); err != nil {
		return fmt.Errorf("sandbox: invalid manifest on reload: %w", err)
	}

	polEngine := policy.NewEngine(cloned.Policy)
	redactor, err := policy.NewRedactor(cloned.Policy.RedactPatterns)
	if err != nil {
		return fmt.Errorf("sandbox: compile redactor on reload: %w", err)
	}

	newSnap := buildGatewaySnapshot(cloned, polEngine, redactor, g.cliReadOnly)

	g.mu.Lock()
	old := g.snap.Load().manifest

	var removed []string
	for name := range old.UpstreamServers {
		if _, ok := cloned.UpstreamServers[name]; !ok {
			removed = append(removed, name)
		}
	}

	// Clear fast-path flags before publishing newSnap so concurrent SearchTools never
	// observes newSnap with stale all-indexed flags.
	g.allToolsIndexed.Store(false)
	g.allResIndexed.Store(false)
	clear(g.offlineServers)
	g.offlineCount.Store(0)

	for _, name := range removed {
		delete(g.indexedServers, name)
		delete(g.indexedRes, name)
	}
	// Re-index servers whose mode/transport/command/url changed.
	for name, srv := range cloned.UpstreamServers {
		oldSrv := old.UpstreamServers[name]
		if oldSrv == nil || srv == nil || !sameServerSpec(oldSrv, srv) {
			delete(g.indexedServers, name)
			delete(g.indexedRes, name)
		}
	}

	g.snap.Store(newSnap)
	g.recomputeAllIndexedLocked(newSnap)
	g.mu.Unlock()

	g.pool.SetRedactor(redactor)
	g.pool.UpdateServers(upstream.ServersFromManifest(cloned))
	g.index.ConfigureFromManifest(cloned)

	for _, name := range removed {
		g.index.RemoveServer(name)
		g.cache.InvalidateServer(name)
	}

	// Bootstrap mock servers outside g.mu.Lock().
	g.bootstrapMockServers(newSnap)

	return nil
}

func sameServerSpec(a, b *manifest.UpstreamServer) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Mode != b.Mode || a.Transport != b.Transport || a.URL != b.URL {
		return false
	}
	binA, argsA := a.FullCommand()
	binB, argsB := b.FullCommand()
	if binA != binB || len(argsA) != len(argsB) {
		return false
	}
	for i := range argsA {
		if argsA[i] != argsB[i] {
			return false
		}
	}
	return true
}

// ListResources returns all currently indexed MCP resources without eagerly spawning live servers.
func (g *Gateway) ListResources(ctx context.Context) ([]upstream.ResourceMeta, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	indexed := g.index.AllResources()
	if len(indexed) == 0 {
		return []upstream.ResourceMeta{}, nil
	}

	mockMetas := g.pool.Mock().ResourceMetas("")
	var mockDigest map[string]upstream.ResourceMeta
	if len(mockMetas) > 0 {
		mockDigest = make(map[string]upstream.ResourceMeta, len(mockMetas))
		for _, m := range mockMetas {
			mockDigest[m.Server+"\x00"+m.URI] = m
		}
	}

	out := make([]upstream.ResourceMeta, 0, len(indexed))
	for _, r := range indexed {
		meta := upstream.ResourceMeta{
			Server:      r.Server,
			URI:         r.URI,
			Name:        r.Name,
			Description: r.Description,
			MimeType:    r.MimeType,
		}
		if mockDigest != nil {
			if mm, ok := mockDigest[r.Server+"\x00"+r.URI]; ok {
				meta.SHA256 = mm.SHA256
				meta.SizeBytes = mm.SizeBytes
			}
		}
		out = append(out, meta)
	}
	return out, nil
}

// ReadResource reads either a content-addressed blob ("blob://<relPath>") via SHA-256-verified
// blobs.Store, or an upstream MCP resource by URI.
func (g *Gateway) ReadResource(ctx context.Context, uri string) ([]byte, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmed := strings.TrimSpace(uri)
	if trimmed == "" {
		return nil, "", upstream.ErrUnknownResource
	}

	if strings.HasPrefix(trimmed, "blob://") {
		relPath := strings.TrimPrefix(trimmed, "blob://")
		data, ref, err := g.blobs.Read(relPath)
		if err != nil {
			return nil, "", g.redactError(err)
		}
		return data, ref.MimeType, nil
	}

	// Look up owning server in the index in O(1).
	if r, ok := g.index.GetResourceByURI(trimmed); ok {
		data, mt, err := g.pool.ReadResource(ctx, r.Server, trimmed)
		if err != nil {
			return nil, "", g.redactError(err)
		}
		return data, mt, nil
	}

	// Fallback: check configured mock servers (pre-sorted in immutable snapshot).
	snap := g.snap.Load()
	for _, name := range snap.mockServers {
		if data, mt, err := g.pool.ReadResource(ctx, name, trimmed); err == nil {
			return data, mt, nil
		}
	}

	return nil, "", g.redactError(fmt.Errorf("%w: %s", upstream.ErrUnknownResource, trimmed))
}

// SearchToolsDescription returns the strictly O(1) MCP tool description for search_tools.
func (g *Gateway) SearchToolsDescription() string {
	return index.BuildSearchToolsDescription()
}

// ExecuteDescription returns the strictly O(1) MCP tool description for execute.
func (g *Gateway) ExecuteDescription() string {
	return index.BuildExecuteDescription()
}

var (
	gatewaySchemaOnce   sync.Once
	gatewaySchemaTokens int
)

func cachedGatewaySchemaTokens() int {
	gatewaySchemaOnce.Do(func() {
		destructiveTrue := true
		gwTools := []*mcp.Tool{
			{
				Name:        "search_tools",
				Description: index.BuildSearchToolsDescription(),
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query":             map[string]any{"type": "string", "description": "Search query or '*' to browse."},
						"server":            map[string]any{"type": "string", "description": "Optional server filter."},
						"limit":             map[string]any{"type": "integer", "description": "Max hits (default 10)."},
						"include_resources": map[string]any{"type": "boolean", "description": "Also include MCP resources."},
					},
					"required": []string{"query"},
				},
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			{
				Name:        "execute",
				Description: index.BuildExecuteDescription(),
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"code":       map[string]any{"type": "string", "description": "JS program calling mcp.<server>.<tool>(args) or mcp.parallel(specs)."},
						"dry_run":    map[string]any{"type": "boolean", "description": "Preview mutations without calling upstreams."},
						"timeout_ms": map[string]any{"type": "integer", "description": "Optional timeout in ms."},
					},
					"required": []string{"code"},
				},
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &destructiveTrue},
			},
		}
		if rawGW, err := segjson.Marshal(gwTools); err == nil {
			gatewaySchemaTokens = (len(rawGW) + 3) / 4
		}
	})
	return gatewaySchemaTokens
}

// EstimateTokenFootprint estimates classic upstream tool schema tokens (from indexed tools)
// versus mcpgw's strictly O(1) 2-tool surface in O(1) time with zero allocations.
func (g *Gateway) EstimateTokenFootprint() (classicTokens, gatewayTokens int) {
	gatewayTokens = cachedGatewaySchemaTokens()
	if g != nil && g.index != nil {
		if classicBytes := g.index.ClassicSchemaBytes(); classicBytes > 0 {
			classicTokens = (classicBytes + 3) / 4
		}
	}
	return classicTokens, gatewayTokens
}

func (g *Gateway) recordTelemetry(ctx context.Context, tool string, wallMS float64, rpcs, cacheHits, blobOffloads int, err error) {
	if g.telemetry == nil {
		return
	}
	classicTok, gwTok := g.EstimateTokenFootprint()
	ev := telemetry.Event{
		Timestamp:           time.Now().UTC(),
		Tool:                tool,
		WallMS:              wallMS,
		UpstreamRPCs:        rpcs,
		CacheHits:           cacheHits,
		BlobOffloads:        blobOffloads,
		ClassicSchemaTokens: classicTok,
		GatewaySchemaTokens: gwTok,
	}
	if err != nil {
		if re, ok := err.(policy.RedactedError); ok && re.IsRedacted() {
			ev.Error = err.Error()
		} else {
			ev.Error = g.RedactString(err.Error())
		}
	}
	_ = g.telemetry.Record(ctx, ev)
}

// Pool returns the underlying persistent upstream connection pool.
func (g *Gateway) Pool() *upstream.Pool { return g.pool }

// Cache returns the read-only TTL response cache.
func (g *Gateway) Cache() *cache.ResponseCache { return g.cache }

// Blobs returns the SHA-256-verified content-addressed blob store.
func (g *Gateway) Blobs() *blobs.Store { return g.blobs }

// Index returns the pure-Go BM25 tool & resource index.
func (g *Gateway) Index() *index.Index { return g.index }

// Policy returns the active tool authorization policy engine.
func (g *Gateway) Policy() *policy.Engine {
	return g.snap.Load().policy
}

// Telemetry returns the append-only JSONL telemetry store.
func (g *Gateway) Telemetry() *telemetry.Store { return g.telemetry }

// Manifest returns a snapshot of the active gateway manifest.
func (g *Gateway) Manifest() *manifest.Manifest {
	return g.snap.Load().manifest
}

// GlobalReadOnly reports whether global read-only mode is enforced.
func (g *Gateway) GlobalReadOnly() bool {
	return g.snap.Load().effectiveReadOnly
}

// Close shuts down the VM reservoir, upstream pool, and owned telemetry store cleanly.
func (g *Gateway) Close() error {
	var closeErr error
	g.closeOnce.Do(func() {
		if g.vmRes != nil {
			g.vmRes.close()
		}
		var errs []error
		if g.pool != nil {
			if err := g.pool.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if g.ownsTelemetry && g.telemetry != nil {
			if err := g.telemetry.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		closeErr = errors.Join(errs...)
	})
	return closeErr
}

func (g *Gateway) effectiveSandboxTimeout(snap *gatewaySnapshot, reqTimeoutMS int) time.Duration {
	if reqTimeoutMS > 0 {
		if reqTimeoutMS > maxSandboxTimeoutMS {
			reqTimeoutMS = maxSandboxTimeoutMS
		}
		return time.Duration(reqTimeoutMS) * time.Millisecond
	}
	return snap.sandboxTimeout
}

// callTimeout returns the limit for each upstream call of a program that may run for timeout,
// or 0 for no limit. Asking for more than the usual time means that a slow call is expected.
func (s *gatewaySnapshot) callTimeout(timeout time.Duration) time.Duration {
	if timeout > s.sandboxTimeout {
		return 0
	}
	return s.rpcTimeout
}

func cloneManifest(src *manifest.Manifest) *manifest.Manifest {
	if src == nil {
		return nil
	}
	cp := *src
	if src.UpstreamServers != nil {
		cp.UpstreamServers = make(map[string]*manifest.UpstreamServer, len(src.UpstreamServers))
		for k, v := range src.UpstreamServers {
			if v == nil {
				continue
			}
			srvCopy := *v
			if len(v.Command) > 0 {
				srvCopy.Command = append(manifest.CommandList(nil), v.Command...)
			}
			if len(v.Args) > 0 {
				srvCopy.Args = append([]string(nil), v.Args...)
			}
			if len(v.Env) > 0 {
				srvCopy.Env = make(map[string]string, len(v.Env))
				for ek, ev := range v.Env {
					srvCopy.Env[ek] = ev
				}
			}
			srvCopy.InheritEnv = slices.Clone(v.InheritEnv)
			if len(v.Headers) > 0 {
				srvCopy.Headers = make(map[string]string, len(v.Headers))
				for hk, hv := range v.Headers {
					srvCopy.Headers[hk] = hv
				}
			}
			if v.Auth != nil {
				authCopy := *v.Auth
				if len(v.Auth.Scopes) > 0 {
					authCopy.Scopes = append([]string(nil), v.Auth.Scopes...)
				}
				srvCopy.Auth = &authCopy
			}
			if v.MaxRestarts != nil {
				mr := *v.MaxRestarts
				srvCopy.MaxRestarts = &mr
			}
			if len(v.ReadOnlyTools) > 0 {
				srvCopy.ReadOnlyTools = append([]string(nil), v.ReadOnlyTools...)
			}
			if len(v.MutatingTools) > 0 {
				srvCopy.MutatingTools = append([]string(nil), v.MutatingTools...)
			}
			if len(v.DenyTools) > 0 {
				srvCopy.DenyTools = append([]string(nil), v.DenyTools...)
			}
			cp.UpstreamServers[k] = &srvCopy
		}
	}
	if len(src.Policy.RedactPatterns) > 0 {
		cp.Policy.RedactPatterns = append([]string(nil), src.Policy.RedactPatterns...)
	}
	return &cp
}

func elapsedMS(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
