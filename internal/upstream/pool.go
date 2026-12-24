package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/oauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sync/singleflight"
)

const (
	// maxRPCHistory bounds the in-memory RPC ring buffer so long-lived daemons never leak RAM.
	maxRPCHistory = 1000
	// maxListConcurrency bounds concurrent fan-out in ListAllTools/ListAllResources.
	maxListConcurrency = 8
)

var (
	// ErrUnknownServer is returned when an RPC targets an upstream server not present in the pool config.
	ErrUnknownServer = errors.New("upstream: unknown server")

	// ErrPoolClosed is returned when an operation is attempted on a closed Pool.
	ErrPoolClosed = errors.New("upstream: pool is closed")
)

// TransportFactory allows callers and tests to supply a custom mcp.Transport (such as
// mcp.NewInMemoryTransports) instead of spawning a subprocess or dialing HTTP/SSE.
type TransportFactory func(ctx context.Context, server string, cfg manifest.UpstreamServer) (mcp.Transport, error)

// PoolOption configures a Pool created by NewPool.
type PoolOption func(*Pool)

// WithSecretResolver configures the SecretResolver used to expand env vars and auth headers.
func WithSecretResolver(r SecretResolver) PoolOption {
	return func(p *Pool) {
		if r != nil {
			p.resolver = r
		}
	}
}

// WithLogger sets the structured logger for pool diagnostics and child stderr forwarding.
func WithLogger(l *slog.Logger) PoolOption {
	return func(p *Pool) {
		if l != nil {
			p.logger = l
		}
	}
}

// WithMockBackend injects a custom MockBackend (useful for setting tamper/delay/error hooks).
func WithMockBackend(m *MockBackend) PoolOption {
	return func(p *Pool) {
		if m != nil {
			p.mock = m
		}
	}
}

// WithRPCTimeout sets the fallback per-RPC timeout applied when ctx has no deadline.
func WithRPCTimeout(d time.Duration) PoolOption {
	return func(p *Pool) {
		if d > 0 {
			p.rpcTimeout = d
		}
	}
}

// WithTransportFactory overrides live transport creation (ideal for hermetic in-memory tests).
func WithTransportFactory(fn TransportFactory) PoolOption {
	return func(p *Pool) {
		p.transportFactory = fn
	}
}

// WithOnResourceUpdated registers a callback invoked on upstream resources/updated notifications.
func WithOnResourceUpdated(fn func(server, uri string)) PoolOption {
	return func(p *Pool) {
		p.callbacks.OnResourceUpdated = fn
	}
}

// WithOnToolListChanged registers a callback invoked on upstream tools/list_changed notifications.
func WithOnToolListChanged(fn func(server string)) PoolOption {
	return func(p *Pool) {
		p.callbacks.OnToolListChanged = fn
	}
}

// WithReaperInterval sets the background idle-reaper scan cadence.
func WithReaperInterval(d time.Duration) PoolOption {
	return func(p *Pool) {
		if d > 0 {
			p.reaperInterval = d
		}
	}
}

// WithRedactor configures an optional secret redactor applied to forwarded upstream child stderr
// lines and pool diagnostic logs.
func WithRedactor(r StringRedactor) PoolOption {
	return func(p *Pool) {
		if r != nil {
			p.redactor.Store(&redactorHolder{r: r})
		}
	}
}

type redactorHolder struct {
	r StringRedactor
}

type poolRedactor struct {
	p *Pool
}

func (pr poolRedactor) RedactString(s string) string {
	return pr.p.redactString(s)
}

type serverEntry struct {
	cfg            manifest.UpstreamServer
	isMock         bool
	idleTimeout    time.Duration
	startupTimeout time.Duration
	maxRestarts    int
	prefix         string
}

func makeServerEntry(name string, cfg manifest.UpstreamServer) serverEntry {
	cloned := cloneUpstreamConfig(cfg)
	idleTimeout := cloned.IdleTimeout.Duration()
	if idleTimeout <= 0 {
		idleTimeout = manifest.DefaultIdleTimeout
	}
	startupTimeout := cloned.StartupTimeout.Duration()
	if startupTimeout <= 0 {
		startupTimeout = manifest.DefaultStartupTimeout
	}
	maxRestarts := cloned.EffectiveMaxRestarts()
	if maxRestarts < 0 {
		maxRestarts = 0
	}
	return serverEntry{
		cfg:            cloned,
		isMock:         strings.EqualFold(strings.TrimSpace(cloned.Mode), "mock"),
		idleTimeout:    idleTimeout,
		startupTimeout: startupTimeout,
		maxRestarts:    maxRestarts,
		prefix:         name + "__",
	}
}

// Pool manages persistent multiplexed upstream MCP sessions (live stdio/HTTP/SSE and deterministic mock)
// with lazy spawn, per-server singleflight connection establishment, bounded crash reconnect,
// and background idle-timeout reaping.
type Pool struct {
	mu       sync.RWMutex
	servers  map[string]serverEntry
	sessions map[string]*Session
	closed   bool

	sfGroup singleflight.Group

	rpcCount    atomic.Int64
	historyMu   sync.Mutex
	rpcHistory  []string
	historyHead int
	historyLen  int

	mock             *MockBackend
	resolver         SecretResolver
	redactor         atomic.Pointer[redactorHolder]
	logger           *slog.Logger
	rpcTimeout       time.Duration
	transportFactory TransportFactory
	callbacks        SessionCallbacks
	tokens           oauth.TokenCache

	poolCtx        context.Context
	poolCancel     context.CancelFunc
	reaperInterval time.Duration
	stopReaper     chan struct{}
	reaperDone     chan struct{}
	closeOnce      sync.Once
}

// NewPool creates a Pool from server configurations without spawning any upstream processes.
// Upstreams are spawned lazily on first RPC via singleflight.
func NewPool(cfg map[string]manifest.UpstreamServer, opts ...PoolOption) *Pool {
	serversCopy := make(map[string]serverEntry, len(cfg))
	for k, v := range cfg {
		serversCopy[k] = makeServerEntry(k, v)
	}

	poolCtx, poolCancel := context.WithCancel(context.Background())
	p := &Pool{
		servers:        serversCopy,
		sessions:       make(map[string]*Session),
		mock:           NewMockBackend(),
		resolver:       defaultEnvResolver{},
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		rpcTimeout:     manifest.DefaultRPCTimeout,
		poolCtx:        poolCtx,
		poolCancel:     poolCancel,
		reaperInterval: 30 * time.Second,
		stopReaper:     make(chan struct{}),
		reaperDone:     make(chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}

	go p.idleReaperLoop()
	return p
}

// ServersFromManifest converts manifest.Manifest.UpstreamServers (pointer values) into the
// value map expected by NewPool and UpdateServers.
func ServersFromManifest(m *manifest.Manifest) map[string]manifest.UpstreamServer {
	if m == nil {
		return nil
	}
	out := make(map[string]manifest.UpstreamServer, len(m.UpstreamServers))
	for name, srv := range m.UpstreamServers {
		if srv != nil {
			out[name] = cloneUpstreamConfig(*srv)
		}
	}
	return out
}

// Mock returns the underlying deterministic MockBackend for test hooks.
func (p *Pool) Mock() *MockBackend {
	return p.mock
}

// RPCCount returns the cumulative number of upstream RPCs recorded by the pool.
func (p *Pool) RPCCount() int64 {
	return p.rpcCount.Load()
}

// SetRedactor atomically updates the secret redactor applied to upstream stderr forwarding and logs.
func (p *Pool) SetRedactor(r StringRedactor) {
	if r == nil {
		p.redactor.Store(nil)
		return
	}
	p.redactor.Store(&redactorHolder{r: r})
}

func (p *Pool) redactString(s string) string {
	h := p.redactor.Load()
	if h == nil || h.r == nil {
		return s
	}
	return h.r.RedactString(s)
}

// RPCHistory returns a chronological snapshot copy of up to maxRPCHistory (1000) recent RPC calls.
func (p *Pool) RPCHistory() []string {
	p.historyMu.Lock()
	defer p.historyMu.Unlock()
	if p.historyLen == 0 {
		return nil
	}
	cp := make([]string, p.historyLen)
	first := min(p.historyLen, maxRPCHistory-p.historyHead)
	copy(cp, p.rpcHistory[p.historyHead:p.historyHead+first])
	if first < p.historyLen {
		copy(cp[first:], p.rpcHistory[:p.historyLen-first])
	}
	return cp
}

// ActiveSessions returns the sorted names of currently live, connected upstream sessions.
func (p *Pool) ActiveSessions() []string {
	p.mu.RLock()
	names := make([]string, 0, len(p.sessions))
	for name, sess := range p.sessions {
		if sess != nil && sess.Alive() {
			names = append(names, name)
		}
	}
	p.mu.RUnlock()
	sort.Strings(names)
	return names
}

// CallTool invokes a tool on server (mock or live), establishing a persistent session lazily
// via singleflight and reconnecting with bounded exponential backoff on session crash.
func (p *Pool) CallTool(ctx context.Context, server, rawToolName string, args map[string]any) (*mcp.CallToolResult, error) {
	return p.CallToolWithRetry(ctx, server, rawToolName, args, true)
}

// CallToolWithRetry invokes a tool on server (mock or live). When retryable is false (e.g. for
// non-idempotent mutating tools), a crashed session is evicted without retrying the call so
// mutations can never double-execute.
func (p *Pool) CallToolWithRetry(ctx context.Context, server, rawToolName string, args map[string]any, retryable bool) (*mcp.CallToolResult, error) {
	entry, sess, err := p.serverEntryAndSession(server)
	if err != nil {
		return nil, err
	}
	p.recordRPC("tools/call:" + server + ":" + rawToolName)

	if entry.isMock {
		return p.mock.CallTool(ctx, server, rawToolName, args)
	}

	callCtx, cancel := p.withDefaultTimeout(ctx)
	defer cancel()

	// Strip legacy v3.5 "<server>__" namespace prefix before calling live upstream servers.
	liveToolName := stripServerPrefix(entry.prefix, rawToolName)

	var result *mcp.CallToolResult
	err = p.withSessionRetry(callCtx, server, entry, sess, retryable, func(s *Session) error {
		var callErr error
		result, callErr = s.callTool(callCtx, liveToolName, args)
		return callErr
	})
	return result, err
}

// IsMockServer reports whether server is configured in deterministic mock mode.
func (p *Pool) IsMockServer(server string) bool {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return false
	}
	entry, ok := p.servers[server]
	p.mu.RUnlock()
	return ok && entry.isMock
}

func stripServerPrefix(prefix, toolName string) string {
	if len(toolName) > len(prefix) && strings.HasPrefix(toolName, prefix) {
		return toolName[len(prefix):]
	}
	return toolName
}

// ListTools lists tools available on server (mock or live).
func (p *Pool) ListTools(ctx context.Context, server string) ([]*mcp.Tool, error) {
	entry, sess, err := p.serverEntryAndSession(server)
	if err != nil {
		return nil, err
	}
	p.recordRPC("tools/list:" + server)

	if entry.isMock {
		return p.mock.ListTools(server), nil
	}

	callCtx, cancel := p.withDefaultTimeout(ctx)
	defer cancel()

	var tools []*mcp.Tool
	err = p.withSessionRetry(callCtx, server, entry, sess, true, func(s *Session) error {
		var listErr error
		tools, listErr = s.listTools(callCtx)
		return listErr
	})
	return tools, err
}

// ListResources lists resources available on server (mock or live).
func (p *Pool) ListResources(ctx context.Context, server string) ([]*mcp.Resource, error) {
	entry, sess, err := p.serverEntryAndSession(server)
	if err != nil {
		return nil, err
	}
	p.recordRPC("resources/list:" + server)

	if entry.isMock {
		return p.mock.ListResources(server), nil
	}

	callCtx, cancel := p.withDefaultTimeout(ctx)
	defer cancel()

	var resources []*mcp.Resource
	err = p.withSessionRetry(callCtx, server, entry, sess, true, func(s *Session) error {
		var listErr error
		resources, listErr = s.listResources(callCtx)
		return listErr
	})
	return resources, err
}

// ReadResource reads resource bytes and MIME type from server.
func (p *Pool) ReadResource(ctx context.Context, server, uri string) ([]byte, string, error) {
	entry, sess, err := p.serverEntryAndSession(server)
	if err != nil {
		return nil, "", err
	}
	p.recordRPC("resources/read:" + server + ":" + uri)

	if entry.isMock {
		return p.mock.ReadResource(ctx, server, uri)
	}

	callCtx, cancel := p.withDefaultTimeout(ctx)
	defer cancel()

	var data []byte
	var mimeType string
	err = p.withSessionRetry(callCtx, server, entry, sess, true, func(s *Session) error {
		var readErr error
		data, mimeType, readErr = s.readResource(callCtx, uri)
		return readErr
	})
	return data, mimeType, err
}

// ListAllTools aggregates MCP tool catalogs across all configured mock and live servers.
// Unreachable or failing live servers are logged and skipped so partial catalogs remain usable.
func (p *Pool) ListAllTools(ctx context.Context) (map[string][]*mcp.Tool, error) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return nil, ErrPoolClosed
	}
	names := make([]string, 0, len(p.servers))
	liveCount := 0
	for name, entry := range p.servers {
		names = append(names, name)
		if !entry.isMock {
			liveCount++
		}
	}
	p.mu.RUnlock()

	sort.Strings(names)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	out := make(map[string][]*mcp.Tool, len(names))
	if liveCount <= 1 || len(names) <= 1 {
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			tools, err := p.ListTools(ctx, name)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				p.logger.Warn("skipping tool catalog for server", "server", name, "err", p.redactString(err.Error()))
				continue
			}
			out[name] = tools
		}
		return out, nil
	}

	type toolResult struct {
		tools []*mcp.Tool
		err   error
	}
	results := make([]toolResult, len(names))
	sem := make(chan struct{}, min(len(names), maxListConcurrency))
	var wg sync.WaitGroup
loopTools:
	for i, name := range names {
		select {
		case <-ctx.Done():
			break loopTools
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, srvName string) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := ctx.Err(); err != nil {
				results[idx].err = err
				return
			}
			tools, err := p.ListTools(ctx, srvName)
			results[idx] = toolResult{tools: tools, err: err}
		}(i, name)
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for i, name := range names {
		res := results[i]
		if res.err != nil {
			p.logger.Warn("skipping tool catalog for server", "server", name, "err", p.redactString(res.err.Error()))
			continue
		}
		out[name] = res.tools
	}
	return out, nil
}

// ListAllResources aggregates resource metadata across all configured mock and live servers.
// Live servers that do not implement resources/list are gracefully skipped.
func (p *Pool) ListAllResources(ctx context.Context) ([]ResourceMeta, error) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return nil, ErrPoolClosed
	}
	names := make([]string, 0, len(p.servers))
	isMock := make(map[string]bool, len(p.servers))
	liveCount := 0
	for name, entry := range p.servers {
		names = append(names, name)
		isMock[name] = entry.isMock
		if !entry.isMock {
			liveCount++
		}
	}
	p.mu.RUnlock()

	sort.Strings(names)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type resSlot struct {
		metas []ResourceMeta
		err   error
	}
	slots := make([]resSlot, len(names))

	fetchOne := func(idx int, name string) {
		if err := ctx.Err(); err != nil {
			slots[idx].err = err
			return
		}
		if isMock[name] {
			slots[idx].metas = p.mock.ResourceMetas(name)
			return
		}
		resources, err := p.ListResources(ctx, name)
		if err != nil {
			slots[idx].err = err
			return
		}
		list := make([]ResourceMeta, 0, len(resources))
		for _, r := range resources {
			if r == nil || r.URI == "" {
				continue
			}
			rName := strings.TrimSpace(r.Name)
			if rName == "" {
				rName = r.URI
			}
			list = append(list, ResourceMeta{
				Server:      name,
				URI:         r.URI,
				Name:        rName,
				Description: r.Description,
				MimeType:    r.MIMEType,
				SizeBytes:   r.Size,
			})
		}
		slots[idx].metas = list
	}

	if liveCount <= 1 || len(names) <= 1 {
		for i, name := range names {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			fetchOne(i, name)
			if slots[i].err != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	} else {
		sem := make(chan struct{}, min(liveCount, maxListConcurrency))
		var wg sync.WaitGroup
	loopResources:
		for i, name := range names {
			if isMock[name] {
				slots[i].metas = p.mock.ResourceMetas(name)
				continue
			}
			select {
			case <-ctx.Done():
				break loopResources
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(idx int, srvName string) {
				defer wg.Done()
				defer func() { <-sem }()
				fetchOne(idx, srvName)
			}(i, name)
		}
		wg.Wait()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	total := 0
	for i, name := range names {
		if slots[i].err != nil {
			// Many live MCP servers only expose tools and do not implement resources/list.
			p.logger.Debug("skipping live resource catalog for server", "server", name, "err", p.redactString(slots[i].err.Error()))
			continue
		}
		total += len(slots[i].metas)
	}
	if total == 0 {
		return nil, nil
	}
	metas := make([]ResourceMeta, 0, total)
	for i := range slots {
		if slots[i].err == nil && len(slots[i].metas) > 0 {
			metas = append(metas, slots[i].metas...)
		}
	}
	return metas, nil
}

// Ping checks liveness of an upstream server and returns the round-trip latency.
func (p *Pool) Ping(ctx context.Context, server string) (time.Duration, error) {
	entry, sess, err := p.serverEntryAndSession(server)
	if err != nil {
		return 0, err
	}
	p.recordRPC("ping:" + server)

	if entry.isMock {
		return time.Microsecond, nil
	}

	callCtx, cancel := p.withDefaultTimeout(ctx)
	defer cancel()

	var latency time.Duration
	err = p.withSessionRetry(callCtx, server, entry, sess, true, func(s *Session) error {
		var pingErr error
		latency, pingErr = s.ping(callCtx)
		return pingErr
	})
	return latency, err
}

// UpdateServers swaps server configurations atomically (for manifest hot-reload),
// closing active sessions for removed or reconfigured servers while keeping unchanged sessions warm.
func (p *Pool) UpdateServers(cfg map[string]manifest.UpstreamServer) {
	var toClose []*Session

	next := make(map[string]serverEntry, len(cfg))
	for name, srv := range cfg {
		next[name] = makeServerEntry(name, srv)
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}

	for name, sess := range p.sessions {
		newEntry, exists := next[name]
		oldEntry := p.servers[name]
		if !exists || !sameConnectionConfig(oldEntry.cfg, newEntry.cfg) {
			delete(p.sessions, name)
			if sess != nil {
				toClose = append(toClose, sess)
			}
		}
	}
	p.servers = next
	p.mu.Unlock()

	for _, sess := range toClose {
		_ = sess.Close()
	}
}

// Close stops the background idle reaper and cleanly closes all persistent upstream sessions.
func (p *Pool) Close() error {
	var firstErr error
	p.closeOnce.Do(func() {
		p.poolCancel()
		close(p.stopReaper)
		<-p.reaperDone

		p.mu.Lock()
		p.closed = true
		sessions := make([]*Session, 0, len(p.sessions))
		for k, s := range p.sessions {
			if s != nil {
				sessions = append(sessions, s)
			}
			delete(p.sessions, k)
		}
		p.mu.Unlock()

		var wg sync.WaitGroup
		var errMu sync.Mutex
		for _, s := range sessions {
			wg.Add(1)
			go func(sess *Session) {
				defer wg.Done()
				if err := sess.Close(); err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
				}
			}(s)
		}
		wg.Wait()
	})
	return firstErr
}

func (p *Pool) serverEntryAndSession(server string) (serverEntry, *Session, error) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return serverEntry{}, nil, ErrPoolClosed
	}
	entry, ok := p.servers[server]
	if !ok {
		p.mu.RUnlock()
		return serverEntry{}, nil, fmt.Errorf("%w: %q", ErrUnknownServer, server)
	}
	var sess *Session
	if !entry.isMock {
		if s := p.sessions[server]; s != nil && s.Alive() {
			sess = s
		}
	}
	p.mu.RUnlock()
	return entry, sess, nil
}

func (p *Pool) getOrConnect(ctx context.Context, server string) (*Session, error) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return nil, ErrPoolClosed
	}
	if sess, ok := p.sessions[server]; ok && sess != nil && sess.Alive() {
		p.mu.RUnlock()
		return sess, nil
	}
	p.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ch := p.sfGroup.DoChan(server, func() (any, error) {
		p.mu.RLock()
		if p.closed {
			p.mu.RUnlock()
			return nil, ErrPoolClosed
		}
		if sess, ok := p.sessions[server]; ok && sess != nil && sess.Alive() {
			p.mu.RUnlock()
			return sess, nil
		}
		entry, ok := p.servers[server]
		p.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownServer, server)
		}

		// Detach caller cancellation so Caller A cancelling does not abort coalesced Caller B,
		// while still bounding dial by StartupTimeout and cancelling promptly on Pool.Close().
		dialCtx, cancelDial := context.WithTimeout(context.WithoutCancel(ctx), entry.startupTimeout)
		defer cancelDial()
		stopPoolCancel := context.AfterFunc(p.poolCtx, cancelDial)
		defer stopPoolCancel()

		var customTransport mcp.Transport
		if p.transportFactory != nil {
			var tfErr error
			customTransport, tfErr = p.transportFactory(dialCtx, server, entry.cfg)
			if tfErr != nil {
				return nil, fmt.Errorf("upstream %q: transport factory: %w", server, tfErr)
			}
		}

		sess, err := DialSession(dialCtx, server, entry.cfg, p.resolver, p.logger, customTransport, p.callbacks, poolRedactor{p: p}, &p.tokens)
		if err != nil {
			return nil, err
		}

		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = sess.Close()
			return nil, ErrPoolClosed
		}
		old := p.sessions[server]
		p.sessions[server] = sess
		p.mu.Unlock()

		if old != nil && old != sess {
			_ = old.Close()
		}
		return sess, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*Session), nil
	}
}

func (p *Pool) evictSession(server string, target *Session) {
	p.mu.Lock()
	cur := p.sessions[server]
	if cur == target {
		delete(p.sessions, server)
	}
	p.mu.Unlock()
	if target != nil {
		_ = target.Close()
	}
}

func (p *Pool) withSessionRetry(ctx context.Context, server string, entry serverEntry, initialSess *Session, retryable bool, fn func(*Session) error) error {
	maxRestarts := entry.maxRestarts

	var lastErr error
	backoff := 25 * time.Millisecond

	for attempt := 0; attempt <= maxRestarts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var sess *Session
		var err error
		if attempt == 0 && initialSess != nil {
			sess = initialSess
		} else {
			sess, err = p.getOrConnect(ctx, server)
		}
		if err != nil {
			lastErr = err
			if !retryable || attempt == maxRestarts || ctx.Err() != nil || errors.Is(err, ErrPoolClosed) || errors.Is(err, ErrUnknownServer) || errors.Is(err, oauth.ErrLoginRequired) {
				return err
			}
			if !sleepContext(ctx, backoff) {
				return ctx.Err()
			}
			backoff = min(backoff*2, time.Second)
			continue
		}

		err = fn(sess)
		if err == nil {
			return nil
		}
		lastErr = err

		// The SDK reports a session that the server ended before it closes the session.
		alive := sess.Alive() && !errors.Is(err, mcp.ErrSessionMissing)
		if !alive {
			p.evictSession(server, sess)
		}

		// Only reconnect & retry when the operation is retryable AND the session itself died/dropped,
		// never for normal MCP application errors or non-idempotent mutating calls.
		if !retryable || alive || ctx.Err() != nil || attempt == maxRestarts {
			return err
		}

		p.logger.Warn("upstream session died; reconnecting",
			"server", server,
			"attempt", attempt+1,
			"max_restarts", maxRestarts,
			"err", p.redactString(err.Error()),
		)
		if !sleepContext(ctx, backoff) {
			return ctx.Err()
		}
		backoff = min(backoff*2, time.Second)
	}
	return lastErr
}

func (p *Pool) idleReaperLoop() {
	defer close(p.reaperDone)
	ticker := time.NewTicker(p.reaperInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopReaper:
			return
		case now := <-ticker.C:
			p.reapIdleSessions(now)
		}
	}
}

func (p *Pool) reapIdleSessions(now time.Time) {
	type reapedSession struct {
		name    string
		sess    *Session
		idleFor time.Duration
		logIdle bool
	}
	var expired []reapedSession

	p.mu.Lock()
	for name, sess := range p.sessions {
		if sess == nil {
			delete(p.sessions, name)
			continue
		}
		if !sess.Alive() {
			delete(p.sessions, name)
			expired = append(expired, reapedSession{name: name, sess: sess})
			continue
		}
		entry := p.servers[name]
		idleTimeout := entry.idleTimeout
		if idleTimeout <= 0 {
			idleTimeout = manifest.DefaultIdleTimeout
		}
		if idleFor := now.Sub(sess.LastUsed()); idleFor >= idleTimeout {
			delete(p.sessions, name)
			expired = append(expired, reapedSession{
				name:    name,
				sess:    sess,
				idleFor: idleFor,
				logIdle: true,
			})
		}
	}
	p.mu.Unlock()

	for _, item := range expired {
		if item.logIdle {
			p.logger.Info("reaping idle upstream session", "server", item.name, "idle_for", item.idleFor)
		}
		_ = item.sess.Close()
	}
}

func (p *Pool) withDefaultTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline || p.rpcTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, p.rpcTimeout)
}

func (p *Pool) recordRPC(entry string) {
	p.rpcCount.Add(1)
	p.historyMu.Lock()
	if p.rpcHistory == nil {
		p.rpcHistory = make([]string, maxRPCHistory)
	}
	idx := (p.historyHead + p.historyLen) % maxRPCHistory
	p.rpcHistory[idx] = entry
	if p.historyLen < maxRPCHistory {
		p.historyLen++
	} else {
		p.historyHead = (p.historyHead + 1) % maxRPCHistory
	}
	p.historyMu.Unlock()
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func cloneUpstreamConfig(src manifest.UpstreamServer) manifest.UpstreamServer {
	cp := src
	if src.Command != nil {
		cp.Command = append(manifest.CommandList(nil), src.Command...)
	}
	if src.Args != nil {
		cp.Args = append([]string(nil), src.Args...)
	}
	if src.Env != nil {
		cp.Env = make(map[string]string, len(src.Env))
		for k, v := range src.Env {
			cp.Env[k] = v
		}
	}
	cp.InheritEnv = slices.Clone(src.InheritEnv)
	if src.Headers != nil {
		cp.Headers = make(map[string]string, len(src.Headers))
		for k, v := range src.Headers {
			cp.Headers[k] = v
		}
	}
	if src.Auth != nil {
		authCp := *src.Auth
		if src.Auth.Scopes != nil {
			authCp.Scopes = append([]string(nil), src.Auth.Scopes...)
		}
		cp.Auth = &authCp
	}
	if src.MaxRestarts != nil {
		mr := *src.MaxRestarts
		cp.MaxRestarts = &mr
	}
	if src.ReadOnlyTools != nil {
		cp.ReadOnlyTools = append([]string(nil), src.ReadOnlyTools...)
	}
	if src.MutatingTools != nil {
		cp.MutatingTools = append([]string(nil), src.MutatingTools...)
	}
	if src.DenyTools != nil {
		cp.DenyTools = append([]string(nil), src.DenyTools...)
	}
	return cp
}

func sameConnectionConfig(a, b manifest.UpstreamServer) bool {
	return a.Transport == b.Transport &&
		a.Mode == b.Mode &&
		a.URL == b.URL &&
		a.BearerTokenEnv == b.BearerTokenEnv &&
		reflect.DeepEqual(a.Command, b.Command) &&
		reflect.DeepEqual(a.Args, b.Args) &&
		reflect.DeepEqual(a.Env, b.Env) &&
		slices.Equal(a.InheritEnv, b.InheritEnv) &&
		reflect.DeepEqual(a.Headers, b.Headers) &&
		reflect.DeepEqual(a.Auth, b.Auth)
}
