package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coreaiutils/mcp-gateway/internal/blobs"
	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/coreaiutils/mcp-gateway/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// ServerName is the default MCP implementation name advertised during initialize.
	ServerName = "mcpgw"

	// ToolSearchTools is the BM25 tool/resource discovery tool exposed on the MCP surface.
	ToolSearchTools = "search_tools"
	// ToolExecute is the sandboxed JavaScript execution tool exposed on the MCP surface.
	ToolExecute = "execute"

	blobURITemplate = "blob://{+path}"
)

// ServerVersion is the version advertised during initialize and --version. It defaults to the
// module version recorded by the Go toolchain, or "devel" when there is none.
// Override at build time via -ldflags "-X github.com/coreaiutils/mcp-gateway/internal/server.ServerVersion=<ver>".
var ServerVersion string

// The linker flag only works on a variable without a computed initializer, so the default is set here.
func init() {
	if ServerVersion != "" {
		return
	}
	ServerVersion = "devel"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		ServerVersion = strings.TrimPrefix(info.Main.Version, "v")
	}
}

// Option customizes a GatewayServer constructed with New.
type Option func(*GatewayServer)

// WithLogger sets the structured logger for server diagnostics (must write to stderr, never stdout).
func WithLogger(l *slog.Logger) Option {
	return func(g *GatewayServer) {
		if l != nil {
			g.logger = l
		}
	}
}

// WithServerInfo overrides the MCP implementation name and version advertised during initialize.
func WithServerInfo(name, version string) Option {
	return func(g *GatewayServer) {
		if strings.TrimSpace(name) != "" {
			g.name = strings.TrimSpace(name)
		}
		if strings.TrimSpace(version) != "" {
			g.version = strings.TrimSpace(version)
		}
	}
}

// ServerOptions customizes an individual *mcp.Server session created from GatewayServer.
type ServerOptions struct {
	// ForceReadOnly enforces read-only mode on every execute call for this MCP server session
	// without affecting sibling sessions sharing the same Gateway.
	ForceReadOnly bool
}

type managedServer struct {
	srv           *mcp.Server
	opts          ServerOptions
	syncedVersion atomic.Uint64 // stores gateway.ResourceVersion()+1 once synced (0 = unsynced)
	mu            sync.Mutex
	resourceURIs  map[string]struct{}
}

// GatewayServer binds a shared *sandbox.Gateway to one or more MCP 2025-06-18 server
// instances exposing strictly 2 O(1) Code-Mode tools (search_tools, execute) plus
// resources/list and resources/read.
type GatewayServer struct {
	gateway        *sandbox.Gateway
	logger         *slog.Logger
	name           string
	version        string
	schemaCache    *mcp.SchemaCache
	toolsListCache atomic.Pointer[mcp.ListToolsResult]

	mu      sync.Mutex
	servers map[*managedServer]struct{}
}

// New constructs a GatewayServer over gw.
func New(gw *sandbox.Gateway, opts ...Option) *GatewayServer {
	name := ServerName
	if gw != nil && gw.Manifest() != nil && strings.TrimSpace(gw.Manifest().Gateway.Name) != "" {
		name = strings.TrimSpace(gw.Manifest().Gateway.Name)
	}
	s := &GatewayServer{
		gateway:     gw,
		logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		name:        name,
		version:     ServerVersion,
		schemaCache: mcp.NewSchemaCache(),
		servers:     make(map[*managedServer]struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Gateway returns the underlying shared Code-Mode sandbox Gateway.
func (g *GatewayServer) Gateway() *sandbox.Gateway { return g.gateway }

// NewMCPServer constructs a fresh *mcp.Server sharing g's Gateway, upstream pool,
// BM25 index, response cache, and SHA-256 blob store.
func (g *GatewayServer) NewMCPServer(ctx context.Context) (*mcp.Server, func()) {
	return g.NewMCPServerWithOptions(ctx, ServerOptions{})
}

// NewMCPServerWithOptions constructs a fresh *mcp.Server with per-session options
// (such as ForceReadOnly for companion read-only UDS sockets) sharing g's core state.
func (g *GatewayServer) NewMCPServerWithOptions(ctx context.Context, opts ServerOptions) (*mcp.Server, func()) {
	if ctx == nil {
		ctx = context.Background()
	}

	srv := mcp.NewServer(
		&mcp.Implementation{
			Name:    g.name,
			Version: g.version,
		},
		&mcp.ServerOptions{
			Logger:      slog.New(sdkLogHandler{g.logger.Handler()}),
			SchemaCache: g.schemaCache,
			Capabilities: &mcp.ServerCapabilities{
				Tools: &mcp.ToolCapabilities{
					ListChanged: true,
				},
				Resources: &mcp.ResourceCapabilities{
					ListChanged: true,
				},
			},
		},
	)

	ms := &managedServer{
		srv:          srv,
		opts:         opts,
		resourceURIs: make(map[string]struct{}),
	}

	g.registerTools(srv, opts)
	g.registerResourceTemplate(srv)
	if err := g.syncManagedResources(ctx, ms); err != nil {
		g.logger.Warn("initial resource catalog sync failed", "err", g.redactString(err.Error()))
	}

	// Keep resources/list synchronized with lazily indexed resources or manifest reloads,
	// and serve tools/list from a pre-marshaled O(1) cache to avoid per-call jsonschema marshaling.
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(reqCtx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case "resources/list":
				if err := g.syncManagedResources(reqCtx, ms); err != nil {
					g.logger.Warn("refresh resources before resources/list failed", "err", g.redactString(err.Error()))
				}
			case "tools/list":
				if listReq, ok := req.(*mcp.ListToolsRequest); ok && (listReq.Params == nil || listReq.Params.Cursor == "") {
					// The SDK annotates the returned result in place, so each call gets its own copy.
					if cached := g.toolsListCache.Load(); cached != nil {
						return new(*cached), nil
					}
					res, err := next(reqCtx, method, req)
					if err != nil {
						return nil, err
					}
					if ltr, ok := res.(*mcp.ListToolsResult); ok && ltr != nil && ltr.NextCursor == "" && len(ltr.Meta) == 0 {
						cached := cloneToolsListWithRawSchemas(ltr)
						g.toolsListCache.Store(cached)
						return new(*cached), nil
					}
					return res, nil
				}
			}
			return next(reqCtx, method, req)
		}
	})

	g.mu.Lock()
	g.servers[ms] = struct{}{}
	g.mu.Unlock()

	cleanup := func() {
		g.mu.Lock()
		delete(g.servers, ms)
		g.mu.Unlock()
	}
	return srv, cleanup
}

// ServeStdio serves MCP JSON-RPC 2.0 over os.Stdin/os.Stdout using mcp.StdioTransport.
func (g *GatewayServer) ServeStdio(ctx context.Context) error {
	return g.ServeTransport(ctx, &mcp.StdioTransport{})
}

// ServeTransport runs a dedicated *mcp.Server session over t sharing g's core state.
func (g *GatewayServer) ServeTransport(ctx context.Context, t mcp.Transport) error {
	return g.ServeTransportWithOptions(ctx, t, ServerOptions{})
}

// ServeTransportWithOptions runs a dedicated *mcp.Server session with per-session options over t.
func (g *GatewayServer) ServeTransportWithOptions(ctx context.Context, t mcp.Transport, opts ServerOptions) error {
	srv, cleanup := g.NewMCPServerWithOptions(ctx, opts)
	defer cleanup()
	return srv.Run(ctx, t)
}

// Refresh re-registers tools and synchronizes indexed resources across all active
// MCP server instances after a manifest reload.
func (g *GatewayServer) Refresh(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	g.mu.Lock()
	snapshot := make([]*managedServer, 0, len(g.servers))
	for ms := range g.servers {
		snapshot = append(snapshot, ms)
	}
	g.mu.Unlock()

	g.toolsListCache.Store(nil)
	for _, ms := range snapshot {
		g.registerTools(ms.srv, ms.opts)
		ms.syncedVersion.Store(0)
		if err := g.syncManagedResources(ctx, ms); err != nil {
			g.logger.Warn("refresh managed server resources failed", "err", g.redactString(err.Error()))
		}
	}
	g.toolsListCache.Store(nil)
}

func cloneToolsListWithRawSchemas(ltr *mcp.ListToolsResult) *mcp.ListToolsResult {
	tools := make([]*mcp.Tool, len(ltr.Tools))
	for i, t := range ltr.Tools {
		if t == nil {
			continue
		}
		cp := *t
		if t.InputSchema != nil {
			if raw, err := json.Marshal(t.InputSchema); err == nil {
				cp.InputSchema = json.RawMessage(raw)
			}
		}
		if t.OutputSchema != nil {
			if raw, err := json.Marshal(t.OutputSchema); err == nil {
				cp.OutputSchema = json.RawMessage(raw)
			}
		}
		tools[i] = &cp
	}
	// The result is rebuilt here to swap in pre-marshaled schemas, which means it
	// never passes through the SDK's cache normalization again. Carry the
	// Cacheable decision over so cacheScope stays a valid enum value (SEP-2549
	// requires "public" | "private"; an empty string is rejected by strict
	// clients) and any ttlMs set by ServerOptions.SetCacheable survives.
	return &mcp.ListToolsResult{
		Cacheable: ltr.Cacheable,
		Tools:     tools,
	}
}

func (g *GatewayServer) redactString(s string) string {
	if g.gateway == nil {
		return s
	}
	return g.gateway.RedactString(s)
}

type redactedError interface {
	IsRedacted() bool
}

func (g *GatewayServer) redactError(err error) error {
	if err == nil {
		return nil
	}
	if re, ok := err.(redactedError); ok && re.IsRedacted() {
		return err
	}
	orig := err.Error()
	redacted := g.redactString(orig)
	if redacted == orig {
		return err
	}
	return errors.New(redacted)
}

func (g *GatewayServer) registerTools(srv *mcp.Server, opts ServerOptions) {
	searchDesc := g.gateway.SearchToolsDescription()
	execDesc := g.gateway.ExecuteDescription()

	destructiveTrue := true

	// Out type is `any` deliberately so go-sdk omits verbose outputSchema and keeps
	// tools/list strictly O(1) (~350-450 tokens).
	mcp.AddTool(srv, &mcp.Tool{
		Name:        ToolSearchTools,
		Description: searchDesc,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:   true,
			IdempotentHint: true,
		},
	}, g.handleSearchTools)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        ToolExecute,
		Description: execDesc,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: &destructiveTrue,
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest, in sandbox.ExecuteRequest) (*mcp.CallToolResult, any, error) {
		return g.handleExecute(ctx, req, in, opts.ForceReadOnly)
	})
}

func (g *GatewayServer) handleSearchTools(
	ctx context.Context,
	_ *mcp.CallToolRequest,
	in sandbox.SearchToolsRequest,
) (*mcp.CallToolResult, any, error) {
	if g.gateway == nil {
		return nil, nil, errors.New("server: nil gateway")
	}

	res, err := g.gateway.SearchTools(ctx, in)
	if err != nil {
		return nil, nil, g.redactError(err)
	}

	// Returning (nil, res, nil) lets go-sdk marshal res once into both StructuredContent
	// and TextContent instead of marshaling twice.
	return nil, res, nil
}

func (g *GatewayServer) handleExecute(
	ctx context.Context,
	_ *mcp.CallToolRequest,
	in sandbox.ExecuteRequest,
	forceReadOnly bool,
) (*mcp.CallToolResult, any, error) {
	if g.gateway == nil {
		return nil, nil, errors.New("server: nil gateway")
	}

	res, err := g.gateway.ExecuteWithReadOnly(ctx, in, forceReadOnly)
	if err != nil {
		return nil, nil, g.redactError(err)
	}

	// Returning (nil, res, nil) lets go-sdk marshal res once (via ExecuteResult.MarshalJSON)
	// into both StructuredContent and TextContent.
	return nil, res, nil
}

func (g *GatewayServer) registerResourceTemplate(srv *mcp.Server) {
	srv.AddResourceTemplate(&mcp.ResourceTemplate{
		Name:        "mcpgw-blobs",
		Title:       "Gateway Content-Addressed Blobs",
		Description: "Read SHA-256-verified offloaded blobs by relative blob path.",
		URITemplate: blobURITemplate,
	}, g.handleReadResource)
}

func (g *GatewayServer) handleReadResource(
	ctx context.Context,
	req *mcp.ReadResourceRequest,
) (*mcp.ReadResourceResult, error) {
	if g.gateway == nil {
		return nil, errors.New("server: nil gateway")
	}
	uri := ""
	if req != nil && req.Params != nil {
		uri = strings.TrimSpace(req.Params.URI)
	}
	if uri == "" {
		return nil, mcp.ResourceNotFoundError("")
	}

	data, mimeType, err := g.gateway.ReadResource(ctx, uri)
	if err != nil {
		if errors.Is(err, upstream.ErrUnknownResource) || errors.Is(err, blobs.ErrNotFound) {
			return nil, mcp.ResourceNotFoundError(g.redactString(uri))
		}
		return nil, g.redactError(err)
	}

	rc := &mcp.ResourceContents{
		URI:      uri,
		MIMEType: mimeType,
	}
	if isTextContent(mimeType, data) {
		rc.Text = string(data)
	} else {
		rc.Blob = data
	}

	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{rc},
	}, nil
}

func isTextContent(mimeType string, data []byte) bool {
	mt := mimeType
	if idx := strings.IndexByte(mt, ';'); idx >= 0 {
		mt = mt[:idx]
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	if strings.HasPrefix(mt, "text/") ||
		mt == "application/json" ||
		mt == "application/yaml" ||
		mt == "application/xml" ||
		mt == "application/javascript" ||
		strings.HasSuffix(mt, "+json") ||
		strings.HasSuffix(mt, "+xml") {
		return true
	}
	if strings.HasPrefix(mt, "image/") ||
		strings.HasPrefix(mt, "audio/") ||
		strings.HasPrefix(mt, "video/") ||
		mt == "application/pdf" ||
		mt == "application/octet-stream" {
		return false
	}
	return utf8.Valid(data)
}

func (g *GatewayServer) syncManagedResources(ctx context.Context, ms *managedServer) error {
	if g.gateway == nil {
		return nil
	}

	// O(1) lock-free fast path when resource catalog version is unchanged since last sync.
	ver := g.gateway.ResourceVersion()
	if ms.syncedVersion.Load() == ver+1 {
		return nil
	}

	ms.mu.Lock()
	defer ms.mu.Unlock()

	ver = g.gateway.ResourceVersion()
	if ms.syncedVersion.Load() == ver+1 {
		return nil
	}

	metas, err := g.gateway.ListResources(ctx)
	if err != nil {
		return err
	}

	desired := make(map[string]upstream.ResourceMeta, len(metas))
	for _, m := range metas {
		uri := strings.TrimSpace(m.URI)
		if uri == "" {
			continue
		}
		desired[uri] = m
	}

	var toRemove []string
	for existingURI := range ms.resourceURIs {
		if _, ok := desired[existingURI]; !ok {
			toRemove = append(toRemove, existingURI)
		}
	}
	if len(toRemove) > 0 {
		ms.srv.RemoveResources(toRemove...)
		for _, uri := range toRemove {
			delete(ms.resourceURIs, uri)
		}
	}

	var toAdd []string
	for uri := range desired {
		if _, exists := ms.resourceURIs[uri]; !exists {
			toAdd = append(toAdd, uri)
		}
	}
	if len(toAdd) > 0 {
		sort.Strings(toAdd)
		for _, uri := range toAdd {
			m := desired[uri]
			name := strings.TrimSpace(m.Name)
			if name == "" {
				name = uri
			}
			ms.srv.AddResource(&mcp.Resource{
				URI:         uri,
				Name:        name,
				Title:       m.Server + ": " + name,
				Description: m.Description,
				MIMEType:    m.MimeType,
				Size:        m.SizeBytes,
			}, g.handleReadResource)
			ms.resourceURIs[uri] = struct{}{}
		}
	}

	ms.syncedVersion.Store(ver + 1)
	return nil
}

// SelfTestStep records the result of a single JSON-RPC 2.0 step in RunSelfTest.
type SelfTestStep struct {
	Name       string  `json:"name"`
	Passed     bool    `json:"passed"`
	DurationMS float64 `json:"duration_ms"`
	Detail     string  `json:"detail"`
}

// SelfTestReport summarizes the 5-request end-to-end Code-Mode MCP JSON-RPC 2.0 self-test.
type SelfTestReport struct {
	Passed                bool           `json:"passed"`
	ServerName            string         `json:"server_name"`
	ServerVersion         string         `json:"server_version"`
	ProtocolVersion       string         `json:"protocol_version"`
	ToolCount             int            `json:"tool_count"`
	Tools                 []string       `json:"tools"`
	ToolsListBytes        int            `json:"tools_list_bytes"`
	ToolsListTokens       int            `json:"tools_list_tokens"`
	SearchHits            int            `json:"search_hits"`
	CacheHitVerified      bool           `json:"cache_hit_verified"`
	InvalidatedServers    []string       `json:"invalidated_servers"`
	SiblingCachePreserved bool           `json:"sibling_cache_preserved"`
	BlobsPreserved        bool           `json:"blobs_preserved"`
	TotalDurationMS       float64        `json:"total_duration_ms"`
	Steps                 []SelfTestStep `json:"steps"`
}

// RunSelfTest executes a complete 5-step MCP JSON-RPC 2.0 end-to-end verification
// over in-memory transports:
//  1. initialize
//  2. tools/list (asserts strictly 2 O(1) tools: execute and search_tools)
//  3. tools/call search_tools (BM25 discovery returning compact TS stubs)
//  4. tools/call execute (mcp.parallel + JS filtering + warm cache hit verification)
//  5. tools/call execute mutation with surgical per-server invalidation preserving sibling server & blobs
func RunSelfTest(ctx context.Context, m *manifest.Manifest) (*SelfTestReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	totalStart := time.Now()
	report := &SelfTestReport{}

	tmpDir, err := os.MkdirTemp("", "mcpgw-selftest-*")
	if err != nil {
		return nil, fmt.Errorf("selftest: create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	var testManifest *manifest.Manifest
	if m == nil {
		testManifest = manifest.DefaultManifest()
	} else {
		cp := *m
		testManifest = &cp
	}
	testManifest.Gateway.BlobsDir = filepath.Join(tmpDir, "blobs")
	testManifest.Gateway.TelemetryPath = ":memory:"
	testManifest.Gateway.DaemonSocket = filepath.Join(tmpDir, "d.sock")

	gw, err := sandbox.NewGateway(ctx, testManifest)
	if err != nil {
		return nil, fmt.Errorf("selftest: init sandbox gateway: %w", err)
	}
	defer gw.Close()

	// Seed a blob to prove surgical mutation invalidation preserves blobs untouched.
	seedBlob, err := gw.Blobs().Put("text/plain", []byte("selftest-immutable-blob"))
	if err != nil {
		return nil, fmt.Errorf("selftest: seed blob: %w", err)
	}

	mcpSrv := New(gw)
	srv, cleanup := mcpSrv.NewMCPServer(ctx)
	defer cleanup()

	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()

	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.Run(srvCtx, serverTransport)
	}()

	// Step 1: initialize
	stepStart := time.Now()
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "mcpgw-selftest-client",
		Version: ServerVersion,
	}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		cancelSrv()
		<-srvErrCh
		return report, fmt.Errorf("selftest step 1 (initialize): %w", err)
	}
	defer func() {
		_ = session.Close()
		cancelSrv()
		<-srvErrCh
	}()

	initRes := session.InitializeResult()
	if initRes != nil {
		report.ProtocolVersion = initRes.ProtocolVersion
		if initRes.ServerInfo != nil {
			report.ServerName = initRes.ServerInfo.Name
			report.ServerVersion = initRes.ServerInfo.Version
		}
	}
	report.Steps = append(report.Steps, SelfTestStep{
		Name:       "initialize",
		Passed:     true,
		DurationMS: elapsedMS(stepStart),
		Detail:     fmt.Sprintf("server=%s@%s protocol=%s", report.ServerName, report.ServerVersion, report.ProtocolVersion),
	})

	// Step 2: tools/list (strictly 2 tools: execute, search_tools)
	stepStart = time.Now()
	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil {
		return report, fmt.Errorf("selftest step 2 (tools/list): %w", err)
	}
	toolNames := make([]string, 0, len(toolsRes.Tools))
	for _, t := range toolsRes.Tools {
		toolNames = append(toolNames, t.Name)
	}
	sort.Strings(toolNames)
	rawTools, _ := json.Marshal(toolsRes.Tools)
	report.ToolCount = len(toolNames)
	report.Tools = toolNames
	report.ToolsListBytes = len(rawTools)
	report.ToolsListTokens = (len(rawTools) + 3) / 4

	if len(toolNames) != 2 || toolNames[0] != ToolExecute || toolNames[1] != ToolSearchTools {
		report.Steps = append(report.Steps, SelfTestStep{
			Name:       "tools/list",
			Passed:     false,
			DurationMS: elapsedMS(stepStart),
			Detail:     fmt.Sprintf("expected [execute search_tools], got %v", toolNames),
		})
		return report, fmt.Errorf("selftest step 2 (tools/list): expected [execute search_tools], got %v", toolNames)
	}
	report.Steps = append(report.Steps, SelfTestStep{
		Name:       "tools/list",
		Passed:     true,
		DurationMS: elapsedMS(stepStart),
		Detail:     fmt.Sprintf("2 tools (%v), %d bytes (~%d tokens)", toolNames, report.ToolsListBytes, report.ToolsListTokens),
	})

	// Step 3: tools/call search_tools
	stepStart = time.Now()
	searchCallRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: ToolSearchTools,
		Arguments: map[string]any{
			"query":             "github linear issues tasks",
			"limit":             10,
			"include_resources": true,
		},
	})
	if err != nil {
		return report, fmt.Errorf("selftest step 3 (search_tools): %w", err)
	}
	if searchCallRes.IsError {
		return report, fmt.Errorf("selftest step 3 (search_tools): tool error: %s", extractTextContent(searchCallRes))
	}
	var searchOut sandbox.SearchToolsResult
	if err := decodeCallToolOutput(searchCallRes, &searchOut); err != nil {
		return report, fmt.Errorf("selftest step 3 (search_tools decode): %w", err)
	}
	report.SearchHits = len(searchOut.Tools)
	if len(searchOut.Tools) < 2 {
		return report, fmt.Errorf("selftest step 3 (search_tools): expected >=2 tool hits, got %d", len(searchOut.Tools))
	}
	report.Steps = append(report.Steps, SelfTestStep{
		Name:       "tools/call search_tools",
		Passed:     true,
		DurationMS: elapsedMS(stepStart),
		Detail:     fmt.Sprintf("hits=%d tools, %d resources (indexed=%d tools across %d servers)", len(searchOut.Tools), len(searchOut.Resources), searchOut.IndexStats.Tools, searchOut.IndexStats.Servers),
	})

	// Step 4: tools/call execute (parallel + filter + warm cache hit check)
	stepStart = time.Now()
	parallelScript := `
		const [issues, tasks, alerts] = mcp.parallel([
			{ call: "github.list_issues", args: { repo: "core-platform" } },
			{ call: "linear.list_tasks", args: { team: "platform" } },
			{ call: "prometheus.list_alerts", args: { env: "prod" } }
		]);
		const p0Issues = issues.filter(i => i.priority === "P0");
		const blockedTasks = tasks.filter(t => t.status === "blocked");
		const criticalAlerts = alerts.filter(a => a.severity === "critical");
		return {
			p0_issue_id: p0Issues[0].id,
			blocked_task_id: blockedTasks[0].task_id,
			critical_alert: criticalAlerts[0].alert_id
		};
	`
	execColdRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      ToolExecute,
		Arguments: map[string]any{"code": parallelScript},
	})
	if err != nil || execColdRes.IsError {
		return report, fmt.Errorf("selftest step 4 (execute cold): err=%v text=%s", err, extractTextContent(execColdRes))
	}
	var coldOut sandbox.ExecuteResult
	if err := decodeCallToolOutput(execColdRes, &coldOut); err != nil {
		return report, fmt.Errorf("selftest step 4 (execute cold decode): %w", err)
	}
	if coldOut.UpstreamRPCs != 3 {
		return report, fmt.Errorf("selftest step 4 (execute cold): expected 3 cold RPCs, got %d", coldOut.UpstreamRPCs)
	}

	// Repeat identical read script -> MUST hit ResponseCache with 0 upstream RPCs!
	execWarmRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      ToolExecute,
		Arguments: map[string]any{"code": parallelScript},
	})
	if err != nil || execWarmRes.IsError {
		return report, fmt.Errorf("selftest step 4 (execute warm): err=%v text=%s", err, extractTextContent(execWarmRes))
	}
	var warmOut sandbox.ExecuteResult
	if err := decodeCallToolOutput(execWarmRes, &warmOut); err != nil {
		return report, fmt.Errorf("selftest step 4 (execute warm decode): %w", err)
	}
	if warmOut.UpstreamRPCs != 0 || warmOut.CacheHits != 3 {
		return report, fmt.Errorf("selftest step 4 (execute warm): expected 0 RPCs & 3 cache hits, got rpcs=%d hits=%d",
			warmOut.UpstreamRPCs, warmOut.CacheHits)
	}
	report.CacheHitVerified = true
	report.Steps = append(report.Steps, SelfTestStep{
		Name:       "tools/call execute (read)",
		Passed:     true,
		DurationMS: elapsedMS(stepStart),
		Detail:     fmt.Sprintf("parallel cold=%d RPCs -> warm=%d RPCs, %d cache hits", coldOut.UpstreamRPCs, warmOut.UpstreamRPCs, warmOut.CacheHits),
	})

	// Step 5: tools/call execute mutation -> surgical per-server invalidation preserving sibling server & blobs
	stepStart = time.Now()
	mutScript := fmt.Sprintf(`
		const updated = mcp.linear.update_task_status({
			task_ids: ["LIN-215"],
			status: "in_progress",
			team: "platform"
		});
		const ghCached = mcp.github.list_issues({ repo: "core-platform" });
		const linRefetched = mcp.linear.list_tasks({ team: "platform" });
		const blobText = blobs.read(%q);
		return {
			updated: updated,
			github_count: ghCached.length,
			linear_count: linRefetched.length,
			blob_ok: blobText === "selftest-immutable-blob"
		};
	`, seedBlob.Path)
	mutCallRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      ToolExecute,
		Arguments: map[string]any{"code": mutScript},
	})
	if err != nil || mutCallRes.IsError {
		return report, fmt.Errorf("selftest step 5 (execute mutation): err=%v text=%s", err, extractTextContent(mutCallRes))
	}
	var mutOut sandbox.ExecuteResult
	if err := decodeCallToolOutput(mutCallRes, &mutOut); err != nil {
		return report, fmt.Errorf("selftest step 5 (execute mutation decode): %w", err)
	}

	report.InvalidatedServers = mutOut.InvalidatedServers
	// Expected: 1 mutation RPC (linear) + 1 cache hit (github sibling preserved!) + 1 refetch RPC (linear evicted!) = 2 RPCs, 1 cache hit.
	siblingPreserved := mutOut.CacheHits == 1 && mutOut.UpstreamRPCs == 2 &&
		len(mutOut.InvalidatedServers) == 1 && mutOut.InvalidatedServers[0] == "linear"
	outMap, _ := mutOut.Result.(map[string]any)
	blobsOK, _ := outMap["blob_ok"].(bool)

	report.SiblingCachePreserved = siblingPreserved
	report.BlobsPreserved = blobsOK

	if !siblingPreserved || !blobsOK {
		return report, fmt.Errorf("selftest step 5 (surgical invalidation): siblingPreserved=%v blobsOK=%v rpcs=%d hits=%d inv=%v",
			siblingPreserved, blobsOK, mutOut.UpstreamRPCs, mutOut.CacheHits, mutOut.InvalidatedServers)
	}

	report.Steps = append(report.Steps, SelfTestStep{
		Name:       "tools/call execute (mut)",
		Passed:     true,
		DurationMS: elapsedMS(stepStart),
		Detail:     fmt.Sprintf("invalidated=%v sibling_cache_preserved=%t blobs_preserved=%t (rpcs=%d hits=%d)", mutOut.InvalidatedServers, siblingPreserved, blobsOK, mutOut.UpstreamRPCs, mutOut.CacheHits),
	})

	report.Passed = true
	report.TotalDurationMS = elapsedMS(totalStart)
	return report, nil
}

func decodeCallToolOutput(res *mcp.CallToolResult, dst any) error {
	if res == nil {
		return errors.New("nil CallToolResult")
	}
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, dst)
	}
	txt := extractTextContent(res)
	if txt == "" {
		return errors.New("empty CallToolResult content")
	}
	return json.Unmarshal([]byte(txt), dst)
}

func extractTextContent(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc != nil && tc.Text != "" {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func elapsedMS(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
