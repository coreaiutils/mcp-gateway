package upstream

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/oauth"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2/clientcredentials"
)

// SecretResolver resolves secret placeholders (${ENV_VAR}, secret://...) for upstream
// child environments and HTTP/SSE authentication headers without importing internal/policy.
type SecretResolver interface {
	ResolveString(ctx context.Context, raw string) (string, error)
	ResolveEnv(ctx context.Context, baseEnv []string, overrides map[string]string) ([]string, error)
}

// StringRedactor scrubs sensitive secrets from forwarded upstream stderr lines and diagnostics
// without importing internal/policy.
type StringRedactor interface {
	RedactString(string) string
}

// SessionCallbacks receives server-initiated MCP notifications on a persistent upstream session.
type SessionCallbacks struct {
	OnToolListChanged     func(server string)
	OnResourceUpdated     func(server, uri string)
	OnResourceListChanged func(server string)
}

// Session wraps a persistent *mcp.ClientSession with lifecycle tracking, crash detection,
// stderr-to-slog isolation (Invariant 5), and graceful shutdown.
type Session struct {
	serverName string
	cfg        manifest.UpstreamServer
	cs         *mcp.ClientSession
	logger     *slog.Logger
	secrets    *policy.Expander // nil for custom transports

	lastUsed atomic.Int64
	closed   atomic.Bool

	doneCh       chan struct{}
	stderrWriter *io.PipeWriter
	stderrDone   chan struct{}

	waitMu  sync.Mutex
	waitErr error

	closeOnce sync.Once
	closeErr  error
}

// DialSession establishes a persistent MCP upstream session over stdio, Streamable HTTP,
// SSE, or a custom Transport (such as mcp.NewInMemoryTransports() in hermetic tests).
// When redactor is non-nil, every forwarded upstream child stderr line is redacted before slog logging.
func DialSession(
	ctx context.Context,
	serverName string,
	cfg manifest.UpstreamServer,
	resolver SecretResolver,
	logger *slog.Logger,
	customTransport mcp.Transport,
	callbacks SessionCallbacks,
	redactor StringRedactor,
	tokens *oauth.TokenCache,
) (*Session, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if resolver == nil {
		resolver = defaultEnvResolver{}
	}

	startupTimeout := cfg.StartupTimeout.Duration()
	if startupTimeout <= 0 {
		startupTimeout = manifest.DefaultStartupTimeout
	}
	connectCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		connectCtx, cancel = context.WithTimeout(ctx, startupTimeout)
		defer cancel()
	}

	var transport mcp.Transport
	var stderrWriter *io.PipeWriter
	var stderrDone chan struct{}
	var secrets *policy.Expander
	var login *oauth.Handler
	var err error

	if customTransport != nil {
		transport = customTransport
	} else {
		switch strings.ToLower(strings.TrimSpace(cfg.Transport)) {
		case "", "stdio":
			transport, stderrWriter, stderrDone, secrets, err = buildStdioTransport(connectCtx, serverName, cfg, resolver, logger, redactor)
		case "http":
			var endpoint string
			var httpClient *http.Client
			endpoint, httpClient, secrets, err = buildHTTPEndpoint(connectCtx, cfg, resolver)
			if err == nil {
				httpTransport := &mcp.StreamableClientTransport{
					Endpoint:   endpoint,
					HTTPClient: httpClient,
				}
				if cfg.UsesLogin() {
					err = oauth.CheckURL(endpoint)
					login = oauth.NewHandler(serverName, oauth.EntryName(serverName, endpoint), logger, secrets.Remember, tokens)
					httpTransport.OAuthHandler = login
				}
				if cfg.Anonymous() {
					httpTransport.OAuthHandler = oauth.LoginHint{Server: serverName}
				}
				transport = httpTransport
			}
		case "sse":
			var endpoint string
			var httpClient *http.Client
			endpoint, httpClient, secrets, err = buildHTTPEndpoint(connectCtx, cfg, resolver)
			if err == nil {
				transport = &mcp.SSEClientTransport{
					Endpoint:   endpoint,
					HTTPClient: httpClient,
				}
			}
		default:
			err = fmt.Errorf("upstream %q: unsupported transport %q", serverName, cfg.Transport)
		}
		if err != nil {
			return nil, err
		}
	}

	sdkLogger := logger
	if secrets != nil {
		sdkLogger = slog.New(scrubHandler{Handler: logger.Handler(), secrets: secrets})
	}
	clientOpts := &mcp.ClientOptions{
		Logger: sdkLogger,
	}
	if callbacks.OnToolListChanged != nil {
		cb := callbacks.OnToolListChanged
		clientOpts.ToolListChangedHandler = func(_ context.Context, _ *mcp.ToolListChangedRequest) {
			cb(serverName)
		}
	}
	if callbacks.OnResourceUpdated != nil {
		cb := callbacks.OnResourceUpdated
		clientOpts.ResourceUpdatedHandler = func(_ context.Context, req *mcp.ResourceUpdatedNotificationRequest) {
			if req != nil && req.Params != nil {
				cb(serverName, req.Params.URI)
			}
		}
	}
	if callbacks.OnResourceListChanged != nil {
		cb := callbacks.OnResourceListChanged
		clientOpts.ResourceListChangedHandler = func(_ context.Context, _ *mcp.ResourceListChangedRequest) {
			cb(serverName)
		}
	}

	client := mcp.NewClient(&mcp.Implementation{
		Name:    "mcpgw",
		Version: manifest.CurrentVersion,
	}, clientOpts)

	cs, err := client.Connect(connectCtx, transport, nil)
	if err != nil {
		if stderrWriter != nil {
			_ = stderrWriter.Close()
		}
		if stderrDone != nil {
			<-stderrDone
		}
		return nil, scrubError(fmt.Errorf("upstream %q: connect: %w", serverName, err), secrets)
	}

	if login != nil {
		login.Connected()
	}

	s := &Session{
		serverName:   serverName,
		cfg:          cfg,
		cs:           cs,
		logger:       logger,
		secrets:      secrets,
		doneCh:       make(chan struct{}),
		stderrWriter: stderrWriter,
		stderrDone:   stderrDone,
	}
	s.Touch()

	// Monitor session lifetime for crash detection without blocking callers.
	go func() {
		werr := scrubError(cs.Wait(), secrets)
		s.waitMu.Lock()
		s.waitErr = werr
		s.waitMu.Unlock()
		close(s.doneCh)
		if s.stderrWriter != nil {
			_ = s.stderrWriter.Close()
		}
	}()

	return s, nil
}

var emptyArgsMap = map[string]any{}

// CallTool invokes an upstream MCP tool on the persistent session.
func (s *Session) CallTool(ctx context.Context, rawToolName string, args map[string]any) (*mcp.CallToolResult, error) {
	if !s.Alive() {
		return nil, fmt.Errorf("upstream %q: session closed", s.serverName)
	}
	return s.callTool(ctx, rawToolName, args)
}

func (s *Session) callTool(ctx context.Context, rawToolName string, args map[string]any) (*mcp.CallToolResult, error) {
	if args == nil {
		args = emptyArgsMap
	}
	res, err := s.cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      rawToolName,
		Arguments: args,
	})
	s.Touch()
	return s.scrubToolError(res), scrubError(err, s.secrets)
}

// scrubToolError hides resolved secrets in the text of a failed tool result, which callers
// turn into an error message. Successful results are data and stay untouched.
func (s *Session) scrubToolError(res *mcp.CallToolResult) *mcp.CallToolResult {
	if s.secrets == nil || res == nil || !res.IsError {
		return res
	}
	for _, content := range res.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			text.Text = s.secrets.Redact(text.Text)
		}
	}
	return res
}

// ListTools lists all tools from the upstream session across pagination cursors.
func (s *Session) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	if !s.Alive() {
		return nil, fmt.Errorf("upstream %q: session closed", s.serverName)
	}
	return s.listTools(ctx)
}

func (s *Session) listTools(ctx context.Context) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	var cursor string
	for {
		res, err := s.cs.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, scrubError(err, s.secrets)
		}
		tools = append(tools, res.Tools...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	s.Touch()
	return tools, nil
}

// ListResources lists all resources from the upstream session across pagination cursors.
func (s *Session) ListResources(ctx context.Context) ([]*mcp.Resource, error) {
	if !s.Alive() {
		return nil, fmt.Errorf("upstream %q: session closed", s.serverName)
	}
	return s.listResources(ctx)
}

func (s *Session) listResources(ctx context.Context) ([]*mcp.Resource, error) {
	var resources []*mcp.Resource
	var cursor string
	for {
		res, err := s.cs.ListResources(ctx, &mcp.ListResourcesParams{Cursor: cursor})
		if err != nil {
			return nil, scrubError(err, s.secrets)
		}
		resources = append(resources, res.Resources...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	s.Touch()
	return resources, nil
}

// ReadResource reads a resource URI from the upstream session and returns raw bytes and MIME type.
func (s *Session) ReadResource(ctx context.Context, uri string) ([]byte, string, error) {
	if !s.Alive() {
		return nil, "", fmt.Errorf("upstream %q: session closed", s.serverName)
	}
	return s.readResource(ctx, uri)
}

func (s *Session) readResource(ctx context.Context, uri string) ([]byte, string, error) {
	res, err := s.cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	if err != nil {
		return nil, "", scrubError(err, s.secrets)
	}
	s.Touch()
	if res == nil || len(res.Contents) == 0 {
		return nil, "", fmt.Errorf("upstream %q: empty resource response for %q", s.serverName, uri)
	}
	first := res.Contents[0]
	if len(first.Blob) > 0 {
		return first.Blob, first.MIMEType, nil
	}
	mimeType := first.MIMEType
	if mimeType == "" {
		mimeType = "text/plain"
	}
	return []byte(first.Text), mimeType, nil
}

// Ping verifies upstream session liveness and returns the measured round-trip latency.
// On MCP protocol >= 2026-07-28 where ping is removed (CodeMethodNotFound), it falls back
// to a lightweight tools/list round-trip so liveness and latency are still measured accurately.
func (s *Session) Ping(ctx context.Context) (time.Duration, error) {
	if !s.Alive() {
		return 0, fmt.Errorf("upstream %q: session closed", s.serverName)
	}
	return s.ping(ctx)
}

func (s *Session) ping(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	err := s.cs.Ping(ctx, &mcp.PingParams{})
	if err != nil {
		var rpcErr *jsonrpc.Error
		if errors.As(err, &rpcErr) && rpcErr.Code == jsonrpc.CodeMethodNotFound {
			start = time.Now()
			_, listErr := s.cs.ListTools(ctx, &mcp.ListToolsParams{})
			elapsed := time.Since(start)
			s.Touch()
			if listErr == nil {
				return elapsed, nil
			}
			var listRPCErr *jsonrpc.Error
			if errors.As(listErr, &listRPCErr) && listRPCErr.Code == jsonrpc.CodeMethodNotFound && s.Alive() {
				return elapsed, nil
			}
			return elapsed, scrubError(listErr, s.secrets)
		}
		return time.Since(start), scrubError(err, s.secrets)
	}
	elapsed := time.Since(start)
	s.Touch()
	return elapsed, nil
}

// Alive reports whether the session has not been closed and the underlying transport is still up.
func (s *Session) Alive() bool {
	if s.closed.Load() {
		return false
	}
	select {
	case <-s.doneCh:
		return false
	default:
		return true
	}
}

// Touch updates the session's last-used timestamp to now.
func (s *Session) Touch() {
	s.lastUsed.Store(time.Now().UnixNano())
}

// LastUsed returns the last activity timestamp for idle timeout reaping.
func (s *Session) LastUsed() time.Time {
	return time.Unix(0, s.lastUsed.Load())
}

// WaitErr returns any terminal error observed by cs.Wait() once the session exits.
func (s *Session) WaitErr() error {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	return s.waitErr
}

// Close gracefully terminates the underlying MCP client session and drains stderr logs.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.cs != nil {
			s.closeErr = scrubError(s.cs.Close(), s.secrets)
		}
		<-s.doneCh
		if s.stderrWriter != nil {
			_ = s.stderrWriter.Close()
		}
		if s.stderrDone != nil {
			<-s.stderrDone
		}
	})
	return s.closeErr
}

func buildStdioTransport(
	ctx context.Context,
	serverName string,
	cfg manifest.UpstreamServer,
	resolver SecretResolver,
	logger *slog.Logger,
	redactor StringRedactor,
) (mcp.Transport, *io.PipeWriter, chan struct{}, *policy.Expander, error) {
	bin, args := cfg.FullCommand()
	if bin == "" {
		return nil, nil, nil, nil, fmt.Errorf("upstream %q: stdio transport requires command", serverName)
	}

	env, err := resolver.ResolveEnv(ctx, policy.ChildEnv(os.Environ(), cfg.InheritEnv), cfg.Env)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("upstream %q: resolve env: %w", serverName, err)
	}

	secrets := newArgsExpander(ctx, resolver, cfg.Env, env)
	expanded := make([]string, len(args))
	for i, raw := range args {
		if expanded[i], err = secrets.Expand(raw); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("upstream %q: resolve args[%d]: %w", serverName, i, err)
		}
	}

	cmd := exec.Command(bin, expanded...)
	cmd.Env = env

	// Invariant 5: pipe child stderr exclusively into slog so stdout stays byte-pure JSON-RPC.
	pr, pw := io.Pipe()
	cmd.Stderr = pw
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		defer pr.Close()
		scanner := bufio.NewScanner(pr)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		prefix := fmt.Sprintf("[upstream:%s]", serverName)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.TrimSpace(line) == "" {
				continue
			}
			line = secrets.Redact(line)
			if redactor != nil {
				line = redactor.RedactString(line)
			}
			logger.Info(prefix+" "+line, "upstream", serverName)
		}
	}()

	transport := &mcp.CommandTransport{
		Command:           cmd,
		TerminateDuration: 3 * time.Second,
	}
	return transport, pw, stderrDone, secrets, nil
}

// newArgsExpander resolves ${VAR} against the child's own environment, so arguments can use
// variables that exist only in the server's env block, and then against the gateway's.
func newArgsExpander(ctx context.Context, resolver SecretResolver, declared map[string]string, env []string) *policy.Expander {
	vars := make(map[string]string, len(env))
	for _, entry := range env {
		if name, val, ok := strings.Cut(entry, "="); ok {
			vars[name] = val
		}
	}
	secrets := &policy.Expander{}
	// A child can echo only the credential of a composite value such as "Bearer ${TOKEN}".
	nested := policy.Expander{Resolve: func(ref string) (string, error) {
		val, err := resolver.ResolveString(ctx, ref)
		secrets.Remember(val)
		return val, err
	}}
	secrets.Resolve = func(ref string) (string, error) {
		name, ok := strings.CutPrefix(ref, "${")
		if !ok {
			return resolver.ResolveString(ctx, ref)
		}
		name = strings.TrimSuffix(name, "}")
		if raw := declared[name]; strings.Contains(raw, "${") {
			if _, err := nested.Expand(raw); err != nil {
				return "", err
			}
		}
		val, ok := vars[name]
		if !ok {
			val, ok = os.LookupEnv(name)
		}
		if !ok {
			return "", fmt.Errorf("environment variable not set: %s (write $%s to pass it literally)", ref, ref)
		}
		return val, nil
	}
	return secrets
}

// scrubbedError hides resolved secrets in the message. It supports errors.Is but has no
// Unwrap, because the cause still carries the original message.
type scrubbedError struct {
	err     error
	secrets *policy.Expander
}

func (e *scrubbedError) Error() string        { return e.secrets.Redact(e.err.Error()) }
func (e *scrubbedError) Is(target error) bool { return errors.Is(e.err, target) }

func scrubError(err error, secrets *policy.Expander) error {
	if err == nil || secrets == nil {
		return err
	}
	return &scrubbedError{err: err, secrets: secrets}
}

// scrubHandler hides resolved secrets in records logged by the MCP SDK.
type scrubHandler struct {
	slog.Handler
	secrets *policy.Expander
}

func (h scrubHandler) Handle(ctx context.Context, rec slog.Record) error {
	clean := slog.NewRecord(rec.Time, rec.Level, h.secrets.Redact(rec.Message), rec.PC)
	rec.Attrs(func(attr slog.Attr) bool {
		clean.AddAttrs(h.scrub(attr))
		return true
	})
	return h.Handler.Handle(ctx, clean)
}

func (h scrubHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, attr := range attrs {
		clean[i] = h.scrub(attr)
	}
	return scrubHandler{Handler: h.Handler.WithAttrs(clean), secrets: h.secrets}
}

func (h scrubHandler) WithGroup(name string) slog.Handler {
	return scrubHandler{Handler: h.Handler.WithGroup(name), secrets: h.secrets}
}

func (h scrubHandler) scrub(attr slog.Attr) slog.Attr {
	attr.Value = attr.Value.Resolve()
	if attr.Value.Kind() == slog.KindGroup {
		group := attr.Value.Group()
		clean := make([]slog.Attr, len(group))
		for i, nested := range group {
			clean[i] = h.scrub(nested)
		}
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(clean...)}
	}
	switch val := attr.Value.Any().(type) {
	case string:
		return slog.String(attr.Key, h.secrets.Redact(val))
	case error:
		return slog.String(attr.Key, h.secrets.Redact(val.Error()))
	}
	return attr
}

type headerAuthRoundTripper struct {
	base       http.RoundTripper
	headers    map[string]string
	authHeader string
}

func (rt *headerAuthRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	for k, v := range rt.headers {
		if cloned.Header.Get(k) == "" {
			cloned.Header.Set(k, v)
		}
	}
	if rt.authHeader != "" && cloned.Header.Get("Authorization") == "" {
		cloned.Header.Set("Authorization", rt.authHeader)
	}
	return rt.base.RoundTrip(cloned)
}

// buildHTTPEndpoint returns the resolved URL and a client that adds headers and
// authentication to each request.
func buildHTTPEndpoint(ctx context.Context, cfg manifest.UpstreamServer, resolver SecretResolver) (string, *http.Client, *policy.Expander, error) {
	client, err := buildHTTPClient(ctx, cfg, resolver)
	if err != nil {
		return "", nil, nil, err
	}
	secrets := &policy.Expander{Resolve: func(ref string) (string, error) {
		return resolver.ResolveString(ctx, ref)
	}}
	endpoint, err := secrets.Expand(cfg.URL)
	if err != nil {
		return "", nil, nil, fmt.Errorf("resolve url: %w", err)
	}
	return endpoint, client, secrets, nil
}

func buildHTTPClient(ctx context.Context, cfg manifest.UpstreamServer, resolver SecretResolver) (*http.Client, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("http/sse transport requires url")
	}

	var resolvedHeaders map[string]string
	if len(cfg.Headers) > 0 {
		resolvedHeaders = make(map[string]string, len(cfg.Headers))
		for k, rawVal := range cfg.Headers {
			val, err := resolver.ResolveString(ctx, rawVal)
			if err != nil {
				return nil, fmt.Errorf("resolve header %q: %w", k, err)
			}
			resolvedHeaders[k] = val
		}
	}

	baseRT := http.DefaultTransport
	var authHeader string

	if authCfg := cfg.EffectiveAuth(); authCfg != nil {
		switch strings.ToLower(strings.TrimSpace(authCfg.Type)) {
		case "", "none":
		case "bearer":
			rawToken := authCfg.Token
			if rawToken == "" && authCfg.TokenEnv != "" {
				rawToken = "${" + authCfg.TokenEnv + "}"
			}
			if rawToken != "" {
				tok, err := resolver.ResolveString(ctx, rawToken)
				if err != nil {
					return nil, fmt.Errorf("resolve bearer token: %w", err)
				}
				if trimmed := strings.TrimSpace(tok); trimmed != "" {
					authHeader = "Bearer " + trimmed
				}
			}
		case "oauth2":
			if cfg.UsesLogin() {
				break // The transport adds the token.
			}
			clientSecret, err := resolver.ResolveString(ctx, authCfg.ClientSecret)
			if err != nil {
				return nil, fmt.Errorf("resolve oauth2 client_secret: %w", err)
			}
			cc := &clientcredentials.Config{
				ClientID:     authCfg.ClientID,
				ClientSecret: clientSecret,
				TokenURL:     authCfg.TokenURL,
				Scopes:       authCfg.Scopes,
			}
			// Use a background context for token source transport so tokens refresh cleanly across requests.
			oauthClient := cc.Client(context.Background())
			if oauthClient.Transport != nil {
				baseRT = oauthClient.Transport
			}
		default:
			return nil, fmt.Errorf("unsupported auth type %q", authCfg.Type)
		}
	}

	if len(resolvedHeaders) == 0 && authHeader == "" {
		return &http.Client{Transport: baseRT}, nil
	}

	return &http.Client{
		Transport: &headerAuthRoundTripper{
			base:       baseRT,
			headers:    resolvedHeaders,
			authHeader: authHeader,
		},
	}, nil
}

// defaultEnvResolver provides a safe built-in SecretResolver expanding ${ENV_VAR}
// when no policy-backed resolver is injected.
type defaultEnvResolver struct{}

var envPlaceholderRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func (defaultEnvResolver) ResolveString(_ context.Context, raw string) (string, error) {
	if strings.HasPrefix(raw, "secret://") {
		return "", fmt.Errorf("upstream: secret URI %q requires a configured SecretResolver", raw)
	}
	if !strings.Contains(raw, "${") {
		return raw, nil
	}
	return envPlaceholderRe.ReplaceAllStringFunc(raw, func(match string) string {
		if len(match) < 4 {
			return match
		}
		return os.Getenv(match[2 : len(match)-1])
	}), nil
}

func (r defaultEnvResolver) ResolveEnv(ctx context.Context, baseEnv []string, overrides map[string]string) ([]string, error) {
	merged := make(map[string]string, len(baseEnv)+len(overrides))
	order := make([]string, 0, len(baseEnv)+len(overrides))

	for _, entry := range baseEnv {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			k := entry[:idx]
			if _, exists := merged[k]; !exists {
				order = append(order, k)
			}
			merged[k] = entry[idx+1:]
		}
	}
	for k, rawVal := range overrides {
		val, err := r.ResolveString(ctx, rawVal)
		if err != nil {
			return nil, fmt.Errorf("env %q: %w", k, err)
		}
		if _, exists := merged[k]; !exists {
			order = append(order, k)
		}
		merged[k] = val
	}

	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+merged[k])
	}
	return out, nil
}
