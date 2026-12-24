package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sync/errgroup"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/oauth"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
)

const (
	// DefaultProbeTimeout is the per-server timeout used when ProbeServers is called with timeout <= 0.
	DefaultProbeTimeout = 10 * time.Second
	// DefaultProbeConcurrency bounds concurrent upstream probes.
	DefaultProbeConcurrency = 8
	// DefaultGatewayServerName is the canonical MCP server key used when installing mcpgw.
	DefaultGatewayServerName = "personal-hybrid-gateway"
)

// DiscoverOptions controls which client configuration files are scanned.
// Explicit path fields override the defaults derived from HomeDir and ProjectDir.
type DiscoverOptions struct {
	HomeDir        string
	ProjectDir     string
	Sources        []string // subset of {"claude", "codex", "cursor", "project"}; empty scans all
	ClaudePath     string
	CodexPath      string
	CursorPath     string
	ProjectMCPPath string
}

// DiscoveredServer holds a normalized upstream server discovered from a local client config.
// Secret values from env blocks are never retained; raw values are replaced with ${KEY}.
type DiscoveredServer struct {
	Name              string
	OriginalName      string
	Source            string // "claude" | "codex" | "cursor" | "project"
	SourcePath        string
	Server            manifest.UpstreamServer
	DiscoveredEnvKeys []string
	SanitizedEnvKeys  []string
}

// DiscoveryResult aggregates all discovered MCP servers across scanned client configs.
type DiscoveryResult struct {
	Servers        map[string]*DiscoveredServer
	SourcesScanned []string
	Warnings       []string
}

// UpstreamMap converts discovered servers into the value map expected by ProbeServers.
func (r *DiscoveryResult) UpstreamMap() map[string]manifest.UpstreamServer {
	if r == nil || len(r.Servers) == 0 {
		return map[string]manifest.UpstreamServer{}
	}
	out := make(map[string]manifest.UpstreamServer, len(r.Servers))
	for name, ds := range r.Servers {
		if ds == nil {
			continue
		}
		out[name] = cloneUpstreamServer(ds.Server)
	}
	return out
}

// ProbedServer holds the tools and resources reported by a live MCP server probe.
type ProbedServer struct {
	Name      string
	Tools     []*mcp.Tool
	Resources []*mcp.Resource
	Error     string
	Duration  time.Duration
}

// TransportFactory optionally overrides transport construction during probing (useful for tests).
type TransportFactory func(ctx context.Context, name string, srv manifest.UpstreamServer) (mcp.Transport, error)

// ProbeOptions configures ProbeServersWithOptions.
type ProbeOptions struct {
	Timeout          time.Duration
	Concurrency      int
	TransportFactory TransportFactory
}

// DiffReport summarizes the non-destructive server changes produced by MergeManifest.
type DiffReport struct {
	AddedServers    []string
	KeptServers     []string
	OrphanedServers []string
}

// HasChanges reports whether MergeManifest added at least one new upstream server.
func (d DiffReport) HasChanges() bool {
	return len(d.AddedServers) > 0
}

// DiscoverConfigs reads existing MCP server configurations from Claude Code (~/.claude.json),
// Codex CLI (~/.codex/config.toml), Cursor (~/.cursor/mcp.json), and project .mcp.json.
// Raw secret values in env blocks are always replaced with ${KEY} placeholders.
func DiscoverConfigs(opts DiscoverOptions) (*DiscoveryResult, error) {
	home := opts.HomeDir
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("discover: resolve home dir: %w", err)
		}
	}

	sources := opts.Sources
	if len(sources) == 0 {
		sources = []string{"claude", "codex", "cursor", "project"}
	}

	res := &DiscoveryResult{
		Servers: make(map[string]*DiscoveredServer),
	}

	seenSource := make(map[string]struct{}, len(sources))
	for _, rawSrc := range sources {
		src := strings.ToLower(strings.TrimSpace(rawSrc))
		if src == "" {
			continue
		}
		if _, dup := seenSource[src]; dup {
			continue
		}
		seenSource[src] = struct{}{}

		switch src {
		case "claude":
			path := opts.ClaudePath
			if path == "" {
				path = filepath.Join(home, ".claude.json")
			}
			if err := discoverClaudeJSON(path, res); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("claude (%s): %v", path, err))
			}
		case "codex":
			path := opts.CodexPath
			if path == "" {
				path = filepath.Join(home, ".codex", "config.toml")
			}
			if err := discoverCodexTOML(path, res); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("codex (%s): %v", path, err))
			}
		case "cursor":
			path := opts.CursorPath
			if path == "" {
				path = filepath.Join(home, ".cursor", "mcp.json")
			}
			if err := discoverMCPServersJSON("cursor", path, res); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("cursor (%s): %v", path, err))
			}
		case "project":
			path := opts.ProjectMCPPath
			if path == "" && opts.ProjectDir != "" {
				path = filepath.Join(opts.ProjectDir, ".mcp.json")
			}
			if path == "" {
				continue
			}
			if err := discoverMCPServersJSON("project", path, res); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("project (%s): %v", path, err))
			}
		default:
			return nil, fmt.Errorf("discover: unsupported source %q (want claude, codex, cursor, or project)", rawSrc)
		}
	}

	return res, nil
}

type rawJSONServer struct {
	Type      string            `json:"type"`
	Transport string            `json:"transport"`
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	Disabled  bool              `json:"disabled"`
}

func discoverClaudeJSON(path string, res *DiscoveryResult) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	res.SourcesScanned = append(res.SourcesScanned, path)

	var doc struct {
		MCPServers map[string]rawJSONServer `json:"mcpServers"`
		Projects   map[string]struct {
			MCPServers map[string]rawJSONServer `json:"mcpServers"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse json: %w", err)
	}

	addJSONServers("claude", path, doc.MCPServers, res)

	// Also inspect per-project mcpServers blocks in deterministic project-path order.
	projPaths := make([]string, 0, len(doc.Projects))
	for p := range doc.Projects {
		projPaths = append(projPaths, p)
	}
	sort.Strings(projPaths)
	for _, p := range projPaths {
		addJSONServers("claude", path, doc.Projects[p].MCPServers, res)
	}
	return nil
}

func discoverMCPServersJSON(source, path string, res *DiscoveryResult) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	res.SourcesScanned = append(res.SourcesScanned, path)

	var doc struct {
		MCPServers map[string]rawJSONServer `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse json: %w", err)
	}
	addJSONServers(source, path, doc.MCPServers, res)
	return nil
}

func addJSONServers(source, path string, raw map[string]rawJSONServer, res *DiscoveryResult) {
	if len(raw) == 0 {
		return
	}
	names := make([]string, 0, len(raw))
	for k := range raw {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, origName := range names {
		cfg := raw[origName]
		if cfg.Disabled || isSelfGateway(origName, cfg.Command) {
			continue
		}
		name := SanitizeIdentifier(origName)
		if _, exists := res.Servers[name]; exists {
			continue
		}

		srv, discoveredKeys, sanitizedKeys := normalizeServer(name, cfg.Transport, cfg.Type, cfg.Command, cfg.Args, cfg.URL, cfg.Env, cfg.Headers, "")
		if srv.Command == nil && srv.URL == "" {
			continue
		}
		res.Servers[name] = &DiscoveredServer{
			Name:              name,
			OriginalName:      origName,
			Source:            source,
			SourcePath:        path,
			Server:            srv,
			DiscoveredEnvKeys: discoveredKeys,
			SanitizedEnvKeys:  sanitizedKeys,
		}
	}
}

type rawCodexConfig struct {
	MCPServers map[string]rawCodexServer `toml:"mcp_servers"`
}

type rawCodexServer struct {
	Command           string            `toml:"command"`
	Args              []string          `toml:"args"`
	Env               map[string]string `toml:"env"`
	EnvVars           []any             `toml:"env_vars"` // "NAME" or { name = "NAME", source = "local" }
	URL               string            `toml:"url"`
	HTTPHeaders       map[string]string `toml:"http_headers"`
	Headers           map[string]string `toml:"headers"`
	BearerTokenEnvVar string            `toml:"bearer_token_env_var"`
	Transport         string            `toml:"transport"`
	Type              string            `toml:"type"`
	Enabled           *bool             `toml:"enabled"`
}

func discoverCodexTOML(path string, res *DiscoveryResult) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	res.SourcesScanned = append(res.SourcesScanned, path)

	var doc rawCodexConfig
	if err := toml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse toml: %w", err)
	}

	names := make([]string, 0, len(doc.MCPServers))
	for k := range doc.MCPServers {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, origName := range names {
		cfg := doc.MCPServers[origName]
		if cfg.Enabled != nil && !*cfg.Enabled {
			continue
		}
		if isSelfGateway(origName, cfg.Command) {
			continue
		}
		name := SanitizeIdentifier(origName)
		if _, exists := res.Servers[name]; exists {
			continue
		}

		headers := make(map[string]string, len(cfg.HTTPHeaders)+len(cfg.Headers))
		for k, v := range cfg.HTTPHeaders {
			headers[k] = v
		}
		for k, v := range cfg.Headers {
			headers[k] = v
		}

		srv, discoveredKeys, sanitizedKeys := normalizeServer(
			name,
			cfg.Transport,
			cfg.Type,
			cfg.Command,
			cfg.Args,
			cfg.URL,
			cfg.Env,
			headers,
			cfg.BearerTokenEnvVar,
		)
		srv.InheritEnv = codexInheritedEnv(cfg.EnvVars)
		if srv.Command == nil && srv.URL == "" {
			continue
		}
		res.Servers[name] = &DiscoveredServer{
			Name:              name,
			OriginalName:      origName,
			Source:            "codex",
			SourcePath:        path,
			Server:            srv,
			DiscoveredEnvKeys: discoveredKeys,
			SanitizedEnvKeys:  sanitizedKeys,
		}
	}
	return nil
}

// codexInheritedEnv lists the variables that Codex forwards from its own environment.
// Codex reads source = "remote" entries on another machine, so they do not apply here.
func codexInheritedEnv(entries []any) []string {
	var names []string
	for _, entry := range entries {
		name, _ := entry.(string)
		if table, ok := entry.(map[string]any); ok && table["source"] != "remote" {
			name, _ = table["name"].(string)
		}
		if manifest.IsValidIdentifier(name) {
			names = append(names, name)
		}
	}
	return names
}

func normalizeServer(
	serverName, transport, typ, command string,
	args []string,
	url string,
	env map[string]string,
	headers map[string]string,
	bearerTokenEnv string,
) (manifest.UpstreamServer, []string, []string) {
	resolvedTransport := strings.ToLower(strings.TrimSpace(transport))
	if resolvedTransport == "" {
		resolvedTransport = strings.ToLower(strings.TrimSpace(typ))
	}
	switch resolvedTransport {
	case "streamable-http", "streamable_http", "streamablehttp":
		resolvedTransport = "http"
	case "stdio", "http", "sse":
	default:
		if strings.TrimSpace(url) != "" && strings.TrimSpace(command) == "" {
			if strings.HasSuffix(strings.ToLower(strings.TrimSpace(url)), "/sse") {
				resolvedTransport = "sse"
			} else {
				resolvedTransport = "http"
			}
		} else {
			resolvedTransport = "stdio"
		}
	}

	secrets := newSecretSanitizer(serverName)

	srv := manifest.UpstreamServer{
		Transport:      resolvedTransport,
		Mode:           "live",
		BearerTokenEnv: strings.TrimSpace(bearerTokenEnv),
	}
	if strings.TrimSpace(command) != "" {
		srv.Command = manifest.CommandList{strings.TrimSpace(command)}
	}

	discoveredSet := make(map[string]struct{})
	sanitizedSet := make(map[string]struct{})

	if srv.BearerTokenEnv != "" {
		discoveredSet[srv.BearerTokenEnv] = struct{}{}
	}

	// Every existing reference is reserved first, so no generated variable can shadow one.
	secrets.reserveReferences(url)
	secrets.reserveReferences("${" + srv.BearerTokenEnv + "}")
	for _, v := range env {
		secrets.reserveReferences(v)
	}
	for _, v := range headers {
		secrets.reserveReferences(v)
	}
	declared := make(map[string]struct{}, len(env))
	for k := range env {
		declared[strings.TrimSpace(k)] = struct{}{}
	}
	for _, arg := range args {
		for _, match := range referenceRe.FindAllStringSubmatch(arg, -1) {
			if _, ok := declared[match[1]]; !ok {
				secrets.reserved[match[1]] = struct{}{}
			}
		}
	}

	if len(env) > 0 {
		cleanEnv := make(map[string]string, len(env))
		for _, k := range slices.Sorted(maps.Keys(env)) {
			key := strings.TrimSpace(k)
			if key == "" {
				continue
			}
			discoveredSet[key] = struct{}{}
			trimmed := strings.TrimSpace(env[k])
			switch {
			case trimmed == "" || isReference(trimmed):
				cleanEnv[key] = trimmed
			case referenceRe.MatchString(trimmed) && !isSecretName(key):
				cleanEnv[key] = secrets.value(key, trimmed)
			default:
				cleanEnv[key] = secrets.placeholder(key, trimmed)
			}
		}
		if len(cleanEnv) > 0 {
			srv.Env = cleanEnv
		}
		// Arguments see the child's variables, so a declared name is only reusable for
		// the literal it already holds.
		for key, val := range cleanEnv {
			if val != "${"+key+"}" || secrets.values[key] == "" {
				secrets.reserved[key] = struct{}{}
			}
		}
	}

	if len(headers) > 0 {
		cleanHeaders := make(map[string]string, len(headers))
		for _, k := range slices.Sorted(maps.Keys(headers)) {
			hk := strings.TrimSpace(k)
			if hk == "" {
				continue
			}
			trimmed := strings.TrimSpace(headers[k])
			switch {
			case isReference(trimmed):
				cleanHeaders[hk] = trimmed
			case trimmed != "" && looksLikeSecretHeader(hk, trimmed):
				cleanHeaders[hk] = secrets.header(hk, trimmed)
			default:
				cleanHeaders[hk] = secrets.text(hk, trimmed)
			}
		}
		if len(cleanHeaders) > 0 {
			srv.Headers = cleanHeaders
		}
	}

	// Runs after env and headers so their variables keep the documented names.
	srv.URL = secrets.text("url", strings.TrimSpace(url))
	if len(srv.Command) > 0 && len(args) > 0 {
		srv.Args = secrets.args(args)
	}
	for key := range secrets.values {
		discoveredSet[key] = struct{}{}
		sanitizedSet[key] = struct{}{}
	}

	return srv, sortedSet(discoveredSet), sortedSet(sanitizedSet)
}

func looksLikeSecretHeader(key, val string) bool {
	lk := strings.ToLower(key)
	lv := strings.ToLower(val)
	if strings.HasPrefix(lv, "bearer ") {
		return true
	}
	for _, needle := range []string{"auth", "token", "secret", "key", "cookie", "password"} {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	return false
}

func isSelfGateway(name, command string) bool {
	ln := strings.ToLower(strings.TrimSpace(name))
	if ln == DefaultGatewayServerName || ln == "mcpgw" {
		return true
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	return base == "mcpgw" || base == "mcpgw.exe"
}

// ProbeServers concurrently probes the provided upstream MCP servers with bounded
// parallelism and a per-server timeout, collecting tools/list and resources/list.
func ProbeServers(ctx context.Context, servers map[string]manifest.UpstreamServer, timeout time.Duration) map[string]*ProbedServer {
	return ProbeServersWithOptions(ctx, servers, ProbeOptions{
		Timeout:     timeout,
		Concurrency: DefaultProbeConcurrency,
	})
}

// ProbeServersWithOptions probes upstream servers with customizable concurrency,
// timeout, and optional custom TransportFactory.
func ProbeServersWithOptions(ctx context.Context, servers map[string]manifest.UpstreamServer, opts ProbeOptions) map[string]*ProbedServer {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultProbeConcurrency
	}

	results := make(map[string]*ProbedServer, len(servers))
	var mu sync.Mutex

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(concurrency)

	for _, name := range names {
		srvName := name
		srv := servers[name]
		g.Go(func() error {
			probed := probeSingleServer(gctx, srvName, srv, timeout, opts.TransportFactory)
			mu.Lock()
			results[srvName] = probed
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	return results
}

func probeSingleServer(ctx context.Context, name string, srv manifest.UpstreamServer, timeout time.Duration, factory TransportFactory) *ProbedServer {
	start := time.Now()
	out := &ProbedServer{Name: name}

	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		transport mcp.Transport
		err       error
	)
	secrets := newProbeExpander(srv)
	if factory != nil {
		transport, err = factory(sctx, name, srv)
	} else {
		if srv.Mode == "mock" {
			out.Duration = time.Since(start)
			return out
		}
		transport, err = buildProbeTransport(sctx, name, srv, secrets)
	}
	if err != nil {
		out.Error = secrets.Redact(err.Error())
		out.Duration = time.Since(start)
		return out
	}

	client := mcp.NewClient(&mcp.Implementation{
		Name:    "mcpgw-discover",
		Version: "1.0.0",
	}, nil)

	session, err := client.Connect(sctx, transport, nil)
	if err != nil {
		out.Error = secrets.Redact(fmt.Sprintf("connect: %v", err))
		out.Duration = time.Since(start)
		return out
	}
	defer func() { _ = session.Close() }()

	tools, err := listAllTools(sctx, session)
	if err != nil {
		out.Error = secrets.Redact(fmt.Sprintf("tools/list: %v", err))
		out.Duration = time.Since(start)
		return out
	}
	out.Tools = tools

	// resources/list is optional in MCP; ignore unsupported errors gracefully.
	if resources, rerr := listAllResources(sctx, session); rerr == nil {
		out.Resources = resources
	}

	out.Duration = time.Since(start)
	return out
}

func buildProbeTransport(ctx context.Context, name string, srv manifest.UpstreamServer, secrets *policy.Expander) (mcp.Transport, error) {
	endpoint, err := secrets.Expand(srv.URL)
	if err != nil {
		return nil, err
	}
	switch srv.Transport {
	case "", "stdio":
		bin, rawArgs := srv.FullCommand()
		if bin == "" {
			return nil, errors.New("stdio server has empty command")
		}
		args := make([]string, len(rawArgs))
		for i, raw := range rawArgs {
			if args[i], err = secrets.Expand(raw); err != nil {
				return nil, err
			}
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stderr = io.Discard
		cmd.Env = resolveEnvForProbe(policy.ChildEnv(os.Environ(), srv.InheritEnv), srv.Env)
		return &mcp.CommandTransport{
			Command:           cmd,
			TerminateDuration: 2 * time.Second,
		}, nil
	case "http":
		if strings.TrimSpace(srv.URL) == "" {
			return nil, errors.New("http server has empty url")
		}
		transport := &mcp.StreamableClientTransport{
			Endpoint:   endpoint,
			HTTPClient: buildProbeHTTPClient(srv),
		}
		if srv.Anonymous() {
			transport.OAuthHandler = oauth.LoginHint{Server: name}
		}
		return transport, nil
	case "sse":
		if strings.TrimSpace(srv.URL) == "" {
			return nil, errors.New("sse server has empty url")
		}
		return &mcp.SSEClientTransport{
			Endpoint:   endpoint,
			HTTPClient: buildProbeHTTPClient(srv),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported transport %q", srv.Transport)
	}
}

// newProbeExpander resolves references like the runtime does, except that unset variables
// become empty and secret:// references stay as they are.
func newProbeExpander(srv manifest.UpstreamServer) *policy.Expander {
	secrets := &policy.Expander{}
	secrets.Resolve = func(ref string) (string, error) {
		if name, ok := strings.CutPrefix(ref, "${"); ok {
			if val, declared := srv.Env[strings.TrimSuffix(name, "}")]; declared && srv.URL == "" {
				for _, nested := range envPlaceholderRe.FindAllString(val, -1) {
					secrets.Remember(expandEnvPlaceholders(nested))
				}
				return expandEnvPlaceholders(val), nil
			}
		}
		return expandEnvPlaceholders(ref), nil
	}
	return secrets
}

func resolveEnvForProbe(base []string, overrides map[string]string) []string {
	if len(overrides) == 0 {
		return base
	}
	env := append([]string(nil), base...)
	for k, raw := range overrides {
		val := expandEnvPlaceholders(raw)
		env = append(env, k+"="+val)
	}
	return env
}

var envPlaceholderRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expandEnvPlaceholders(s string) string {
	return envPlaceholderRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := envPlaceholderRe.FindStringSubmatch(match)
		if len(sub) != 2 {
			return match
		}
		if v, ok := os.LookupEnv(sub[1]); ok {
			return v
		}
		return ""
	})
}

type headerRoundTripper struct {
	base    http.RoundTripper
	headers map[string]string
}

func (h *headerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	for k, v := range h.headers {
		if v != "" && clone.Header.Get(k) == "" {
			clone.Header.Set(k, v)
		}
	}
	return h.base.RoundTrip(clone)
}

func buildProbeHTTPClient(srv manifest.UpstreamServer) *http.Client {
	hdrs := make(map[string]string, len(srv.Headers)+1)
	for k, v := range srv.Headers {
		hdrs[k] = expandEnvPlaceholders(v)
	}
	if auth := srv.EffectiveAuth(); auth != nil {
		if auth.TokenEnv != "" {
			if tok, ok := os.LookupEnv(auth.TokenEnv); ok && tok != "" {
				hdrs["Authorization"] = "Bearer " + tok
			}
		} else if auth.Token != "" {
			if tok := expandEnvPlaceholders(auth.Token); tok != "" {
				hdrs["Authorization"] = "Bearer " + tok
			}
		}
	}
	if len(hdrs) == 0 {
		return http.DefaultClient
	}
	return &http.Client{
		Transport: &headerRoundTripper{
			base:    http.DefaultTransport,
			headers: hdrs,
		},
	}
}

func listAllTools(ctx context.Context, session *mcp.ClientSession) ([]*mcp.Tool, error) {
	var all []*mcp.Tool
	var cursor string
	for {
		res, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return all, nil
}

func listAllResources(ctx context.Context, session *mcp.ClientSession) ([]*mcp.Resource, error) {
	var all []*mcp.Resource
	var cursor string
	for {
		res, err := session.ListResources(ctx, &mcp.ListResourcesParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		all = append(all, res.Resources...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return all, nil
}

// BuildManifest synthesizes a clean, zero-boilerplate v1.0 manifest containing
// ONLY discovered upstream_servers (tools are discovered dynamically at runtime).
func BuildManifest(discovered *DiscoveryResult, _ map[string]*ProbedServer) *manifest.Manifest {
	m := &manifest.Manifest{
		Version:         manifest.CurrentVersion,
		UpstreamServers: make(map[string]*manifest.UpstreamServer),
	}

	if discovered != nil {
		for _, name := range sortedMapKeys(discovered.Servers) {
			ds := discovered.Servers[name]
			if ds == nil {
				continue
			}
			cp := cloneUpstreamServer(ds.Server)
			m.UpstreamServers[name] = &cp
		}
	}

	m.ApplyDefaults()
	return m
}

// MergeManifest performs a non-destructive merge of discovered upstream_servers into an
// existing manifest for `mcpgw sync`. Existing servers, gateway settings, and policies
// are preserved intact; newly discovered servers are added and recorded in DiffReport.
func MergeManifest(existing, discovered *manifest.Manifest) (*manifest.Manifest, DiffReport) {
	var report DiffReport
	if existing == nil && discovered == nil {
		m := &manifest.Manifest{Version: manifest.CurrentVersion}
		m.ApplyDefaults()
		return m, report
	}
	if existing == nil {
		cp := cloneManifest(discovered)
		cp.ApplyDefaults()
		report.AddedServers = sortedMapKeys(cp.UpstreamServers)
		return cp, report
	}

	merged := cloneManifest(existing)
	if discovered == nil {
		merged.ApplyDefaults()
		report.KeptServers = sortedMapKeys(merged.UpstreamServers)
		return merged, report
	}

	for _, name := range sortedMapKeys(existing.UpstreamServers) {
		report.KeptServers = append(report.KeptServers, name)
		if _, inDisc := discovered.UpstreamServers[name]; !inDisc {
			report.OrphanedServers = append(report.OrphanedServers, name)
		}
	}
	for _, name := range sortedMapKeys(discovered.UpstreamServers) {
		if _, exists := merged.UpstreamServers[name]; exists {
			continue
		}
		if srv := discovered.UpstreamServers[name]; srv != nil {
			cp := cloneUpstreamServer(*srv)
			merged.UpstreamServers[name] = &cp
			report.AddedServers = append(report.AddedServers, name)
		}
	}

	merged.ApplyDefaults()
	return merged, report
}

// SanitizeIdentifier converts an arbitrary client server name into a valid
// identifier matching manifest.ValidIdentifier.
func SanitizeIdentifier(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "_unnamed"
	}
	var b strings.Builder
	b.Grow(len(s) + 1)
	for i, r := range s {
		isAlpha := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_'
		isDigit := r >= '0' && r <= '9'
		if i == 0 && isDigit {
			b.WriteByte('_')
		}
		if isAlpha || isDigit {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "_unnamed"
	}
	return out
}

func cloneManifest(src *manifest.Manifest) *manifest.Manifest {
	if src == nil {
		return nil
	}
	dst := *src
	dst.Policy.RedactPatterns = append([]string(nil), src.Policy.RedactPatterns...)

	dst.UpstreamServers = make(map[string]*manifest.UpstreamServer, len(src.UpstreamServers))
	for k, v := range src.UpstreamServers {
		if v != nil {
			cp := cloneUpstreamServer(*v)
			dst.UpstreamServers[k] = &cp
		}
	}
	return &dst
}

func cloneUpstreamServer(src manifest.UpstreamServer) manifest.UpstreamServer {
	dst := src
	if src.Command != nil {
		dst.Command = append(manifest.CommandList(nil), src.Command...)
	}
	if src.Args != nil {
		dst.Args = append([]string(nil), src.Args...)
	}
	if src.Env != nil {
		dst.Env = make(map[string]string, len(src.Env))
		for k, v := range src.Env {
			dst.Env[k] = v
		}
	}
	dst.InheritEnv = slices.Clone(src.InheritEnv)
	if src.Headers != nil {
		dst.Headers = make(map[string]string, len(src.Headers))
		for k, v := range src.Headers {
			dst.Headers[k] = v
		}
	}
	if src.Auth != nil {
		authCp := *src.Auth
		if src.Auth.Scopes != nil {
			authCp.Scopes = append([]string(nil), src.Auth.Scopes...)
		}
		dst.Auth = &authCp
	}
	if src.MaxRestarts != nil {
		mr := *src.MaxRestarts
		dst.MaxRestarts = &mr
	}
	if src.ReadOnlyTools != nil {
		dst.ReadOnlyTools = append([]string(nil), src.ReadOnlyTools...)
	}
	if src.MutatingTools != nil {
		dst.MutatingTools = append([]string(nil), src.MutatingTools...)
	}
	if src.DenyTools != nil {
		dst.DenyTools = append([]string(nil), src.DenyTools...)
	}
	return dst
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedSet(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
