package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ValidIdentifier enforces strict identifier allowlisting for server names (safe in JS proxy namespaces).
var ValidIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// IsValidIdentifier reports whether s matches the strict identifier allowlist.
func IsValidIdentifier(s string) bool {
	return ValidIdentifier.MatchString(s)
}

// Load reads, parses, applies safe defaults to, and validates a manifest YAML file.
// Secret placeholders (${ENV}, secret://...) are preserved untouched.
func Load(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %q: %w", path, err)
	}
	m, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse manifest %q: %w", path, err)
	}
	return m, nil
}

var (
	allowedTopLevelKeys = map[string]struct{}{
		"version":           {},
		"gateway":           {},
		"upstream_servers":  {},
		"policy":            {},
		"virtual_tables":    {}, // v3.5 legacy compat
		"precompiled_views": {}, // v3.5 legacy compat
		"dag_actions":       {}, // v3.5 legacy compat
	}
	allowedGatewayKeys = map[string]struct{}{
		"name":                    {},
		"blobs_dir":               {},
		"telemetry_path":          {},
		"daemon_socket":           {},
		"default_rpc_timeout":     {},
		"default_rpc_timeout_sec": {}, // v3.5 legacy compat
		"sandbox_timeout":         {},
		"max_output_bytes":        {},
		"max_blob_bytes":          {},
		"default_cache_ttl":       {},
		"max_cache_entries":       {},
		"max_blob_dir_bytes":      {},
		"max_telemetry_bytes":     {},
		"vfs_mount_dir":           {}, // v3.5 legacy compat
		"sqlite_db_path":          {}, // v3.5 legacy compat
		"pin_tables":              {}, // v3.5 legacy compat
		"pin_views":               {}, // v3.5 legacy compat
		"semantic_match":          {}, // v3.5 legacy compat
	}
	allowedPolicyKeys = map[string]struct{}{
		"read_only":       {},
		"default_action":  {},
		"redact_patterns": {},
	}
	allowedUpstreamKeys = map[string]struct{}{
		"transport":        {},
		"mode":             {},
		"command":          {},
		"args":             {},
		"url":              {},
		"env":              {},
		"inherit_env":      {},
		"headers":          {},
		"bearer_token_env": {},
		"auth":             {},
		"idle_timeout":     {},
		"startup_timeout":  {},
		"max_restarts":     {},
		"cache_ttl":        {},
		"read_only_tools":  {},
		"mutating_tools":   {},
		"deny_tools":       {},
		"policy":           {},
	}
	allowedAuthKeys = map[string]struct{}{
		"type":          {},
		"grant":         {},
		"token":         {},
		"token_env":     {},
		"client_id":     {},
		"client_secret": {},
		"token_url":     {},
		"redirect_url":  {},
		"scopes":        {},
	}
)

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

func validateMappingKeys(section string, node *yaml.Node, allowed map[string]struct{}, errs *[]error) {
	node = resolveAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		k := node.Content[i].Value
		if _, ok := allowed[k]; !ok {
			*errs = append(*errs, fmt.Errorf("%s: unknown key %q", section, k))
		}
	}
}

func validateUnknownKeys(doc *yaml.Node) error {
	if doc == nil || doc.Kind == 0 {
		return nil
	}
	root := doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = root.Content[0]
	}
	root = resolveAlias(root)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}

	var errs []error
	validateMappingKeys("manifest", root, allowedTopLevelKeys, &errs)

	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		val := resolveAlias(root.Content[i+1])
		switch key {
		case "gateway":
			validateMappingKeys("gateway", val, allowedGatewayKeys, &errs)
		case "policy":
			validateMappingKeys("policy", val, allowedPolicyKeys, &errs)
		case "upstream_servers":
			if val != nil && val.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(val.Content); j += 2 {
					srvName := val.Content[j].Value
					srvNode := resolveAlias(val.Content[j+1])
					section := "upstream_servers." + srvName
					validateMappingKeys(section, srvNode, allowedUpstreamKeys, &errs)
					if srvNode != nil && srvNode.Kind == yaml.MappingNode {
						for k := 0; k+1 < len(srvNode.Content); k += 2 {
							if srvNode.Content[k].Value == "auth" {
								validateMappingKeys(section+".auth", srvNode.Content[k+1], allowedAuthKeys, &errs)
							}
						}
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

// Parse decodes YAML bytes into a Manifest, applies safe defaults for omitted fields,
// and validates all identifiers, transport settings, policies, unknown keys, and bounds.
// Legacy v3.5/v4.0 SQL keys are silently ignored for seamless backward compatibility.
// Secret placeholders (${ENV}, secret://...) are preserved untouched.
func Parse(data []byte) (*Manifest, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("yaml decode: %w", err)
	}
	if err := validateUnknownKeys(&doc); err != nil {
		return nil, err
	}
	var m Manifest
	if doc.Kind != 0 {
		if err := doc.Decode(&m); err != nil {
			return nil, fmt.Errorf("yaml decode: %w", err)
		}
	}
	m.ApplyDefaults()
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Save validates m and atomically writes it as clean YAML to path.
// It never expands or mutates secret placeholders.
func Save(path string, m *Manifest) error {
	if m == nil {
		return errors.New("manifest is nil")
	}
	if err := m.Validate(); err != nil {
		return fmt.Errorf("validate before save: %w", err)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(m); err != nil {
		_ = enc.Close()
		return fmt.Errorf("yaml encode: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("yaml encoder close: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create manifest directory %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".mcpgw-manifest-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp manifest: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp manifest: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp manifest: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp manifest to %q: %w", path, err)
	}
	cleanup = false
	return nil
}

// ApplyDefaults populates safe default values for omitted fields without overwriting
// explicitly provided values (including invalid ones that Validate must catch).
func (m *Manifest) ApplyDefaults() {
	if m.Version == "" {
		m.Version = CurrentVersion
	}
	if m.Gateway.Name == "" {
		m.Gateway.Name = "mcpgw"
	}
	if m.Gateway.BlobsDir == "" {
		m.Gateway.BlobsDir = DefaultBlobsDir
	}
	if m.Gateway.TelemetryPath == "" {
		m.Gateway.TelemetryPath = DefaultTelemetryPath
	}
	if m.Gateway.DaemonSocket == "" {
		m.Gateway.DaemonSocket = DefaultDaemonSocket
	}
	if !m.Gateway.rpcTimeoutSet && m.Gateway.DefaultRPCTimeout == 0 {
		m.Gateway.DefaultRPCTimeout = Duration(DefaultRPCTimeout)
	}
	if !m.Gateway.sandboxTimeoutSet && m.Gateway.SandboxTimeout == 0 {
		m.Gateway.SandboxTimeout = Duration(DefaultSandboxTimeout)
	}
	if !m.Gateway.maxOutputBytesSet && m.Gateway.MaxOutputBytes == 0 {
		m.Gateway.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if !m.Gateway.maxBlobBytesSet && m.Gateway.MaxBlobBytes == 0 {
		m.Gateway.MaxBlobBytes = DefaultMaxBlobBytes
	}
	if !m.Gateway.defaultCacheTTLSet && m.Gateway.DefaultCacheTTL == 0 {
		m.Gateway.DefaultCacheTTL = Duration(DefaultCacheTTL)
	}
	if !m.Gateway.maxCacheEntriesSet && m.Gateway.MaxCacheEntries == 0 {
		m.Gateway.MaxCacheEntries = DefaultMaxCacheEntries
	}
	if !m.Gateway.maxBlobDirBytesSet && m.Gateway.MaxBlobDirBytes == 0 {
		m.Gateway.MaxBlobDirBytes = DefaultMaxBlobDirBytes
	}
	if !m.Gateway.maxTelemetryBytesSet && m.Gateway.MaxTelemetryBytes == 0 {
		m.Gateway.MaxTelemetryBytes = DefaultMaxTelemetryBytes
	}

	if m.UpstreamServers == nil {
		m.UpstreamServers = make(map[string]*UpstreamServer)
	}
	for _, srv := range m.UpstreamServers {
		if srv == nil {
			continue
		}
		if srv.Mode == "" {
			srv.Mode = "live"
		}
		if srv.Transport == "" {
			if srv.URL != "" && len(srv.Command) == 0 {
				srv.Transport = "http"
			} else {
				srv.Transport = "stdio"
			}
		}
		if srv.IdleTimeout == 0 {
			srv.IdleTimeout = Duration(DefaultIdleTimeout)
		}
		if srv.StartupTimeout == 0 {
			srv.StartupTimeout = Duration(DefaultStartupTimeout)
		}
	}

	if m.Policy.DefaultAction == "" {
		m.Policy.DefaultAction = "allow"
	}
}

func validateGrant(srv *UpstreamServer) error {
	auth := srv.Auth
	switch auth.Grant {
	case "", GrantClientCredentials, GrantAuthorizationCode:
	default:
		return fmt.Errorf("unsupported auth.grant %q (want %s or %s)", auth.Grant, GrantClientCredentials, GrantAuthorizationCode)
	}
	if auth.Grant != "" && auth.Type != "oauth2" {
		return errors.New("auth.grant requires auth.type oauth2")
	}
	if auth.Grant != GrantAuthorizationCode {
		if auth.RedirectURL != "" {
			return fmt.Errorf("auth.redirect_url requires auth.grant %s", GrantAuthorizationCode)
		}
		return nil
	}
	if srv.Transport != "http" {
		return fmt.Errorf("auth.grant %s requires the http transport", GrantAuthorizationCode)
	}
	if auth.TokenURL != "" || auth.Token != "" || auth.TokenEnv != "" || srv.BearerTokenEnv != "" {
		return fmt.Errorf("auth.grant %s does not accept token, token_env, token_url, or bearer_token_env, because the login supplies them", GrantAuthorizationCode)
	}
	if auth.ClientSecret != "" && auth.ClientID == "" {
		return errors.New("auth.client_secret requires auth.client_id")
	}
	if auth.RedirectURL == "" {
		return nil
	}
	// The browser sends the authorization code here, so it must stay on this machine.
	u, err := url.Parse(auth.RedirectURL)
	if err != nil || u.Scheme != "http" || u.Port() == "" || u.Port() == "0" || u.RawQuery != "" || u.Fragment != "" ||
		(u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") {
		return errors.New("auth.redirect_url must look like http://127.0.0.1:PORT/path or http://localhost:PORT/path")
	}
	return nil
}

// Validate checks server identifiers, bounds, transport constraints, policies, and regexes.
func (m *Manifest) Validate() error {
	var errs []error

	if m.Gateway.EffectiveRPCTimeout() <= 0 {
		errs = append(errs, errors.New("gateway.default_rpc_timeout must be positive"))
	}
	if m.Gateway.SandboxTimeout.Duration() <= 0 {
		errs = append(errs, errors.New("gateway.sandbox_timeout must be positive"))
	}
	if m.Gateway.MaxOutputBytes <= 0 {
		errs = append(errs, errors.New("gateway.max_output_bytes must be positive"))
	}
	if m.Gateway.MaxBlobBytes <= 0 {
		errs = append(errs, errors.New("gateway.max_blob_bytes must be positive"))
	}
	if m.Gateway.DefaultCacheTTL.Duration() < 0 {
		errs = append(errs, errors.New("gateway.default_cache_ttl must be non-negative"))
	}
	if m.Gateway.MaxCacheEntries <= 0 {
		errs = append(errs, errors.New("gateway.max_cache_entries must be positive"))
	}
	if m.Gateway.MaxBlobDirBytes <= 0 {
		errs = append(errs, errors.New("gateway.max_blob_dir_bytes must be positive"))
	}
	if m.Gateway.MaxTelemetryBytes <= 0 {
		errs = append(errs, errors.New("gateway.max_telemetry_bytes must be positive"))
	}

	for name, srv := range m.UpstreamServers {
		if !IsValidIdentifier(name) {
			errs = append(errs, fmt.Errorf("upstream_servers.%q: invalid identifier (must match %s)", name, ValidIdentifier.String()))
		}
		if srv == nil {
			errs = append(errs, fmt.Errorf("upstream_servers.%s: definition is nil", name))
			continue
		}
		switch srv.Transport {
		case "stdio":
			if srv.Mode == "live" && len(srv.Command) == 0 {
				errs = append(errs, fmt.Errorf("upstream_servers.%s: stdio transport requires non-empty command", name))
			}
		case "http", "sse":
			if srv.Mode == "live" && strings.TrimSpace(srv.URL) == "" {
				errs = append(errs, fmt.Errorf("upstream_servers.%s: %s transport requires non-empty url", name, srv.Transport))
			}
		default:
			errs = append(errs, fmt.Errorf("upstream_servers.%s: unsupported transport %q (want stdio, http, or sse)", name, srv.Transport))
		}
		switch srv.Mode {
		case "live", "mock":
		default:
			errs = append(errs, fmt.Errorf("upstream_servers.%s: unsupported mode %q (want live or mock)", name, srv.Mode))
		}
		for i, env := range srv.InheritEnv {
			if env != "*" && !IsValidIdentifier(env) {
				errs = append(errs, fmt.Errorf("upstream_servers.%s: inherit_env[%d] %q must be a variable name or \"*\"", name, i, env))
			}
		}
		if srv.IdleTimeout.Duration() < 0 {
			errs = append(errs, fmt.Errorf("upstream_servers.%s: idle_timeout must be non-negative", name))
		}
		if srv.StartupTimeout.Duration() <= 0 {
			errs = append(errs, fmt.Errorf("upstream_servers.%s: startup_timeout must be positive", name))
		}
		if srv.MaxRestarts != nil && *srv.MaxRestarts < 0 {
			errs = append(errs, fmt.Errorf("upstream_servers.%s: max_restarts must be non-negative", name))
		}
		if srv.CacheTTL.Duration() < 0 {
			errs = append(errs, fmt.Errorf("upstream_servers.%s: cache_ttl must be non-negative", name))
		}
		switch strings.ToLower(strings.TrimSpace(srv.Policy)) {
		case "", "allow", "deny", "dry_run_only":
		default:
			errs = append(errs, fmt.Errorf("upstream_servers.%s: unsupported policy %q (want allow, deny, or dry_run_only)", name, srv.Policy))
		}
		if srv.Auth != nil {
			switch srv.Auth.Type {
			case "", "none", "bearer", "oauth2":
			default:
				errs = append(errs, fmt.Errorf("upstream_servers.%s: unsupported auth.type %q", name, srv.Auth.Type))
			}
			if err := validateGrant(srv); err != nil {
				errs = append(errs, fmt.Errorf("upstream_servers.%s: %w", name, err))
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(m.Policy.DefaultAction)) {
	case "", "allow", "deny", "dry_run_only":
	default:
		errs = append(errs, fmt.Errorf("policy.default_action %q must be allow, deny, or dry_run_only", m.Policy.DefaultAction))
	}

	for i, pat := range m.Policy.RedactPatterns {
		if _, err := regexp.Compile(pat); err != nil {
			errs = append(errs, fmt.Errorf("policy.redact_patterns[%d] %q: %w", i, pat, err))
		}
	}

	return errors.Join(errs...)
}
