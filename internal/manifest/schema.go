package manifest

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// CurrentVersion is the latest manifest schema version.
	CurrentVersion = "1.0"

	DefaultBlobsDir       = "~/.mcp_gateway/blobs"
	DefaultTelemetryPath  = "~/.mcp_gateway/telemetry.jsonl"
	DefaultDaemonSocket   = "~/.mcp_gateway/daemon.sock"
	DefaultRPCTimeout     = 15 * time.Second
	DefaultSandboxTimeout = 30 * time.Second
	DefaultMaxOutputBytes    = 16384
	DefaultMaxBlobBytes      = 10 * 1024 * 1024 // 10 MiB
	DefaultCacheTTL          = 300 * time.Second
	DefaultIdleTimeout       = 5 * time.Minute
	DefaultStartupTimeout    = 15 * time.Second
	DefaultMaxRestarts       = 3
	DefaultMaxCacheEntries   = 1000
	DefaultMaxBlobDirBytes   = 256 << 20 // 256 MiB
	DefaultMaxTelemetryBytes = 50 << 20  // 50 MiB
)

// Duration is a YAML-friendly wrapper around time.Duration.
// It accepts Go duration strings (e.g. "15s", "5m") as well as numeric seconds.
type Duration time.Duration

// Duration returns the underlying time.Duration.
func (d Duration) Duration() time.Duration {
	return time.Duration(d)
}

// UnmarshalYAML decodes either a duration string or numeric seconds.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a scalar, got kind %d", value.Kind)
	}
	raw := strings.TrimSpace(value.Value)
	if raw == "" || value.Tag == "!!null" {
		*d = 0
		return nil
	}
	if parsed, err := time.ParseDuration(raw); err == nil {
		*d = Duration(parsed)
		return nil
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil {
		*d = Duration(secs * float64(time.Second))
		return nil
	}
	return fmt.Errorf("invalid duration %q", raw)
}

// MarshalYAML encodes the duration as a canonical Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// CommandList supports both YAML sequences (["npx", "-y", "pkg"]) and
// scalar commands ("npx", paired with args: ["-y", "pkg"]).
type CommandList []string

// UnmarshalYAML accepts either a single command string or a sequence of strings.
func (c *CommandList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag == "!!null" || value.Value == "" {
			*c = nil
			return nil
		}
		*c = CommandList{value.Value}
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := value.Decode(&items); err != nil {
			return err
		}
		*c = CommandList(items)
		return nil
	default:
		return fmt.Errorf("command must be a string or list of strings")
	}
}

// MarshalYAML encodes single-element commands as a string and multi-element as a list.
func (c CommandList) MarshalYAML() (any, error) {
	if len(c) == 1 {
		return c[0], nil
	}
	return []string(c), nil
}

// Manifest is the top-level declarative Code-Mode gateway configuration (v1.0).
// Legacy v3.5/v4.0 SQL keys (virtual_tables, precompiled_views, dag_actions,
// vfs_mount_dir, sqlite_db_path) are ignored cleanly during YAML unmarshaling.
// Raw secret placeholders (${ENV_VAR}, secret://...) are kept intact and never mutated.
type Manifest struct {
	Version         string                     `yaml:"version"`
	Gateway         GatewayConfig              `yaml:"gateway"`
	UpstreamServers map[string]*UpstreamServer `yaml:"upstream_servers"`
	Policy          PolicyConfig               `yaml:"policy,omitempty"`
}

// GatewayConfig holds global runtime limits and filesystem paths.
type GatewayConfig struct {
	Name              string   `yaml:"name"`
	BlobsDir          string   `yaml:"blobs_dir,omitempty"`
	TelemetryPath     string   `yaml:"telemetry_path,omitempty"`
	DaemonSocket      string   `yaml:"daemon_socket,omitempty"`
	DefaultRPCTimeout Duration `yaml:"default_rpc_timeout,omitempty"`
	SandboxTimeout    Duration `yaml:"sandbox_timeout,omitempty"`
	MaxOutputBytes    int      `yaml:"max_output_bytes,omitempty"`
	MaxBlobBytes      int64    `yaml:"max_blob_bytes,omitempty"`
	DefaultCacheTTL   Duration `yaml:"default_cache_ttl,omitempty"`
	MaxCacheEntries   int      `yaml:"max_cache_entries,omitempty"`
	MaxBlobDirBytes   int64    `yaml:"max_blob_dir_bytes,omitempty"`
	MaxTelemetryBytes int64    `yaml:"max_telemetry_bytes,omitempty"`

	// Explicit presence tracking so 0/negative values in YAML are validated cleanly.
	rpcTimeoutSet        bool
	sandboxTimeoutSet    bool
	maxOutputBytesSet    bool
	maxBlobBytesSet      bool
	defaultCacheTTLSet   bool
	maxCacheEntriesSet   bool
	maxBlobDirBytesSet   bool
	maxTelemetryBytesSet bool
}

// UnmarshalYAML decodes GatewayConfig, mapping legacy default_rpc_timeout_sec into
// DefaultRPCTimeout and ignoring legacy SQL/VFS keys cleanly.
func (g *GatewayConfig) UnmarshalYAML(value *yaml.Node) error {
	type rawGateway struct {
		Name                 string   `yaml:"name"`
		BlobsDir             string   `yaml:"blobs_dir,omitempty"`
		TelemetryPath        string   `yaml:"telemetry_path,omitempty"`
		DaemonSocket         string   `yaml:"daemon_socket,omitempty"`
		DefaultRPCTimeout    Duration `yaml:"default_rpc_timeout,omitempty"`
		DefaultRPCTimeoutSec float64  `yaml:"default_rpc_timeout_sec,omitempty"`
		SandboxTimeout       Duration `yaml:"sandbox_timeout,omitempty"`
		MaxOutputBytes       int      `yaml:"max_output_bytes,omitempty"`
		MaxBlobBytes         int64    `yaml:"max_blob_bytes,omitempty"`
		DefaultCacheTTL      Duration `yaml:"default_cache_ttl,omitempty"`
		MaxCacheEntries      int      `yaml:"max_cache_entries,omitempty"`
		MaxBlobDirBytes      int64    `yaml:"max_blob_dir_bytes,omitempty"`
		MaxTelemetryBytes    int64    `yaml:"max_telemetry_bytes,omitempty"`
	}
	var aux rawGateway
	if err := value.Decode(&aux); err != nil {
		return err
	}

	g.Name = aux.Name
	g.BlobsDir = aux.BlobsDir
	g.TelemetryPath = aux.TelemetryPath
	g.DaemonSocket = aux.DaemonSocket
	g.DefaultRPCTimeout = aux.DefaultRPCTimeout
	g.SandboxTimeout = aux.SandboxTimeout
	g.MaxOutputBytes = aux.MaxOutputBytes
	g.MaxBlobBytes = aux.MaxBlobBytes
	g.DefaultCacheTTL = aux.DefaultCacheTTL
	g.MaxCacheEntries = aux.MaxCacheEntries
	g.MaxBlobDirBytes = aux.MaxBlobDirBytes
	g.MaxTelemetryBytes = aux.MaxTelemetryBytes

	hasNewRPCTimeout := false
	hasLegacyRPCTimeoutSec := false
	if value.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(value.Content); i += 2 {
			switch value.Content[i].Value {
			case "default_rpc_timeout":
				hasNewRPCTimeout = true
				g.rpcTimeoutSet = true
			case "default_rpc_timeout_sec":
				hasLegacyRPCTimeoutSec = true
				g.rpcTimeoutSet = true
			case "sandbox_timeout":
				g.sandboxTimeoutSet = true
			case "max_output_bytes":
				g.maxOutputBytesSet = true
			case "max_blob_bytes":
				g.maxBlobBytesSet = true
			case "default_cache_ttl":
				g.defaultCacheTTLSet = true
			case "max_cache_entries":
				g.maxCacheEntriesSet = true
			case "max_blob_dir_bytes":
				g.maxBlobDirBytesSet = true
			case "max_telemetry_bytes":
				g.maxTelemetryBytesSet = true
			}
		}
	}
	if !hasNewRPCTimeout && hasLegacyRPCTimeoutSec {
		g.DefaultRPCTimeout = Duration(aux.DefaultRPCTimeoutSec * float64(time.Second))
	}
	return nil
}

// EffectiveRPCTimeout returns the resolved per-RPC timeout.
func (g *GatewayConfig) EffectiveRPCTimeout() time.Duration {
	return g.DefaultRPCTimeout.Duration()
}

// Values of AuthConfig.Grant.
const (
	GrantClientCredentials = "client_credentials"
	// GrantAuthorizationCode uses the login that "mcpgw auth login" stored.
	GrantAuthorizationCode = "authorization_code"
)

// AuthConfig configures HTTP/SSE upstream authentication without storing plaintext secrets.
type AuthConfig struct {
	Type         string   `yaml:"type,omitempty"`          // "none" | "bearer" | "oauth2"
	Grant        string   `yaml:"grant,omitempty"`         // oauth2: "" = GrantClientCredentials | GrantAuthorizationCode
	Token        string   `yaml:"token,omitempty"`         // Raw placeholder (${VAR} or secret://...)
	TokenEnv     string   `yaml:"token_env,omitempty"`     // Env var name holding bearer token
	ClientID     string   `yaml:"client_id,omitempty"`     // OAuth 2.1 client ID
	ClientSecret string   `yaml:"client_secret,omitempty"` // OAuth 2.1 client secret placeholder
	TokenURL     string   `yaml:"token_url,omitempty"`     // OAuth 2.1 token endpoint
	RedirectURL  string   `yaml:"redirect_url,omitempty"`  // Loopback callback registered for client_id; default: any free port
	Scopes       []string `yaml:"scopes,omitempty"`        // OAuth 2.1 scopes
}

// UpstreamServer describes a downstream MCP server managed by the persistent pool.
type UpstreamServer struct {
	Transport      string            `yaml:"transport,omitempty"`        // "stdio" | "http" | "sse"
	Mode           string            `yaml:"mode,omitempty"`             // "live" | "mock"
	Command        CommandList       `yaml:"command,omitempty"`          // Executable (or full argv in v3.5)
	Args           []string          `yaml:"args,omitempty"`             // Extra argv
	URL            string            `yaml:"url,omitempty"`              // Endpoint for http/sse
	Env            map[string]string `yaml:"env,omitempty"`              // Raw ${VAR} / secret:// placeholders
	InheritEnv     []string          `yaml:"inherit_env,omitempty"`      // Extra gateway variables a stdio child receives ("*" = all)
	Headers        map[string]string `yaml:"headers,omitempty"`          // Raw HTTP headers
	BearerTokenEnv string            `yaml:"bearer_token_env,omitempty"` // v3.5 compat
	Auth           *AuthConfig       `yaml:"auth,omitempty"`             // HTTP/SSE auth block
	IdleTimeout    Duration          `yaml:"idle_timeout,omitempty"`     // Reap idle stdio process after duration
	StartupTimeout Duration          `yaml:"startup_timeout,omitempty"`  // Initialize handshake timeout
	MaxRestarts    *int              `yaml:"max_restarts,omitempty"`     // Crash restart cap (nil = DefaultMaxRestarts, 0 = disable restarts)
	CacheTTL       Duration          `yaml:"cache_ttl,omitempty"`        // Optional per-server read cache TTL override
	ReadOnlyTools  []string          `yaml:"read_only_tools,omitempty"`  // Explicit read-only tool overrides
	MutatingTools  []string          `yaml:"mutating_tools,omitempty"`   // Explicit mutating tool overrides (highest precedence)
	DenyTools      []string          `yaml:"deny_tools,omitempty"`       // Explicitly forbidden tool names
	Policy         string            `yaml:"policy,omitempty"`           // "" | "allow" | "deny" | "dry_run_only"

	cacheTTLSet bool
}

// UnmarshalYAML tracks explicitly set fields such as cache_ttl.
func (u *UpstreamServer) UnmarshalYAML(value *yaml.Node) error {
	type rawUpstream UpstreamServer
	var aux rawUpstream
	if err := value.Decode(&aux); err != nil {
		return err
	}
	*u = UpstreamServer(aux)
	if value.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(value.Content); i += 2 {
			if value.Content[i].Value == "cache_ttl" {
				u.cacheTTLSet = true
			}
		}
	}
	return nil
}

// EffectiveMaxRestarts returns the configured crash restart cap, honoring an
// explicit 0 and falling back to DefaultMaxRestarts when unset.
func (u *UpstreamServer) EffectiveMaxRestarts() int {
	if u != nil && u.MaxRestarts != nil {
		return *u.MaxRestarts
	}
	return DefaultMaxRestarts
}

// FullCommand returns the resolved binary path and argument slice combining sequence and scalar/args styles.
func (u *UpstreamServer) FullCommand() (string, []string) {
	if len(u.Command) == 0 {
		return "", nil
	}
	bin := u.Command[0]
	totalArgs := len(u.Command) - 1 + len(u.Args)
	if totalArgs == 0 {
		return bin, nil
	}
	args := make([]string, 0, totalArgs)
	args = append(args, u.Command[1:]...)
	args = append(args, u.Args...)
	return bin, args
}

// EffectiveAuth returns a normalized AuthConfig incorporating legacy bearer_token_env.
func (u *UpstreamServer) EffectiveAuth() *AuthConfig {
	if u.Auth != nil {
		cp := *u.Auth
		if cp.TokenEnv == "" && u.BearerTokenEnv != "" {
			cp.TokenEnv = u.BearerTokenEnv
		}
		if cp.Type == "" && (cp.Token != "" || cp.TokenEnv != "") {
			cp.Type = "bearer"
		}
		return &cp
	}
	if u.BearerTokenEnv != "" {
		return &AuthConfig{
			Type:     "bearer",
			TokenEnv: u.BearerTokenEnv,
		}
	}
	return nil
}

// UsesLogin reports whether the server needs "mcpgw auth login".
func (u *UpstreamServer) UsesLogin() bool {
	return u.Auth != nil && u.Auth.Type == "oauth2" && u.Auth.Grant == GrantAuthorizationCode
}

// Anonymous reports whether the manifest declares no credential for a remote server.
func (u *UpstreamServer) Anonymous() bool {
	if auth := u.EffectiveAuth(); auth != nil && auth.Type != "" && auth.Type != "none" {
		return false
	}
	for name := range u.Headers {
		if strings.EqualFold(name, "Authorization") {
			return false
		}
	}
	return true
}

// EffectiveCacheTTL resolves the cache TTL for this server, falling back to defaultTTL
// when cache_ttl was not explicitly specified.
func (u *UpstreamServer) EffectiveCacheTTL(defaultTTL time.Duration) time.Duration {
	if u.CacheTTL > 0 || u.cacheTTLSet {
		return u.CacheTTL.Duration()
	}
	return defaultTTL
}

// PolicyConfig holds global security and redaction rules.
type PolicyConfig struct {
	ReadOnly       bool     `yaml:"read_only,omitempty"`
	DefaultAction  string   `yaml:"default_action,omitempty"` // "" | "allow" | "deny" | "dry_run_only"
	RedactPatterns []string `yaml:"redact_patterns,omitempty"`
}

// DefaultManifest returns the built-in self-test / mock manifest matching the
// deterministic reference fixtures (github, linear, prometheus, slack, sre_kb).
func DefaultManifest() *Manifest {
	m := &Manifest{
		Version: CurrentVersion,
		Gateway: GatewayConfig{
			Name:              "mcpgw-self-test",
			BlobsDir:          DefaultBlobsDir,
			TelemetryPath:     DefaultTelemetryPath,
			DaemonSocket:      DefaultDaemonSocket,
			DefaultRPCTimeout: Duration(DefaultRPCTimeout),
			SandboxTimeout:    Duration(DefaultSandboxTimeout),
			MaxOutputBytes:    DefaultMaxOutputBytes,
			MaxBlobBytes:      DefaultMaxBlobBytes,
			DefaultCacheTTL:   Duration(DefaultCacheTTL),
			MaxCacheEntries:   DefaultMaxCacheEntries,
			MaxBlobDirBytes:   DefaultMaxBlobDirBytes,
			MaxTelemetryBytes: DefaultMaxTelemetryBytes,
		},
		UpstreamServers: map[string]*UpstreamServer{
			"github": {
				Transport: "stdio",
				Mode:      "mock",
				Command:   CommandList{"npx", "-y", "@modelcontextprotocol/server-github"},
				Env: map[string]string{
					"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}",
				},
			},
			"linear": {
				Transport:      "http",
				Mode:           "mock",
				URL:            "https://mcp.linear.app/sse",
				BearerTokenEnv: "LINEAR_API_KEY",
			},
			"prometheus": {
				Transport: "stdio",
				Mode:      "mock",
				Command:   CommandList{"python3", "-m", "mcp_server_prometheus"},
				Env: map[string]string{
					"PROMETHEUS_URL": "${PROMETHEUS_URL}",
				},
			},
			"slack": {
				Transport: "stdio",
				Mode:      "mock",
				Command:   CommandList{"npx", "-y", "@modelcontextprotocol/server-slack"},
				Env: map[string]string{
					"SLACK_BOT_TOKEN": "${SLACK_BOT_TOKEN}",
				},
			},
			"sre_kb": {
				Transport: "stdio",
				Mode:      "mock",
				Command:   CommandList{"npx", "-y", "@internal/sre-runbooks-mcp"},
			},
		},
	}
	m.ApplyDefaults()
	return m
}
