package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/alecthomas/kong"
	"github.com/coreaiutils/mcp-gateway/internal/daemon"
	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/server"
)

const defaultManifestRelPath = "~/.mcp_gateway/gateway_manifest.yaml"

// CLI is the root Kong command tree for mcpgw.
type CLI struct {
	Verbose bool             `short:"v" help:"Enable debug logging to stderr (never stdout)."`
	Version kong.VersionFlag `name:"version" help:"Print mcpgw version and exit."`

	Serve   ServeCmd   `cmd:"" help:"Run the MCP gateway server (stdio, uds, or http)."`
	Connect ConnectCmd `cmd:"" help:"Bridge stdio to the shared local UDS daemon (auto-starts daemon if needed)."`
	Daemon  DaemonCmd  `cmd:"" help:"Inspect or stop the shared local UDS daemon."`
	Auth    AuthCmd    `cmd:"" help:"Sign in to remote MCP servers that use OAuth."`
	Init    InitCmd    `cmd:"" help:"Discover local MCP client configs, probe servers, and generate gateway_manifest.yaml."`
	Sync    SyncCmd    `cmd:"" help:"Non-destructively merge newly discovered MCP servers/tools into an existing manifest."`
	Install InstallCmd `cmd:"" help:"Install mcpgw into Claude Code, Codex CLI, or Cursor configs with timestamped backups."`
	Doctor  DoctorCmd  `cmd:"" help:"Validate manifest, run 5-step MCP self-test, and optionally ping live upstreams."`
	Bench   BenchCmd   `cmd:"" help:"Run empirical Code-Mode benchmarks (O(1) tokens, startup, cache, Context Firewall, mcp.parallel)."`
	Stats   StatsCmd   `cmd:"" help:"Display accumulated JSONL telemetry metrics (token savings, cache hits, blob offloads, P50/P95 latencies)."`
}

// AppContext carries shared logger and signal-aware context into every subcommand.
type AppContext struct {
	Ctx    context.Context
	Logger *slog.Logger
}

func main() {
	// Invariant 5: Configure global slog handler on os.Stderr BEFORE parsing or running anything
	// so no diagnostic byte ever pollutes os.Stdout in stdio MCP mode.
	levelVar := new(slog.LevelVar)
	levelVar.Set(slog.LevelInfo)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: levelVar,
	}))
	slog.SetDefault(logger)

	var cli CLI
	kctx := kong.Parse(&cli,
		kong.Name("mcpgw"),
		kong.Description("Code-Mode MCP Gateway — O(1) 2-tool surface (search_tools + execute), pure-Go BM25 discovery, isolated goja JS sandbox, TTL response cache, SHA-256 blob store, and shared local daemon."),
		kong.UsageOnError(),
		kong.Vars{"version": server.ServerVersion},
	)

	if cli.Verbose {
		levelVar.Set(slog.LevelDebug)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	app := &AppContext{
		Ctx:    ctx,
		Logger: logger,
	}

	if err := kctx.Run(app); err != nil {
		if errors.Is(err, context.Canceled) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "mcpgw: error: %v\n", err)
		os.Exit(1)
	}
}

// loadManifestForCommand resolves and loads a manifest YAML file.
// Pass "mock" to use the built-in self-test manifest. If explicit is empty,
// checks ~/.mcp_gateway/gateway_manifest.yaml and falls back to DefaultManifest if absent.
func loadManifestForCommand(explicit string, logger *slog.Logger) (*manifest.Manifest, string, error) {
	trimmed := strings.TrimSpace(explicit)
	if strings.EqualFold(trimmed, "mock") {
		m := manifest.DefaultManifest()
		return m, "", nil
	}

	if trimmed != "" {
		expanded, err := daemon.ExpandPath(trimmed)
		if err != nil {
			return nil, "", fmt.Errorf("expand manifest path %q: %w", trimmed, err)
		}
		m, err := manifest.Load(expanded)
		if err != nil {
			return nil, "", err
		}
		return m, expanded, nil
	}

	defaultPath, err := daemon.ExpandPath(defaultManifestRelPath)
	if err == nil {
		if _, statErr := os.Stat(defaultPath); statErr == nil {
			m, loadErr := manifest.Load(defaultPath)
			if loadErr != nil {
				return nil, "", loadErr
			}
			return m, defaultPath, nil
		}
	}

	if logger != nil {
		logger.Warn("no manifest found at default path; using built-in mock manifest", "default_path", defaultManifestRelPath)
	}
	return manifest.DefaultManifest(), "", nil
}

func defaultManifestPath() (string, error) {
	p, err := daemon.ExpandPath(defaultManifestRelPath)
	if err != nil {
		return "", err
	}
	return filepath.Clean(p), nil
}

func splitCSV(items []string) []string {
	var out []string
	for _, raw := range items {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}
