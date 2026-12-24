package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/daemon"
)

// ConnectCmd bridges stdio to the shared local UDS daemon, auto-starting it on demand.
type ConnectCmd struct {
	Manifest     string        `short:"m" help:"Manifest path passed to auto-started background daemon."`
	Socket       string        `help:"Unix domain socket path (defaults to ~/.mcp_gateway/daemon.sock)."`
	NoAutoStart  bool          `name:"no-auto-start" help:"Fail instead of auto-starting the background daemon when unreachable."`
	Log          string        `help:"Log file for auto-started daemon stderr (defaults to ~/.mcp_gateway/daemon.log)."`
	StartTimeout time.Duration `default:"10s" help:"Maximum time to wait for auto-started daemon to accept connections."`
	Watch        bool          `help:"Enable --watch on auto-started background daemon."`
	ReadOnly     bool          `help:"Enforce read-only mode for this session via the daemon's read-only socket."`
}

func (c *ConnectCmd) Run(app *AppContext) error {
	var extraArgs []string
	if c.Watch {
		extraArgs = append(extraArgs, "--watch")
	}
	if app.Logger.Enabled(app.Ctx, slog.LevelDebug) {
		extraArgs = append(extraArgs, "--verbose")
	}

	manifestPath := strings.TrimSpace(c.Manifest)
	if manifestPath != "" && !strings.EqualFold(manifestPath, "mock") {
		if expanded, err := daemon.ExpandPath(manifestPath); err == nil {
			manifestPath = expanded
		}
	}

	err := daemon.ConnectStdio(app.Ctx, daemon.ConnectOptions{
		SocketPath:   c.Socket,
		ManifestPath: manifestPath,
		LogPath:      c.Log,
		AutoStart:    !c.NoAutoStart,
		StartTimeout: c.StartTimeout,
		ReadOnly:     c.ReadOnly,
		ExtraArgs:    extraArgs,
		Logger:       app.Logger,
	}, os.Stdin, os.Stdout)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
