package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/coreaiutils/mcp-gateway/internal/daemon"
	"github.com/coreaiutils/mcp-gateway/internal/server"
)

// DaemonCmd groups the commands that manage the shared local UDS daemon.
type DaemonCmd struct {
	Status DaemonStatusCmd `cmd:"" help:"Show the running daemon's PID, version, and files (exit code 1 if it is not running)."`
	Stop   DaemonStopCmd   `cmd:"" help:"Stop the daemon and wait for it to finish. The next client request starts it again."`
}

// DaemonStatusCmd reports whether the shared daemon is running and which version it runs.
type DaemonStatusCmd struct {
	Socket string `help:"Unix domain socket path (defaults to ~/.mcp_gateway/daemon.sock)."`
	JSON   bool   `help:"Emit machine-readable JSON output."`
}

type daemonStatusReport struct {
	Running          bool   `json:"running"`
	PID              int    `json:"pid,omitzero"`
	Version          string `json:"version,omitempty"`
	InstalledVersion string `json:"installed_version"`
	Socket           string `json:"socket,omitempty"`
	ReadOnlySocket   string `json:"read_only_socket,omitempty"`
	Log              string `json:"log,omitempty"`
	Error            string `json:"error,omitempty"`
}

func (c *DaemonStatusCmd) Run(app *AppContext) error {
	st, err := daemon.Inspect(app.Ctx, c.Socket)
	if err != nil && !errors.Is(err, daemon.ErrNotRunning) {
		return err
	}
	report := daemonStatusReport{
		Running:          err == nil,
		PID:              st.PID,
		Version:          st.Version,
		InstalledVersion: server.ServerVersion,
		Socket:           st.SocketPath,
		ReadOnlySocket:   st.ReadOnlySocket,
		Log:              st.LogPath,
	}
	if st.ProbeErr != nil {
		report.Error = st.ProbeErr.Error()
	}
	if c.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if encErr := enc.Encode(report); encErr != nil {
			return encErr
		}
	} else if report.Running {
		printDaemonStatus(report)
	}
	return err
}

func printDaemonStatus(r daemonStatusReport) {
	version := r.Version
	if version == "" {
		version = "unknown (" + r.Error + ")"
	}
	fmt.Printf("running, pid %d\n", r.PID)
	fmt.Printf("  version          : %s\n", version)
	fmt.Printf("  socket           : %s\n", r.Socket)
	fmt.Printf("  read-only socket : %s\n", r.ReadOnlySocket)
	if r.Log != "" {
		fmt.Printf("  log              : %s\n", r.Log)
	}
	if r.Version != "" && r.Version != r.InstalledVersion {
		fmt.Printf("[WARN] this mcpgw is %s; run `mcpgw daemon stop` so the next request starts that version\n", r.InstalledVersion)
	}
}

// DaemonStopCmd shuts the shared daemon down.
type DaemonStopCmd struct {
	Socket string `help:"Unix domain socket path (defaults to ~/.mcp_gateway/daemon.sock)."`
}

func (c *DaemonStopCmd) Run(app *AppContext) error {
	pid, err := daemon.Stop(app.Ctx, c.Socket)
	if errors.Is(err, daemon.ErrNotRunning) {
		fmt.Println("not running")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Printf("stopped, pid %d\n", pid)
	return nil
}
