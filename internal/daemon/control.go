package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// stopTimeout leaves room for DefaultShutdownGrace.
	stopTimeout = 15 * time.Second
	// probeTimeout bounds asking a running daemon for its version.
	probeTimeout = 3 * time.Second
)

// ErrNotRunning is returned when no daemon holds the lockfile next to the socket.
var ErrNotRunning = errors.New("daemon: not running")

// Status describes the daemon that serves a Unix domain socket.
type Status struct {
	PID            int
	Version        string
	SocketPath     string
	ReadOnlySocket string
	// LogPath is empty when the default log file does not exist.
	LogPath string
	// ProbeErr explains why a running daemon did not report its version.
	ProbeErr error
}

// Inspect reports on the daemon behind sockPath, or returns ErrNotRunning.
func Inspect(ctx context.Context, sockPath string) (Status, error) {
	sockPath, pid, err := findDaemon(sockPath)
	if err != nil {
		return Status{}, err
	}
	st := Status{PID: pid, SocketPath: sockPath, ReadOnlySocket: ReadOnlySocketPath(sockPath)}
	if logPath := filepath.Join(filepath.Dir(sockPath), "daemon.log"); fileExists(logPath) {
		st.LogPath = logPath
	}
	st.Version, st.ProbeErr = probeVersion(ctx, st.ReadOnlySocket)
	return st, nil
}

// Stop asks the daemon behind sockPath to shut down and waits until it has released its lock.
// It returns the PID that was stopped, or ErrNotRunning.
func Stop(ctx context.Context, sockPath string) (int, error) {
	sockPath, pid, err := findDaemon(sockPath)
	if err != nil {
		return 0, err
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return pid, fmt.Errorf("daemon: stop pid %d: %w", pid, err)
	}

	ctx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()
	for {
		// An open client may already have started the next daemon.
		_, current, err := findDaemon(sockPath)
		if errors.Is(err, ErrNotRunning) || (err == nil && current != pid) {
			return pid, nil
		}
		select {
		case <-ctx.Done():
			return pid, fmt.Errorf("daemon: pid %d is still shutting down: %w", pid, ctx.Err())
		case <-time.After(maxPollBackoff):
		}
	}
}

// findDaemon returns the expanded socket path and the PID of its daemon. The PID file alone is not
// proof, because it survives a crash and the system may give the PID to another process.
func findDaemon(sockPath string) (string, int, error) {
	if strings.TrimSpace(sockPath) == "" {
		sockPath = DefaultSocketPath
	}
	sockPath, err := ExpandPath(sockPath)
	if err != nil {
		return "", 0, fmt.Errorf("daemon: expand socket path: %w", err)
	}
	dir := filepath.Dir(sockPath)
	held, err := lockHeld(filepath.Join(dir, "daemon.lock"))
	if err != nil {
		return sockPath, 0, err
	}
	if !held {
		return sockPath, 0, ErrNotRunning
	}
	pidPath := filepath.Join(dir, "daemon.pid")
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		return sockPath, 0, fmt.Errorf("daemon: running, but its PID is not available: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return sockPath, 0, fmt.Errorf("daemon: running, but %q does not hold a valid PID", pidPath)
	}
	return sockPath, pid, nil
}

func lockHeld(lockPath string) (bool, error) {
	f, err := os.Open(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("daemon: open lockfile: %w", err)
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("daemon: check lockfile %q: %w", lockPath, err)
	}
	return false, nil
}

func probeVersion(ctx context.Context, sockPath string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := dialUnix(ctx, sockPath, probeTimeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "mcpgw-daemon-status"}, nil)
	sess, err := client.Connect(ctx, &mcp.IOTransport{Reader: conn, Writer: conn}, nil)
	if err != nil {
		return "", err
	}
	defer sess.Close()
	info := sess.InitializeResult()
	if info == nil || info.ServerInfo == nil {
		return "", errors.New("daemon: no server info in its answer")
	}
	return info.ServerInfo.Version, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
