package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/cache"
	"github.com/coreaiutils/mcp-gateway/internal/index"
	"github.com/coreaiutils/mcp-gateway/internal/server"
	"github.com/coreaiutils/mcp-gateway/internal/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// DefaultSocketPath is the default Unix domain socket path for the shared local daemon.
	DefaultSocketPath = "~/.mcp_gateway/daemon.sock"
	// DefaultHTTPListen is the default localhost bind address for Streamable HTTP + control endpoints.
	DefaultHTTPListen = "127.0.0.1:7337"
	// DefaultLogPath is the default stderr log file for auto-started background daemons.
	DefaultLogPath = "~/.mcp_gateway/daemon.log"
	// DefaultShutdownGrace is the maximum time Shutdown waits for in-flight requests to drain.
	DefaultShutdownGrace = 5 * time.Second
)

// ErrAlreadyRunning is returned when another daemon instance already holds the exclusive lockfile.
var ErrAlreadyRunning = errors.New("daemon: another instance is already running")

// ErrInsecureHTTPBind is returned when HTTPListen targets a non-loopback address without a bearer token.
var ErrInsecureHTTPBind = errors.New("daemon: refusing to bind HTTP on non-loopback address without bearer token")

// ReadOnlySocketPath returns the companion read-only Unix domain socket path for sockPath
// (e.g. ~/.mcp_gateway/daemon.sock -> ~/.mcp_gateway/daemon.ro.sock).
func ReadOnlySocketPath(sockPath string) string {
	p := strings.TrimSpace(sockPath)
	if p == "" {
		p = DefaultSocketPath
	}
	if strings.HasSuffix(p, ".ro.sock") {
		return p
	}
	if strings.HasSuffix(p, ".sock") {
		return strings.TrimSuffix(p, ".sock") + ".ro.sock"
	}
	return p + ".ro.sock"
}

func isLoopbackListenAddr(addr string) bool {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return false
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	if strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && (ip.Equal(net.IPv4(127, 0, 0, 1)) || ip.Equal(net.IPv6loopback)) {
		return true
	}
	return false
}

// Config controls the shared local daemon's Unix domain socket and/or Streamable HTTP listeners.
type Config struct {
	// SocketPath enables the Unix domain socket MCP listener when non-empty.
	SocketPath string
	// LockPath overrides the flock coordination file (defaults to <dir(SocketPath)>/daemon.lock).
	LockPath string
	// PIDPath overrides the PID file (defaults to <dir(SocketPath)>/daemon.pid).
	PIDPath string
	// HTTPListen enables Streamable HTTP MCP (/mcp) + /healthz + /metrics when non-empty.
	HTTPListen string
	// BearerToken optionally requires Authorization: Bearer <token> on /mcp and /metrics.
	BearerToken string
	// Logger receives structured diagnostics (must write to stderr or a log file, never stdout).
	Logger *slog.Logger
	// ShutdownGrace bounds graceful shutdown drain time (defaults to 5s).
	ShutdownGrace time.Duration
}

// HealthResponse is the minimal unauthenticated JSON body served by GET /healthz.
type HealthResponse struct {
	Status string `json:"status"`
}

// MetricsResponse is the JSON body served by GET /metrics.
type MetricsResponse struct {
	UptimeSeconds    float64                 `json:"uptime_seconds"`
	ActiveClients    int64                   `json:"active_clients"`
	TotalConnections int64                   `json:"total_connections"`
	ResponseCache    cache.CacheStats        `json:"response_cache"`
	Index            index.IndexStats        `json:"index"`
	BlobHits         int64                   `json:"blob_hits"`
	UpstreamRPCCount int64                   `json:"upstream_rpc_count"`
	ActiveUpstreams  []string                `json:"active_upstreams"`
	Telemetry        *telemetry.StatsSummary `json:"telemetry,omitempty"`
}

// Daemon hosts one shared GatewayServer across concurrent Unix domain socket MCP clients
// and/or Streamable HTTP clients with /healthz and /metrics control endpoints.
type Daemon struct {
	gw                 *server.GatewayServer
	cfg                Config
	logger             *slog.Logger
	expectedAuthHeader []byte

	startedAt        time.Time
	activeClients    atomic.Int64
	totalConnections atomic.Int64

	mu            sync.Mutex
	started       bool
	socketPath    string
	roSocketPath  string
	lockPath      string
	pidPath       string
	httpAddr      string
	lockFile      *os.File
	udsListener   net.Listener
	roUDSListener net.Listener
	httpListener  net.Listener
	httpServer    *http.Server
	httpMCPClean  func()
	runCancel     context.CancelFunc
	wg            sync.WaitGroup
	shutdownOnce  sync.Once
}

// New validates cfg and creates a Daemon around gw.
func New(gw *server.GatewayServer, cfg Config) (*Daemon, error) {
	if gw == nil {
		return nil, errors.New("daemon: nil GatewayServer")
	}
	if strings.TrimSpace(cfg.SocketPath) == "" && strings.TrimSpace(cfg.HTTPListen) == "" {
		return nil, errors.New("daemon: at least one of SocketPath or HTTPListen must be configured")
	}
	token := strings.TrimSpace(cfg.BearerToken)
	if strings.TrimSpace(cfg.HTTPListen) != "" && token == "" && !isLoopbackListenAddr(cfg.HTTPListen) {
		return nil, fmt.Errorf("%w: %q (bind to 127.0.0.1/localhost/::1 or set --bearer-token / MCPGW_BEARER_TOKEN)", ErrInsecureHTTPBind, cfg.HTTPListen)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = DefaultShutdownGrace
	}
	var expectedAuthHeader []byte
	if token != "" {
		expectedAuthHeader = []byte("Bearer " + token)
	}
	return &Daemon{
		gw:                 gw,
		cfg:                cfg,
		logger:             cfg.Logger,
		expectedAuthHeader: expectedAuthHeader,
	}, nil
}

// Start binds all configured listeners (UDS + lockfile/PID and/or Streamable HTTP),
// returning once they are ready to accept connections.
func (d *Daemon) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return errors.New("daemon: already started")
	}
	d.started = true
	d.startedAt = time.Now()
	runCtx, cancel := context.WithCancel(ctx)
	d.runCancel = cancel
	d.mu.Unlock()

	rollback := func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = d.Shutdown(shutCtx)
	}

	if strings.TrimSpace(d.cfg.SocketPath) != "" {
		if err := d.startUDS(runCtx); err != nil {
			rollback()
			return err
		}
	}

	if strings.TrimSpace(d.cfg.HTTPListen) != "" {
		if err := d.startHTTP(runCtx); err != nil {
			rollback()
			return err
		}
	}

	return nil
}

// Run starts the daemon and blocks until ctx is cancelled, then performs graceful shutdown.
func (d *Daemon) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := d.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()

	shutCtx, cancel := context.WithTimeout(context.Background(), d.cfg.ShutdownGrace)
	defer cancel()
	return d.Shutdown(shutCtx)
}

// Shutdown gracefully drains active clients, stops listeners, removes socket/PID files,
// and releases the flock lockfile. Safe to call multiple times.
func (d *Daemon) Shutdown(ctx context.Context) error {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), d.cfg.ShutdownGrace)
		defer cancel()
	}

	var shutErr error
	d.shutdownOnce.Do(func() {
		var errs []error

		d.mu.Lock()
		cancel := d.runCancel
		udsLn := d.udsListener
		roUDSLn := d.roUDSListener
		httpSrv := d.httpServer
		httpClean := d.httpMCPClean
		sockPath := d.socketPath
		roSockPath := d.roSocketPath
		pidPath := d.pidPath
		lockFile := d.lockFile
		d.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if udsLn != nil {
			if err := udsLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if roUDSLn != nil {
			if err := roUDSLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if httpSrv != nil {
			if err := httpSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				_ = httpSrv.Close()
				errs = append(errs, err)
			}
		}
		if httpClean != nil {
			httpClean()
		}

		// Wait for connection goroutines to drain, bounded by ctx.
		done := make(chan struct{})
		go func() {
			d.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
		}

		if sockPath != "" {
			if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		if roSockPath != "" && roSockPath != sockPath {
			if err := os.Remove(roSockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		if pidPath != "" {
			if err := os.Remove(pidPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		if lockFile != nil {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			if err := lockFile.Close(); err != nil {
				errs = append(errs, err)
			}
		}

		shutErr = errors.Join(errs...)
	})
	return shutErr
}

// SocketPath returns the expanded Unix domain socket path if UDS is enabled.
func (d *Daemon) SocketPath() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.socketPath
}

// ReadOnlySocketPath returns the expanded companion read-only Unix domain socket path if UDS is enabled.
func (d *Daemon) ReadOnlySocketPath() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.roSocketPath
}

// HTTPAddr returns the bound HTTP listener address (e.g. "127.0.0.1:7337") if HTTP is enabled.
func (d *Daemon) HTTPAddr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.httpAddr
}

// ActiveClients returns the number of currently connected UDS MCP clients.
func (d *Daemon) ActiveClients() int64 {
	return d.activeClients.Load()
}

func (d *Daemon) startUDS(runCtx context.Context) error {
	sockPath, err := ExpandPath(d.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("daemon: expand socket path: %w", err)
	}
	sockDir := filepath.Dir(sockPath)
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return fmt.Errorf("daemon: create socket dir %q: %w", sockDir, err)
	}

	lockPath := strings.TrimSpace(d.cfg.LockPath)
	if lockPath == "" {
		lockPath = filepath.Join(sockDir, "daemon.lock")
	} else {
		lockPath, err = ExpandPath(lockPath)
		if err != nil {
			return fmt.Errorf("daemon: expand lock path: %w", err)
		}
	}

	pidPath := strings.TrimSpace(d.cfg.PIDPath)
	if pidPath == "" {
		pidPath = filepath.Join(sockDir, "daemon.pid")
	} else {
		pidPath, err = ExpandPath(pidPath)
		if err != nil {
			return fmt.Errorf("daemon: expand pid path: %w", err)
		}
	}

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("daemon: open lockfile %q: %w", lockPath, err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return ErrAlreadyRunning
		}
		return fmt.Errorf("daemon: flock %q: %w", lockPath, err)
	}

	// A PID left by a crash must not be taken for the current lock holder.
	if err := os.Remove(pidPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return fmt.Errorf("daemon: remove stale pid file %q: %w", pidPath, err)
	}

	// Stale socket cleanup is safe because we hold the exclusive flock.
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return fmt.Errorf("daemon: remove stale socket %q: %w", sockPath, err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return fmt.Errorf("daemon: listen unix %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return fmt.Errorf("daemon: chmod socket %q: %w", sockPath, err)
	}

	roSockPath := ReadOnlySocketPath(sockPath)
	if roSockPath != sockPath {
		if err := os.Remove(roSockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
			return fmt.Errorf("daemon: remove stale read-only socket %q: %w", roSockPath, err)
		}
	}
	var roLn net.Listener
	if roSockPath != sockPath {
		roLn, err = net.Listen("unix", roSockPath)
		if err != nil {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
			return fmt.Errorf("daemon: listen read-only unix %q: %w", roSockPath, err)
		}
		if err := os.Chmod(roSockPath, 0o600); err != nil {
			_ = roLn.Close()
			_ = os.Remove(roSockPath)
			_ = ln.Close()
			_ = os.Remove(sockPath)
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
			return fmt.Errorf("daemon: chmod read-only socket %q: %w", roSockPath, err)
		}
	}

	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		if roLn != nil {
			_ = roLn.Close()
			_ = os.Remove(roSockPath)
		}
		_ = ln.Close()
		_ = os.Remove(sockPath)
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return fmt.Errorf("daemon: write pid file %q: %w", pidPath, err)
	}

	d.mu.Lock()
	d.socketPath = sockPath
	d.roSocketPath = roSockPath
	d.lockPath = lockPath
	d.pidPath = pidPath
	d.lockFile = lockFile
	d.udsListener = ln
	d.roUDSListener = roLn
	d.mu.Unlock()

	d.logger.Info("mcpgw UDS daemon listening", "socket", sockPath, "ro_socket", roSockPath, "pid", os.Getpid())

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.acceptUDSLoop(runCtx, ln, false)
	}()

	if roLn != nil {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.acceptUDSLoop(runCtx, roLn, true)
		}()
	}

	return nil
}

func (d *Daemon) acceptUDSLoop(runCtx context.Context, ln net.Listener, forceReadOnly bool) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if runCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			d.logger.Warn("uds accept error", "err", err)
			continue
		}

		d.wg.Add(1)
		go func(c net.Conn) {
			defer d.wg.Done()
			d.handleUDSConn(runCtx, c, forceReadOnly)
		}(conn)
	}
}

func (d *Daemon) handleUDSConn(runCtx context.Context, conn net.Conn, forceReadOnly bool) {
	d.activeClients.Add(1)
	connID := d.totalConnections.Add(1)
	defer d.activeClients.Add(-1)

	sc := &safeCloseConn{Conn: conn}
	defer sc.Close()

	// Ensure context cancellation unblocks any read/write on the Unix socket.
	stopWatch := context.AfterFunc(runCtx, func() {
		_ = sc.Close()
	})
	defer stopWatch()

	err := d.gw.ServeTransportWithOptions(runCtx, &mcp.IOTransport{
		Reader: sc,
		Writer: sc,
	}, server.ServerOptions{
		ForceReadOnly: forceReadOnly,
	})
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
		d.logger.Debug("uds client session ended", "conn_id", connID, "read_only", forceReadOnly, "err", err)
	}
}

func (d *Daemon) startHTTP(runCtx context.Context) error {
	if len(d.expectedAuthHeader) == 0 && !isLoopbackListenAddr(d.cfg.HTTPListen) {
		return fmt.Errorf("%w: %q (bind to 127.0.0.1/localhost/::1 or set --bearer-token / MCPGW_BEARER_TOKEN)", ErrInsecureHTTPBind, d.cfg.HTTPListen)
	}
	ln, err := net.Listen("tcp", d.cfg.HTTPListen)
	if err != nil {
		return fmt.Errorf("daemon: listen http %q: %w", d.cfg.HTTPListen, err)
	}

	httpMCPServer, httpMCPClean := d.gw.NewMCPServer(runCtx)
	streamHandler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return httpMCPServer
	}, &mcp.StreamableHTTPOptions{
		Logger: d.logger,
	})

	mux := http.NewServeMux()
	mux.Handle("/mcp", d.withBearerAuth(streamHandler))
	mux.Handle("GET /mcp", d.withBearerAuth(endWith(runCtx, streamHandler)))
	mux.HandleFunc("/healthz", d.handleHealthz)
	mux.Handle("/metrics", d.withBearerAuth(http.HandlerFunc(d.handleMetrics)))

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ConnState:         closeUnusedConns(runCtx),
	}

	d.mu.Lock()
	d.httpListener = ln
	d.httpAddr = ln.Addr().String()
	d.httpServer = srv
	d.httpMCPClean = httpMCPClean
	d.mu.Unlock()

	d.logger.Info("mcpgw HTTP daemon listening", "addr", ln.Addr().String())

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.logger.Warn("http server exited with error", "err", err)
		}
	}()

	return nil
}

// endWith cancels requests to next once ctx is done. Event streams need it because they
// stay open as long as the client does, and http.Server.Shutdown waits for them.
func endWith(ctx context.Context, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCtx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		next.ServeHTTP(w, r.WithContext(reqCtx))
	})
}

// closeUnusedConns returns a ConnState hook that closes connections without a request once
// ctx is done. http.Server.Shutdown waits more than 5 seconds before it closes them.
func closeUnusedConns(ctx context.Context) func(net.Conn, http.ConnState) {
	var unused sync.Map // net.Conn -> func() bool that keeps the connection open
	return func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			unused.Store(conn, context.AfterFunc(ctx, func() { _ = conn.Close() }))
		} else if keep, ok := unused.LoadAndDelete(conn); ok {
			keep.(func() bool)()
		}
	}
}

var (
	unauthorizedBody = []byte(`{"error":"unauthorized"}`)
	healthOKBody     = []byte("{\"status\":\"ok\"}\n")
)

func (d *Daemon) withBearerAuth(next http.Handler) http.Handler {
	if len(d.expectedAuthHeader) == 0 {
		return next
	}
	expected := d.expectedAuthHeader
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(got), expected) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(unauthorizedBody)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (d *Daemon) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(healthOKBody)
}

func (d *Daemon) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	gw := d.gw.Gateway()
	resp := MetricsResponse{
		UptimeSeconds:    time.Since(d.startedAt).Seconds(),
		ActiveClients:    d.activeClients.Load(),
		TotalConnections: d.totalConnections.Load(),
		ResponseCache:    gw.Cache().Stats(),
		Index:            gw.Index().Stats(),
		BlobHits:         gw.Blobs().Hits(),
		UpstreamRPCCount: gw.Pool().RPCCount(),
		ActiveUpstreams:  gw.Pool().ActiveSessions(),
	}
	if resp.ActiveUpstreams == nil {
		resp.ActiveUpstreams = []string{}
	}
	if tel := gw.Telemetry(); tel != nil {
		if summary, err := tel.Summary(r.Context(), time.Time{}); err == nil {
			resp.Telemetry = &summary
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ExpandPath resolves a leading "~/" to the current user's home directory.
func ExpandPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" || !strings.HasPrefix(p, "~") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if p == "~" {
		return home, nil
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

// safeCloseConn wraps net.Conn so IOTransport closing both Reader and Writer is idempotent.
type safeCloseConn struct {
	net.Conn
	once sync.Once
	err  error
}

func (s *safeCloseConn) Close() error {
	s.once.Do(func() {
		s.err = s.Conn.Close()
	})
	return s.err
}
