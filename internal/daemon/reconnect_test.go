package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/coreaiutils/mcp-gateway/internal/server"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMain lets the test binary stand in for mcpgw when the shim auto-starts a daemon.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		if err := serveForTest(os.Args[slices.Index(os.Args, "--socket")+1]); err != nil {
			_, _ = io.WriteString(os.Stderr, err.Error()+"\n")
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func serveForTest(sockPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	// Never outlive a test run that failed to stop this process.
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	mf := manifest.DefaultManifest()
	mf.Gateway.BlobsDir = filepath.Join(filepath.Dir(sockPath), "blobs")
	mf.Gateway.TelemetryPath = ":memory:"
	gw, err := sandbox.NewGateway(ctx, mf)
	if err != nil {
		return err
	}
	defer gw.Close()
	d, err := New(server.New(gw), Config{SocketPath: sockPath})
	if err != nil {
		return err
	}
	return d.Run(ctx)
}

// shortTempDir keeps Unix socket paths under the platform length limit.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "mcpgw-re-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startTestDaemon(t *testing.T, sockPath string) *Daemon {
	t.Helper()
	d, err := New(newTestGateway(t), Config{SocketPath: sockPath})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := d.Start(t.Context()); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	t.Cleanup(func() { stopTestDaemon(t, d) })
	return d
}

func stopTestDaemon(t *testing.T, d *Daemon) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Shutdown(ctx); err != nil {
		t.Errorf("daemon.Shutdown: %v", err)
	}
}

func execute(ctx context.Context, sess *mcp.ClientSession, code string) (*mcp.CallToolResult, error) {
	return sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      server.ToolExecute,
		Arguments: map[string]any{"code": code},
	})
}

func TestShimReconnectsAfterDaemonRestart(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		t.Run("read_only="+strconv.FormatBool(readOnly), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			sockPath := filepath.Join(shortTempDir(t), "d.sock")

			first := startTestDaemon(t, sockPath)
			sess, _, cleanup := connectViaShimWithOpts(t, ctx, ConnectOptions{SocketPath: sockPath, ReadOnly: readOnly})
			defer cleanup()
			if _, err := execute(ctx, sess, `return 1;`); err != nil {
				t.Fatalf("call before restart: %v", err)
			}

			stopTestDaemon(t, first)
			startTestDaemon(t, sockPath)

			res, err := execute(ctx, sess, `return 2;`)
			if err != nil {
				t.Fatalf("call after restart: %v", err)
			}
			if out := decodeExecuteOutput(t, res); out.Result != float64(2) {
				t.Fatalf("result after restart = %v, want 2", out.Result)
			}

			res, err = execute(ctx, sess, `return mcp.slack.post_message({ channel: "#ops", text: "x" });`)
			if rejected := err != nil || res.IsError; rejected != readOnly {
				t.Fatalf("mutation rejected after restart = %v, want %v (err=%v)", rejected, readOnly, err)
			}
		})
	}
}

func TestShimAnswersWhileDaemonIsUnavailable(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	sockPath := filepath.Join(shortTempDir(t), "d.sock")

	first := startTestDaemon(t, sockPath)
	sess, _, cleanup := connectViaShim(t, ctx, sockPath)
	defer cleanup()
	stopTestDaemon(t, first)

	if _, err := execute(ctx, sess, `return 1;`); err == nil || !strings.Contains(err.Error(), "could not reconnect") {
		t.Fatalf("call with no daemon: err = %v, want a reconnection error", err)
	}

	startTestDaemon(t, sockPath)
	if _, err := execute(ctx, sess, `return 2;`); err != nil {
		t.Fatalf("call once the daemon is back: %v", err)
	}
}

// TestShimAutoStartWaitsForStoppingDaemon covers a request that arrives while the old daemon has
// closed its sockets but still holds daemon.lock.
func TestShimAutoStartWaitsForStoppingDaemon(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "d.sock")

	lock, err := os.OpenFile(filepath.Join(dir, "daemon.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	defer lock.Close()
	fd := int(lock.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		t.Fatalf("flock: %v", err)
	}
	time.AfterFunc(500*time.Millisecond, func() { _ = syscall.Flock(fd, syscall.LOCK_UN) })

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Cleanup(func() {
		raw, err := os.ReadFile(filepath.Join(dir, "daemon.pid"))
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid != os.Getpid() {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
	})
	sess, _, cleanup := connectViaShimWithOpts(t, ctx, ConnectOptions{
		SocketPath:     sockPath,
		AutoStart:      true,
		StartTimeout:   8 * time.Second,
		ExecutablePath: exe,
	})
	defer cleanup()
	if _, err := execute(ctx, sess, `return 1;`); err != nil {
		t.Fatalf("call on auto-started daemon: %v", err)
	}
}

// rawShim drives ConnectStdio with literal JSON-RPC lines against a scripted daemon.
type rawShim struct {
	t      *testing.T
	ln     net.Listener
	stdin  *io.PipeWriter
	stdout *bufio.Reader
	done   chan error
}

func newRawShim(t *testing.T) *rawShim {
	t.Helper()
	sockPath := filepath.Join(shortTempDir(t), "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &rawShim{t: t, ln: ln, stdin: inW, stdout: bufio.NewReader(outR), done: make(chan error, 1)}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	go func() {
		err := ConnectStdio(ctx, ConnectOptions{SocketPath: sockPath}, inR, outW)
		_ = outW.Close()
		s.done <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		_ = ln.Close()
	})
	return s
}

func (s *rawShim) accept() *rawConn {
	s.t.Helper()
	_ = s.ln.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	c, err := s.ln.Accept()
	if err != nil {
		s.t.Fatalf("accept: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	s.t.Cleanup(func() { _ = c.Close() })
	return &rawConn{t: s.t, Conn: c, r: bufio.NewReader(c)}
}

func (s *rawShim) send(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.stdin, line+"\n"); err != nil {
		s.t.Fatalf("write to shim: %v", err)
	}
}

func (s *rawShim) receive() map[string]any {
	s.t.Helper()
	line, err := s.stdout.ReadString('\n')
	if err != nil {
		s.t.Fatalf("read from shim: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal([]byte(line), &msg); err != nil {
		s.t.Fatalf("shim wrote invalid JSON %q: %v", line, err)
	}
	return msg
}

type rawConn struct {
	net.Conn
	t *testing.T
	r *bufio.Reader
}

func (c *rawConn) expect(want string) {
	c.t.Helper()
	got, err := c.r.ReadString('\n')
	if err != nil {
		c.t.Fatalf("daemon read: %v (want %s)", err, want)
	}
	if strings.TrimSpace(got) != want {
		c.t.Fatalf("daemon received %s\nwant %s", got, want)
	}
}

func (c *rawConn) reply(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		c.t.Fatalf("daemon write: %v", err)
	}
}

const (
	rawInitialize  = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	rawInitialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	rawInitResult  = `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18"}}`
)

func (s *rawShim) handshake() *rawConn {
	s.t.Helper()
	conn := s.accept()
	s.send(rawInitialize)
	conn.expect(rawInitialize)
	conn.reply(rawInitResult)
	if got := s.receive(); got["id"] != float64(0) {
		s.t.Fatalf("initialize response = %v", got)
	}
	s.send(rawInitialized)
	conn.expect(rawInitialized)
	return conn
}

func TestShimFailsInFlightRequestsWithoutResending(t *testing.T) {
	s := newRawShim(t)
	conn := s.handshake()

	answered := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"n":1}}`
	numeric := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"n":2}}`
	text := `{"jsonrpc":"2.0","id":"a\/b","method":"tools/call","params":{"n":3}}`
	for _, line := range []string{answered, numeric, text} {
		s.send(line)
		conn.expect(line)
	}
	conn.reply(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	if got := s.receive(); got["id"] != float64(1) || got["result"] == nil {
		t.Fatalf("answered request = %v", got)
	}
	_ = conn.Close()

	failed := map[any]bool{}
	for range 2 {
		got := s.receive()
		rpcErr, ok := got["error"].(map[string]any)
		if !ok || !strings.Contains(rpcErr["message"].(string), "daemon stopped before answering; this request may or may not have run") {
			t.Fatalf("in-flight request got %v, want an error", got)
		}
		failed[got["id"]] = true
	}
	if !failed[float64(2)] || !failed["a/b"] {
		t.Fatalf("failed ids = %v, want 2 and a/b", failed)
	}

	// Only the handshake and the new request reach the next daemon.
	next := `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`
	s.send(next)
	conn = s.accept()
	conn.expect(rawInitialize)
	conn.reply(rawInitResult)
	conn.expect(rawInitialized)
	conn.expect(next)
	conn.reply(`{"jsonrpc":"2.0","id":4,"result":{"tools":[]}}`)

	// The client sees the change notifications and its answer, never a second initialize result.
	for _, want := range []string{"notifications/tools/list_changed", "notifications/resources/list_changed"} {
		if got := s.receive(); got["method"] != want {
			t.Fatalf("after reconnecting got %v, want %s", got, want)
		}
	}
	if got := s.receive(); got["id"] != float64(4) || got["result"] == nil {
		t.Fatalf("request after reconnecting = %v", got)
	}
}

func TestShimBlamesClosedInputForMissingAnswers(t *testing.T) {
	s := newRawShim(t)
	conn := s.handshake()
	for _, line := range []string{`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`} {
		s.send(line)
		conn.expect(line)
	}
	_ = s.stdin.Close()
	if _, err := conn.r.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("daemon read %v, want the end of the input", err)
	}

	conn.reply(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	if got := s.receive(); got["id"] != float64(1) || got["result"] == nil {
		t.Fatalf("an answer that still arrives = %v", got)
	}
	_ = conn.Close()
	got := s.receive()
	rpcErr, _ := got["error"].(map[string]any)
	if msg, _ := rpcErr["message"].(string); got["id"] != float64(2) || !strings.Contains(msg, "client closed its input") {
		t.Fatalf("unanswered request = %v", got)
	}
	if err := <-s.done; err != nil {
		t.Fatalf("ConnectStdio: %v", err)
	}
}

func TestShimOnlyReconnectsForRequests(t *testing.T) {
	s := newRawShim(t)
	conn := s.handshake()
	_ = conn.Close()

	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}`)
	_ = s.ln.(*net.UnixListener).SetDeadline(time.Now().Add(300 * time.Millisecond))
	if c, err := s.ln.Accept(); err == nil {
		_ = c.Close()
		t.Fatal("a notification reconnected to the daemon")
	}

	_ = s.stdin.Close()
	select {
	case err := <-s.done:
		if err != nil {
			t.Fatalf("ConnectStdio after stdin closed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ConnectStdio did not return after stdin closed")
	}
}

// TestShimReconnectsWithoutInitialize covers protocol versions that have no initialize handshake.
func TestShimReconnectsWithoutInitialize(t *testing.T) {
	s := newRawShim(t)
	first := `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`
	conn := s.accept()
	s.send(first)
	conn.expect(first)
	conn.reply(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	s.receive()
	_ = conn.Close()

	next := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	s.send(next)
	conn = s.accept()
	conn.expect(next)
	conn.reply(`{"jsonrpc":"2.0","id":2,"result":{}}`)
	if got := s.receive(); got["id"] != float64(2) {
		t.Fatalf("got %v, want the answer to request 2", got)
	}
}
