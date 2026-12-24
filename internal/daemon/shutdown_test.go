package daemon

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func startHTTPTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	d, err := New(newTestGateway(t), Config{HTTPListen: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	t.Cleanup(func() { stopTestDaemon(t, d) })
	return d
}

func TestHTTPShutdownWithOpenClient(t *testing.T) {
	d := startHTTPTestDaemon(t)

	client := mcp.NewClient(&mcp.Implementation{Name: "http-test-client", Version: "1.0.0"}, nil)
	sess, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: "http://" + d.HTTPAddr() + "/mcp",
	}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()

	type callResult struct {
		res *mcp.CallToolResult
		err error
	}
	sent := make(chan struct{})
	closeSent := sync.OnceFunc(func() { close(sent) })
	called := make(chan callResult, 1)
	callCtx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { closeSent() },
	})
	go func() {
		res, err := execute(callCtx, sess, `const end = Date.now() + 1000; while (Date.now() < end) {} return "finished";`)
		called <- callResult{res, err}
	}()
	<-sent
	// Lets the server read the call and the client open its event stream.
	time.Sleep(200 * time.Millisecond)

	stopTestDaemon(t, d)

	call := <-called
	if call.err != nil {
		t.Fatalf("call running at shutdown: %v", call.err)
	}
	if got := decodeExecuteOutput(t, call.res).Result; got != "finished" {
		t.Fatalf("call running at shutdown returned %v", got)
	}

	// A client that reconnects must not hold a stream open again.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/mcp", nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", sess.ID())
	rec := httptest.NewRecorder()
	d.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reconnect status = %d, body %q", rec.Code, rec.Body)
	}
	if ctx.Err() != nil {
		t.Fatal("event stream opened during shutdown stayed open")
	}
}

// HTTP clients can leave a connection in their pool without ever using it.
func TestHTTPShutdownWithUnusedConnection(t *testing.T) {
	d := startHTTPTestDaemon(t)

	conn, err := net.Dial("tcp", d.HTTPAddr())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	// The server accepts in order, so an answer here means it already holds conn.
	resp, err := http.Get("http://" + d.HTTPAddr() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()

	stopTestDaemon(t, d)
}
