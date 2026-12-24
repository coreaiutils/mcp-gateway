package server

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRoutineSessionLogsAreDebug(t *testing.T) {
	for _, tc := range []struct {
		level slog.Level
		want  bool
	}{{slog.LevelInfo, false}, {slog.LevelDebug, true}} {
		t.Run(tc.level.String(), func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: tc.level}))
			m := manifest.DefaultManifest()
			m.Gateway.BlobsDir = t.TempDir()
			m.Gateway.TelemetryPath = ":memory:"
			gw, err := sandbox.NewGateway(t.Context(), m)
			if err != nil {
				t.Fatalf("sandbox.NewGateway: %v", err)
			}
			defer gw.Close()

			clientR, serverW := io.Pipe()
			serverR, clientW := io.Pipe()
			served := make(chan error, 1)
			go func() {
				served <- New(gw, WithLogger(logger)).ServeTransport(t.Context(), &mcp.IOTransport{Reader: serverR, Writer: serverW})
			}()
			client := mcp.NewClient(&mcp.Implementation{Name: "log-test", Version: "1"}, nil)
			sess, err := client.Connect(t.Context(), &mcp.IOTransport{Reader: clientR, Writer: clientW}, nil)
			if err != nil {
				t.Fatalf("client.Connect: %v", err)
			}
			_ = sess.Close()
			<-served

			if got := strings.Contains(logs.String(), "server session connected"); got != tc.want {
				t.Errorf("session message logged = %v, want %v:\n%s", got, tc.want, logs.String())
			}
			if strings.Contains(logs.String(), "level=INFO") {
				t.Errorf("a routine session logged at INFO:\n%s", logs.String())
			}
		})
	}
}

func TestSDKLogHandlerKeepsWarnings(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(sdkLogHandler{slog.NewTextHandler(&logs, nil)}).With("k", "v").WithGroup("g")
	logger.Info("routine")
	logger.Warn("problem", "a", 1)
	if got := logs.String(); strings.Contains(got, "routine") || !strings.Contains(got, "level=WARN msg=problem k=v g.a=1") {
		t.Fatalf("logs = %q, want only the warning with its attributes", got)
	}
}

const listenRequest = `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"_meta":{` +
	`"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"log-test","version":"1"},` +
	`"io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"toolsListChanged":true}}}`

// The messages belong to the SDK, so this test runs real sessions to notice when they change.
func TestClosedSessionsAreNotProblems(t *testing.T) {
	for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
		t.Run(level.String(), func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: level}))
			m := manifest.DefaultManifest()
			m.Gateway.BlobsDir = t.TempDir()
			m.Gateway.TelemetryPath = ":memory:"
			gw, err := sandbox.NewGateway(t.Context(), m)
			if err != nil {
				t.Fatalf("sandbox.NewGateway: %v", err)
			}
			defer gw.Close()
			srv := New(gw, WithLogger(logger))

			// start returns after the server has received a subscriptions/listen request.
			start := func(ctx context.Context) (*io.PipeWriter, chan error) {
				serverR, clientW := io.Pipe()
				acked, serverW := io.Pipe()
				served := make(chan error, 1)
				go func() {
					served <- srv.ServeTransport(ctx, &mcp.IOTransport{Reader: serverR, Writer: serverW})
					_ = serverW.Close()
				}()
				if _, err := io.WriteString(clientW, listenRequest+"\n"); err != nil {
					t.Fatal(err)
				}
				answers := bufio.NewReader(acked)
				line, err := answers.ReadString('\n')
				if err != nil || !strings.Contains(line, "notifications/subscriptions/acknowledged") {
					t.Fatalf("answer to listen = %s, %v", line, err)
				}
				go func() { _, _ = io.Copy(io.Discard, answers) }()
				return clientW, served
			}

			client, served := start(t.Context())
			_ = client.Close()
			<-served
			ctx, stop := context.WithCancel(t.Context())
			_, served = start(ctx)
			stop()
			<-served

			for _, msg := range []string{"failed to write response", "server run cancelled"} {
				if got := strings.Contains(logs.String(), msg); got != (level == slog.LevelDebug) {
					t.Errorf("%q logged = %v at %v:\n%s", msg, got, level, logs.String())
				}
			}
			if got := logs.String(); strings.Contains(got, "level=WARN") || strings.Contains(got, "level=ERROR") {
				t.Errorf("a closed session was logged as a problem:\n%s", got)
			}
		})
	}
}

func TestLostAnswersStayWarnings(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(sdkLogHandler{slog.NewTextHandler(&logs, nil)})
	logger.Warn("failed to write response", "method", "tools/call", "id", 1)
	if !strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("logs = %q, want the lost answer", logs.String())
	}
}
