package server

import (
	"bytes"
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
