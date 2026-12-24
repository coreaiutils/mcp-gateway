package upstream

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStdioArgsResolvePlaceholders(t *testing.T) {
	t.Setenv("DEMO_KEY", "resolved-env")
	out := filepath.Join(t.TempDir(), "args")
	pool := NewPool(map[string]manifest.UpstreamServer{
		"child": {
			Transport: "stdio",
			Mode:      "live",
			Command:   manifest.CommandList{"/bin/sh", "-c", `printf '%s|' "$@" > "$0"`, out},
			Args:      []string{"--api-key", "${DEMO_KEY}", "secret://opq/demo", "Authorization:${AUTH_HEADER}", "$${KEPT}"},
			Env:       map[string]string{"AUTH_HEADER": "from-env-block"},
		},
	}, WithSecretResolver(staticSecretResolver{secrets: map[string]string{
		"secret://opq/demo": "resolved-opq",
	}}))
	t.Cleanup(func() { _ = pool.Close() })

	// The child records its arguments and exits without speaking MCP.
	_, _ = pool.ListTools(t.Context(), "child")

	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := "--api-key|resolved-env|resolved-opq|Authorization:from-env-block|${KEPT}|"; string(got) != want {
		t.Errorf("child args = %q, want %q", got, want)
	}
}

func TestStdioArgsFailOnUnsetVariable(t *testing.T) {
	pool := NewPool(map[string]manifest.UpstreamServer{
		"child": {Transport: "stdio", Mode: "live", Command: manifest.CommandList{"/bin/sh"}, Args: []string{"ok", "--key=${MCPGW_TEST_UNSET}"}},
	})
	t.Cleanup(func() { _ = pool.Close() })
	_, err := pool.ListTools(t.Context(), "child")
	if err == nil || !strings.Contains(err.Error(), "args[1]") || !strings.Contains(err.Error(), "$${MCPGW_TEST_UNSET}") {
		t.Errorf("err = %v, want it to name args[1] and the escaped form", err)
	}
}

func TestStderrHidesResolvedArgs(t *testing.T) {
	t.Setenv("DEMO_KEY", "arbitrary value")
	t.Setenv("DEMO_NESTED", "nested value")
	var logs bytes.Buffer
	pool := NewPool(map[string]manifest.UpstreamServer{
		"child": {
			Transport: "stdio",
			Mode:      "live",
			Command:   manifest.CommandList{"/bin/sh", "-c", `echo "rejected: $1" >&2; echo "nested: ${2#user:}" >&2`, "sh"},
			Args:      []string{"${DEMO_KEY}", "${COMPOSITE}"},
			Env:       map[string]string{"COMPOSITE": "user:${DEMO_NESTED}"},
		},
	}, WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	_, _ = pool.ListTools(t.Context(), "child")
	_ = pool.Close()
	if got := logs.String(); !strings.Contains(got, "rejected: [REDACTED]") || strings.Contains(got, "arbitrary value") || !strings.Contains(got, "nested: [REDACTED]") {
		t.Errorf("stderr log = %q, want the arguments redacted", got)
	}
}

func TestSDKLogsHideResolvedValues(t *testing.T) {
	secrets := &policy.Expander{Resolve: func(string) (string, error) { return "resolved-secret", nil }}
	if _, err := secrets.Expand("${KEY}"); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(scrubHandler{Handler: slog.NewTextHandler(&logs, nil), secrets: secrets})
	logger.With("url", "resolved-secret").WithGroup("g").Warn("calling resolved-secret", "error", errors.New("resolved-secret"),
		slog.Group("request", slog.String("url", "resolved-secret")))
	if got := logs.String(); strings.Count(got, "[REDACTED]") != 4 || strings.Contains(got, "resolved-secret") {
		t.Errorf("log = %q, want four redacted values", got)
	}
}

func TestToolErrorsHideResolvedURLSecret(t *testing.T) {
	t.Setenv("DEMO_KEY", "resolved-url-secret")
	server := mcp.NewServer(&mcp.Implementation{Name: "web", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			IsError: strings.Contains(string(req.Params.Arguments), "fail"),
			Content: []mcp.Content{&mcp.TextContent{Text: "got resolved-url-secret"}},
		}, nil
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	defer ts.Close()
	sess, err := DialSession(t.Context(), "web", manifest.UpstreamServer{Transport: "http", URL: ts.URL + "/?key=${DEMO_KEY}"}, nil, nil, nil, SessionCallbacks{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	for mode, want := range map[string]string{"fail": "got [REDACTED]", "ok": "got resolved-url-secret"} {
		res, err := sess.CallTool(t.Context(), "echo", map[string]any{"mode": mode})
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Content[0].(*mcp.TextContent).Text; got != want {
			t.Errorf("mode %s: text = %q, want %q", mode, got, want)
		}
	}
}

func TestURLResolvesPlaceholders(t *testing.T) {
	const secret = "resolved-url-secret"
	t.Setenv("DEMO_KEY", secret)
	getServer := func(*http.Request) *mcp.Server { return newHermeticMCPServer(t, "web") }
	for transport, handler := range map[string]http.Handler{
		"http": mcp.NewStreamableHTTPHandler(getServer, nil),
		"sse":  mcp.NewSSEHandler(getServer, nil),
	} {
		t.Run(transport, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// SSE clients post to the advertised endpoint, which carries its own query.
				if r.URL.Query().Get("key") != secret && !r.URL.Query().Has("sessionid") {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				handler.ServeHTTP(w, r)
			}))
			defer ts.Close()
			pool := NewPool(map[string]manifest.UpstreamServer{
				"web": {Transport: transport, Mode: "live", URL: ts.URL + "/mcp?key=${DEMO_KEY}"},
			})
			// The server only finishes closing once the session releases its stream.
			defer func() { _ = pool.Close() }()
			if _, err := pool.ListTools(t.Context(), "web"); err != nil {
				t.Fatalf("ListTools with a resolved URL: %v", err)
			}
		})
	}
}

func TestURLErrorsHideResolvedValues(t *testing.T) {
	t.Setenv("DEMO_KEY", "resolved url/secret")
	t.Setenv("DEMO_PASSWORD", "resolved-password")
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://[invalid")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()

	for name, rawURL := range map[string]string{
		"refused":            "http://ana:${DEMO_PASSWORD}@127.0.0.1:1/${DEMO_KEY}/mcp?key=${DEMO_KEY}",
		"malformed redirect": redirect.URL + "/mcp?key=${DEMO_PASSWORD}",
		"malformed URL":      "http://[${DEMO_PASSWORD}/mcp",
	} {
		t.Run(name, func(t *testing.T) {
			pool := NewPool(map[string]manifest.UpstreamServer{
				"web": {Transport: "http", Mode: "live", URL: rawURL, MaxRestarts: intPtr(0)},
			})
			defer func() { _ = pool.Close() }()
			_, err := pool.ListTools(t.Context(), "web")
			if err == nil {
				t.Fatal("expected a connection error")
			}
			if strings.Contains(err.Error(), "resolved") || strings.Contains(err.Error(), "secret") {
				t.Errorf("error leaks a URL secret: %v", err)
			}
			for cause := errors.Unwrap(err); cause != nil; cause = errors.Unwrap(cause) {
				if strings.Contains(cause.Error(), "resolved") {
					t.Errorf("wrapped cause leaks a URL secret: %v", cause)
				}
			}
		})
	}
}
