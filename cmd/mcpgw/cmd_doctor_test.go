package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/coreaiutils/mcp-gateway/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDoctorDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		live, empty, broken, mixed bool
	}{
		{name: "offline"},
		{name: "live", live: true},
		{name: "empty", live: true, empty: true},
		{name: "ping succeeds but listing fails", live: true, broken: true},
		{name: "mixed", live: true, mixed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			m := manifest.DefaultManifest()
			m.Gateway.BlobsDir = filepath.Join(dir, "blobs")
			m.Gateway.TelemetryPath = filepath.Join(dir, "stats.jsonl")
			if !tc.mixed {
				clear(m.UpstreamServers)
			}
			m.UpstreamServers["live"] = &manifest.UpstreamServer{Mode: "live", Transport: "stdio", Command: manifest.CommandList{"unused"}}
			srv := mcp.NewServer(&mcp.Implementation{Name: "fixture", Version: "1"}, &mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}}})
			if !tc.empty {
				srv.AddTool(&mcp.Tool{Name: "example", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return nil, errors.New("unexpected execution")
				})
			}
			var connects atomic.Int32
			if tc.broken {
				srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
					return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
						if method == "tools/list" {
							return nil, errors.New("catalog unavailable")
						}
						return next(ctx, method, req)
					}
				})
			}
			factory := upstream.WithTransportFactory(func(ctx context.Context, name string, _ manifest.UpstreamServer) (mcp.Transport, error) {
				connects.Add(1)
				client, remote := mcp.NewInMemoryTransports()
				_, err := srv.Connect(t.Context(), remote, nil)
				return client, err
			})
			gw, err := sandbox.NewGateway(t.Context(), m, sandbox.WithPoolOptions(factory))
			if err != nil {
				t.Fatal(err)
			}
			defer gw.Close()
			initial := gw.Index().Stats().Tools
			if tc.mixed && initial == 0 {
				t.Fatal("mock catalog missing")
			}
			cmd := DoctorCmd{Live: tc.live, Timeout: 3 * time.Second}
			report := doctorReport{Healthy: true}
			cmd.checkTools(t.Context(), gw, m, &report)
			raw, _ := json.Marshal(report)
			if !tc.live {
				if connects.Load() != 0 || !strings.Contains(string(raw), `"indexed_tools":null`) || !report.Healthy {
					t.Fatal(string(raw))
				}
				return
			}
			if len(report.LiveChecks) != 1 {
				t.Fatal(string(raw))
			}
			check := report.LiveChecks[0]
			if tc.broken {
				if report.Healthy || check.OK || report.IndexedTools != nil || !strings.Contains(check.Error, "tools/list") {
					t.Fatal(string(raw))
				}
				return
			}
			count := 1
			if tc.empty {
				count = 0
			}
			if !report.Healthy || !check.OK || check.Tools == nil || *check.Tools != count || report.IndexedTools == nil || *report.IndexedTools != initial+count {
				t.Fatal(string(raw))
			}
			if count > 0 && report.ClassicTokens == 0 {
				t.Fatal("missing schema cost")
			}
		})
	}
}

func TestFindMissingEnvVarsChecksArgsAndURL(t *testing.T) {
	m := &manifest.Manifest{UpstreamServers: map[string]*manifest.UpstreamServer{
		"child": {Command: manifest.CommandList{"demo", "${MCPGW_TEST_UNSET_COMMAND}"}, Args: []string{"${MCPGW_TEST_UNSET_ARG}", "${MCPGW_TEST_DECLARED}", "$${MCPGW_TEST_ESCAPED}"}, Env: map[string]string{"MCPGW_TEST_DECLARED": "literal"}},
		"web":   {URL: "https://example.com/mcp?key=${MCPGW_TEST_UNSET_URL}"},
	}}
	want := []string{"MCPGW_TEST_UNSET_ARG", "MCPGW_TEST_UNSET_COMMAND", "MCPGW_TEST_UNSET_URL"}
	if got := findMissingEnvVars(m); !slices.Equal(got, want) {
		t.Errorf("findMissingEnvVars = %q, want %q", got, want)
	}
}

func TestFindMissingEnvVarsChecksInheritEnv(t *testing.T) {
	m := &manifest.Manifest{UpstreamServers: map[string]*manifest.UpstreamServer{
		"child": {Command: manifest.CommandList{"demo"}, InheritEnv: []string{"MCPGW_TEST_UNSET_INHERITED"}},
		"all":   {Command: manifest.CommandList{"demo"}, InheritEnv: []string{"*"}},
	}}
	if got, want := findMissingEnvVars(m), []string{"MCPGW_TEST_UNSET_INHERITED"}; !slices.Equal(got, want) {
		t.Errorf("findMissingEnvVars = %q, want %q", got, want)
	}
}

func TestFindWithheldEnvVars(t *testing.T) {
	environ := []string{"PATH=/bin", "TOKEN=secret-value", "AWS_PROFILE=ro", "DECLARED=x"}
	stdio := func(inherit ...string) *manifest.UpstreamServer {
		return &manifest.UpstreamServer{Transport: "stdio", Mode: "live", InheritEnv: inherit, Env: map[string]string{"DECLARED": "y"}}
	}
	tests := []struct {
		name    string
		servers map[string]*manifest.UpstreamServer
		want    []string
	}{
		{"one server lacks a variable", map[string]*manifest.UpstreamServer{"a": stdio("AWS_PROFILE"), "b": stdio("AWS_PROFILE", "TOKEN"), "c": stdio()}, []string{"AWS_PROFILE", "TOKEN"}},
		{"every server receives it", map[string]*manifest.UpstreamServer{"a": stdio("AWS_PROFILE"), "b": stdio("*")}, []string{"TOKEN"}},
		{"no child process", map[string]*manifest.UpstreamServer{"web": {Transport: "http", Mode: "live"}, "mock": {Transport: "stdio", Mode: "mock"}}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := findWithheldEnvVars(&manifest.Manifest{UpstreamServers: tc.servers}, environ)
			if !slices.Equal(got, tc.want) {
				t.Errorf("findWithheldEnvVars = %q, want %q", got, tc.want)
			}
		})
	}
}
