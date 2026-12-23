package main

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/coreaiutils/mcp-gateway/internal/server"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func buildTestBinary(t *testing.T, flags ...string) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "mcpgw-test")
	args := append([]string{"build", "-o", binPath}, flags...)
	cmd := exec.Command("go", append(args, ".")...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build mcpgw failed: %v\n%s", err, string(out))
	}
	return binPath
}

func writeTempMockManifest(t *testing.T, dir string) string {
	t.Helper()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(dir, "blobs")
	m.Gateway.TelemetryPath = filepath.Join(dir, "telemetry.jsonl")
	m.Gateway.DaemonSocket = filepath.Join(dir, "d.sock")

	path := filepath.Join(dir, "manifest.yaml")
	if err := manifest.Save(path, m); err != nil {
		t.Fatalf("save temp mock manifest: %v", err)
	}
	return path
}

type captureReadCloser struct {
	rc  io.ReadCloser
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		_, _ = c.buf.Write(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	return c.rc.Close()
}

func (c *captureReadCloser) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]byte, c.buf.Len())
	copy(cp, c.buf.Bytes())
	return cp
}

func assertPureJSONRPCStdout(t *testing.T, raw []byte, minLines int) {
	t.Helper()
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lines := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lines++
		var msg map[string]any
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("stdio purity violation: non-JSON line on stdout: %q (%v)", line, err)
		}
		if msg["jsonrpc"] != "2.0" {
			t.Fatalf("stdio purity violation: stdout JSON missing jsonrpc=2.0: %q", line)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan stdout: %v", err)
	}
	if lines < minLines {
		t.Fatalf("expected >= %d JSON-RPC lines on stdout, got %d (raw=%q)", minLines, lines, string(raw))
	}
}

func decodeExecuteResult(t *testing.T, res *mcp.CallToolResult) sandbox.ExecuteResult {
	t.Helper()
	var out sandbox.ExecuteResult
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatalf("marshal StructuredContent: %v", err)
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal StructuredContent: %v", err)
		}
		return out
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc != nil && tc.Text != "" {
			if err := json.Unmarshal([]byte(tc.Text), &out); err != nil {
				t.Fatalf("unmarshal TextContent: %v", err)
			}
			return out
		}
	}
	t.Fatalf("empty CallToolResult")
	return out
}

func TestSubprocessStdioPurityAndCodeMode(t *testing.T) {
	binPath := buildTestBinary(t)
	tmpDir := t.TempDir()
	manifestPath := writeTempMockManifest(t, tmpDir)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Enable --verbose to deliberately emit noisy debug logs and prove zero bytes reach stdout.
	cmd := exec.CommandContext(ctx, binPath, "--verbose", "serve", "--manifest", manifestPath, "--transport", "stdio")
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}

	capturedStdout := &captureReadCloser{rc: stdoutPipe}

	client := mcp.NewClient(&mcp.Implementation{Name: "subprocess-test-client", Version: "1.0.0"}, nil)
	sess, err := client.Connect(ctx, &mcp.IOTransport{
		Reader: capturedStdout,
		Writer: stdinPipe,
	}, nil)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("MCP Connect to mcpgw stdio subprocess: %v\nstderr:\n%s", err, stderrBuf.String())
	}

	toolsRes, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(toolsRes.Tools) != 2 {
		t.Fatalf("expected strictly 2 tools, got %d", len(toolsRes.Tools))
	}

	resList, err := sess.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	if len(resList.Resources) < 4 {
		t.Fatalf("expected >= 4 mock resources, got %d", len(resList.Resources))
	}

	sRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      server.ToolSearchTools,
		Arguments: map[string]any{"query": "github issues", "limit": 5},
	})
	if err != nil || sRes.IsError {
		t.Fatalf("CallTool search_tools failed: err=%v isError=%v", err, sRes != nil && sRes.IsError)
	}

	eRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: server.ToolExecute,
		Arguments: map[string]any{
			"code": `console.log("isolated log"); return mcp.github.list_issues({ repo: "core-platform" }).map(i => i.id);`,
		},
	})
	if err != nil || eRes.IsError {
		t.Fatalf("CallTool execute failed: err=%v isError=%v", err, eRes != nil && eRes.IsError)
	}

	_ = sess.Close()
	_ = stdinPipe.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("mcpgw stdio exited with error: %v\nstderr:\n%s", err, stderrBuf.String())
	}

	// Verify stderr received verbose logs while stdout remained 100% pure JSON-RPC 2.0.
	if stderrBuf.Len() == 0 {
		t.Fatalf("expected verbose diagnostics on stderr")
	}
	assertPureJSONRPCStdout(t, capturedStdout.Bytes(), 5)
}

func TestVersionFollowsBuild(t *testing.T) {
	version := func(t *testing.T, binPath string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), binPath, "--version").CombinedOutput()
		if err != nil {
			t.Fatalf("mcpgw --version failed: %v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}

	t.Run("module version", func(t *testing.T) {
		binPath := buildTestBinary(t)
		info, err := buildinfo.ReadFile(binPath)
		if err != nil {
			t.Fatalf("read build info: %v", err)
		}
		want := "devel"
		if v := info.Main.Version; v != "" && v != "(devel)" {
			want = strings.TrimPrefix(v, "v")
		}
		if got := version(t, binPath); got != want {
			t.Fatalf("mcpgw --version = %q, want %q", got, want)
		}
	})

	t.Run("linker flag wins", func(t *testing.T) {
		binPath := buildTestBinary(t, "-ldflags=-X github.com/coreaiutils/mcp-gateway/internal/server.ServerVersion=9.8.7")
		if got := version(t, binPath); got != "9.8.7" {
			t.Fatalf("mcpgw --version = %q, want 9.8.7", got)
		}
	})
}

func TestSubprocessDoctorBenchAndStats(t *testing.T) {
	binPath := buildTestBinary(t)
	tmpDir := t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 0. mcpgw --version
	verCmd := exec.CommandContext(ctx, binPath, "--version")
	verOut, err := verCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mcpgw --version failed: %v\n%s", err, string(verOut))
	}
	version := strings.TrimSpace(string(verOut))

	// 1. mcpgw doctor --self-test
	docCmd := exec.CommandContext(ctx, binPath, "doctor", "--self-test")
	docOut, err := docCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mcpgw doctor --self-test failed: %v\n%s", err, string(docOut))
	}
	if !strings.Contains(string(docOut), "[PASS] 5-Step Code-Mode MCP Self-Test") {
		t.Fatalf("unexpected doctor --self-test output:\n%s", string(docOut))
	}

	// 2. mcpgw bench --manifest mock --skip-live --json <file>
	jsonPath := filepath.Join(tmpDir, "bench.json")
	benchCmd := exec.CommandContext(ctx, binPath, "bench", "--manifest", "mock", "--skip-live", "--json", jsonPath)
	benchOut, err := benchCmd.Output()
	if err != nil {
		t.Fatalf("mcpgw bench failed: %v", err)
	}
	if !strings.Contains(string(benchOut), "[MEASURED]") {
		t.Fatalf("expected markdown report from mcpgw bench, got:\n%s", string(benchOut))
	}
	rawJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read bench json: %v", err)
	}
	var benchMap map[string]any
	if err := json.Unmarshal(rawJSON, &benchMap); err != nil {
		t.Fatalf("invalid bench JSON: %v", err)
	}
	if benchMap["gateway_version"] != version {
		t.Fatalf("bench gateway_version = %v, want %q", benchMap["gateway_version"], version)
	}

	// 3. mcpgw stats --path <tmp> --since all --json
	statsPath := filepath.Join(tmpDir, "stats.jsonl")
	statsCmd := exec.CommandContext(ctx, binPath, "stats", "--path", statsPath, "--since", "all", "--json")
	statsOut, err := statsCmd.Output()
	if err != nil {
		t.Fatalf("mcpgw stats failed: %v", err)
	}
	var statsMap map[string]any
	if err := json.Unmarshal(statsOut, &statsMap); err != nil {
		t.Fatalf("invalid stats JSON: %v\n%s", err, string(statsOut))
	}
}

func TestSubprocessAutoStartSharedDaemonConnect(t *testing.T) {
	binPath := buildTestBinary(t)

	// Short temp dir to keep Unix socket path well under 108 bytes.
	tmpDir, err := os.MkdirTemp("", "mcpgw-conn-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	manifestPath := writeTempMockManifest(t, tmpDir)
	sockPath := filepath.Join(tmpDir, "d.sock")
	pidPath := filepath.Join(tmpDir, "daemon.pid")
	logPath := filepath.Join(tmpDir, "d.log")

	// Always terminate the auto-started background daemon at test cleanup.
	defer func() {
		if rawPID, err := os.ReadFile(pidPath); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID))); err == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGTERM)
				deadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) {
					if _, statErr := os.Stat(sockPath); os.IsNotExist(statErr) {
						break
					}
					time.Sleep(25 * time.Millisecond)
				}
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runConnectClient := func(code string) sandbox.ExecuteResult {
		cmd := exec.CommandContext(ctx, binPath, "connect", "--manifest", manifestPath, "--socket", sockPath, "--log", logPath)
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatalf("connect StdinPipe: %v", err)
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("connect StdoutPipe: %v", err)
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			t.Fatalf("connect Start: %v", err)
		}
		captured := &captureReadCloser{rc: stdoutPipe}

		client := mcp.NewClient(&mcp.Implementation{Name: "connect-client", Version: "1.0.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.IOTransport{
			Reader: captured,
			Writer: stdinPipe,
		}, nil)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			daemonLog, _ := os.ReadFile(logPath)
			t.Fatalf("connect MCP handshake failed: %v\nshim stderr:\n%s\ndaemon log:\n%s", err, stderrBuf.String(), string(daemonLog))
		}

		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      server.ToolExecute,
			Arguments: map[string]any{"code": code},
		})
		if err != nil || res.IsError {
			t.Fatalf("connect execute failed: err=%v isError=%v", err, res != nil && res.IsError)
		}

		out := decodeExecuteResult(t, res)

		_ = sess.Close()
		_ = stdinPipe.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("connect process wait: %v\nstderr:\n%s", err, stderrBuf.String())
		}
		assertPureJSONRPCStdout(t, captured.Bytes(), 2)
		return out
	}

	code := `return mcp.github.list_issues({ repo: "core-platform" }).map(i => i.id);`

	// Client 1 auto-starts the shared daemon and warms ResponseCache.
	out1 := runConnectClient(code)
	if out1.UpstreamRPCs != 1 || out1.CacheHits != 0 {
		t.Fatalf("client 1 expected cold fetch (rpcs=1, hits=0), got rpcs=%d hits=%d", out1.UpstreamRPCs, out1.CacheHits)
	}

	// Client 2 reuses the warm daemon and gets an immediate ResponseCache hit (0 upstream RPCs).
	out2 := runConnectClient(code)
	if out2.UpstreamRPCs != 0 || out2.CacheHits < 1 {
		t.Fatalf("client 2 expected shared cache hit (rpcs=0, hits>=1), got rpcs=%d hits=%d", out2.UpstreamRPCs, out2.CacheHits)
	}
}

func TestSubprocessServeOTelWiringAndStdioPurity(t *testing.T) {
	binPath := buildTestBinary(t)

	t.Run("exports metrics on clean shutdown", func(t *testing.T) {
		var (
			mu      sync.Mutex
			exports int
			payload []byte
		)
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			exports++
			payload = append(payload, body...)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer collector.Close()

		tmpDir := t.TempDir()
		manifestPath := writeTempMockManifest(t, tmpDir)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, binPath, "serve", "--manifest", manifestPath, "--transport", "stdio")
		cmd.Env = append(os.Environ(),
			"OTEL_EXPORTER_OTLP_ENDPOINT=",
			"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT="+collector.URL+"/v1/metrics",
		)
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatalf("StdinPipe: %v", err)
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("StdoutPipe: %v", err)
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			t.Fatalf("cmd.Start: %v", err)
		}
		capturedStdout := &captureReadCloser{rc: stdoutPipe}

		client := mcp.NewClient(&mcp.Implementation{Name: "otel-test-client", Version: "1.0.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.IOTransport{Reader: capturedStdout, Writer: stdinPipe}, nil)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("MCP Connect failed: %v\nstderr:\n%s", err, stderrBuf.String())
		}

		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      server.ToolSearchTools,
			Arguments: map[string]any{"query": "github", "limit": 5},
		})
		if err != nil || res.IsError {
			t.Fatalf("search_tools failed: err=%v isError=%v", err, res != nil && res.IsError)
		}

		_ = sess.Close()
		_ = stdinPipe.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("mcpgw serve exited with error: %v\nstderr:\n%s", err, stderrBuf.String())
		}

		assertPureJSONRPCStdout(t, capturedStdout.Bytes(), 2)

		mu.Lock()
		gotExports := exports
		gotPayload := payload
		mu.Unlock()
		if gotExports < 1 {
			t.Fatalf("expected >= 1 OTLP export request on shutdown, got %d (stderr=%s)", gotExports, stderrBuf.String())
		}
		if !bytes.Contains(gotPayload, []byte("mcpgw")) {
			t.Fatalf("expected OTLP payload to contain 'mcpgw'")
		}
	})

	t.Run("bad OTel config is non-fatal and preserves stdio purity", func(t *testing.T) {
		tmpDir := t.TempDir()
		manifestPath := writeTempMockManifest(t, tmpDir)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, binPath, "serve", "--manifest", manifestPath, "--transport", "stdio")
		cmd.Env = append(os.Environ(),
			"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1",
			"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=",
			"OTEL_RESOURCE_ATTRIBUTES=invalid-entry-without-equals",
		)
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatalf("StdinPipe: %v", err)
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("StdoutPipe: %v", err)
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			t.Fatalf("cmd.Start: %v", err)
		}
		capturedStdout := &captureReadCloser{rc: stdoutPipe}

		client := mcp.NewClient(&mcp.Implementation{Name: "otel-bad-client", Version: "1.0.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.IOTransport{Reader: capturedStdout, Writer: stdinPipe}, nil)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("MCP Connect with bad OTel config failed: %v\nstderr:\n%s", err, stderrBuf.String())
		}

		toolsRes, err := sess.ListTools(ctx, nil)
		if err != nil || len(toolsRes.Tools) != 2 {
			t.Fatalf("ListTools with bad OTel config failed: err=%v tools=%v", err, toolsRes)
		}

		_ = sess.Close()
		_ = stdinPipe.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("mcpgw serve exited with error: %v\nstderr:\n%s", err, stderrBuf.String())
		}

		assertPureJSONRPCStdout(t, capturedStdout.Bytes(), 2)
		if !strings.Contains(stderrBuf.String(), "OpenTelemetry metrics initialization failed") {
			t.Fatalf("expected non-fatal OTel init warning on stderr, got:\n%s", stderrBuf.String())
		}
	})
}
