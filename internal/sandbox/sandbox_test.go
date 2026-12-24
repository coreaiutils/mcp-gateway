package sandbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/blobs"
	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/coreaiutils/mcp-gateway/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newTestGateway(t *testing.T, opts ...sandbox.Option) *sandbox.Gateway {
	t.Helper()
	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m.Gateway.TelemetryPath = ":memory:"
	m.Gateway.DaemonSocket = filepath.Join(tmp, "d.sock")

	gw, err := sandbox.NewGateway(context.Background(), m, opts...)
	if err != nil {
		t.Fatalf("NewGateway failed: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw
}

func TestNewGatewayLazyZeroSpawn(t *testing.T) {
	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m.Gateway.TelemetryPath = ":memory:"
	m.UpstreamServers["live_never_called"] = &manifest.UpstreamServer{
		Transport: "stdio",
		Mode:      "live",
		Command:   manifest.CommandList{"/nonexistent-binary-should-not-spawn"},
	}

	var factoryCalls atomic.Int32
	gw, err := sandbox.NewGateway(context.Background(), m,
		sandbox.WithPoolOptions(upstream.WithTransportFactory(func(ctx context.Context, server string, cfg manifest.UpstreamServer) (mcp.Transport, error) {
			factoryCalls.Add(1)
			return nil, errors.New("should not spawn during NewGateway")
		})),
	)
	if err != nil {
		t.Fatalf("NewGateway should succeed lazily without spawning live servers: %v", err)
	}
	defer gw.Close()

	if factoryCalls.Load() != 0 {
		t.Fatalf("expected 0 live transport spawns during NewGateway, got %d", factoryCalls.Load())
	}
	if gw.Pool().RPCCount() != 0 {
		t.Fatalf("expected 0 upstream RPCs on startup, got %d", gw.Pool().RPCCount())
	}
	if gw.Index().Stats().Tools < 5 {
		t.Fatalf("expected mock tools bootstrapped immediately, got %+v", gw.Index().Stats())
	}
}

func TestSearchToolsAnd500ToolO1Proof(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	_, gwTokensBefore := gw.EstimateTokenFootprint()
	if gwTokensBefore < 100 || gwTokensBefore > 500 {
		t.Fatalf("expected O(1) gateway schema footprint ~150-450 tokens, got %d", gwTokensBefore)
	}

	// Register 500 synthetic tools across 10 servers.
	for s := 0; s < 10; s++ {
		srvName := fmt.Sprintf("svc_%02d", s)
		tools := make([]*mcp.Tool, 0, 50)
		for i := 0; i < 50; i++ {
			tools = append(tools, &mcp.Tool{
				Name:        fmt.Sprintf("list_records_%03d", i),
				Description: fmt.Sprintf("List operational records batch %d for service %s including billing metrics.", i, srvName),
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"org_id": map[string]any{"type": "string", "description": "Organization identifier"},
						"limit":  map[string]any{"type": "integer", "description": "Max rows"},
					},
					"required": []any{"org_id"},
				},
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			})
		}
		gw.Index().UpsertServerTools(srvName, tools)
	}

	classicTokensAfter, gwTokensAfter := gw.EstimateTokenFootprint()
	if gwTokensAfter != gwTokensBefore {
		t.Fatalf("O(1) invariant broken: gateway tokens changed from %d to %d after adding 500 tools", gwTokensBefore, gwTokensAfter)
	}
	if classicTokensAfter < 10_000 {
		t.Fatalf("expected classic 500+ tool schema footprint > 10,000 tokens, got %d", classicTokensAfter)
	}

	res, err := gw.SearchTools(ctx, sandbox.SearchToolsRequest{
		Query:            "linear tasks",
		Limit:            5,
		IncludeResources: true,
	})
	if err != nil {
		t.Fatalf("SearchTools failed: %v", err)
	}
	if len(res.Tools) == 0 {
		t.Fatalf("expected matching tools for 'linear tasks'")
	}
	if res.Tools[0].Server != "linear" {
		t.Fatalf("expected top hit from server 'linear', got %+v", res.Tools[0])
	}
	if !strings.Contains(res.Tools[0].TSStub, "linear.") {
		t.Fatalf("expected compact TS stub, got %q", res.Tools[0].TSStub)
	}
	if res.IndexStats.Tools < 505 {
		t.Fatalf("expected >=505 indexed tools, got %+v", res.IndexStats)
	}
}

func TestSearchToolsTruncatesLargeTools(t *testing.T) {
	gw := newTestGateway(t)
	search := func(req sandbox.SearchToolsRequest) *sandbox.SearchToolsResult {
		t.Helper()
		res, err := gw.SearchTools(t.Context(), req)
		if err != nil {
			t.Fatalf("SearchTools(%+v): %v", req, err)
		}
		return res
	}
	search(sandbox.SearchToolsRequest{Query: "*"}) // Index the mock servers before replacing one.

	longDesc := "Publish a zeppelin. " + strings.Repeat("Read every rule first. ", 60)
	gw.Index().UpsertServerTools("linear", []*mcp.Tool{
		{Name: "publish-zeppelin", Description: longDesc, InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}, "required": []any{"name"},
		}},
		{Name: "list_zeppelin", Description: "List each zeppelin.", InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}},
		}},
	})

	res := search(sandbox.SearchToolsRequest{Query: "zeppelin"})
	if len(res.Tools) != 2 || !strings.Contains(res.Note, "full_name") {
		t.Fatalf("expected 2 tools and a note, got %+v", res)
	}
	for _, hit := range res.Tools {
		large := hit.Name == "publish-zeppelin"
		if hit.Truncated != large || (hit.InputSchema == nil) != large || len(hit.Description) > 200 {
			t.Errorf("wrong detail for %s: %+v", hit.Name, hit)
		}
		if large && !strings.Contains(hit.TSStub, "name: string") {
			t.Errorf("a truncated tool must keep its parameters in the stub, got %q", hit.TSStub)
		}
	}

	for _, req := range []sandbox.SearchToolsRequest{
		{Query: "linear.publish-zeppelin"},
		{Query: " linear.publish-zeppelin ", Server: "linear"},
		{Query: "linear.publish-zeppelin", IncludeResources: true},
	} {
		res = search(req)
		if len(res.Tools) != 1 || res.Note != "" || res.Tools[0].Truncated || res.Tools[0].InputSchema == nil ||
			res.Tools[0].Description != strings.TrimSpace(longDesc) {
			t.Errorf("%+v must return the complete tool alone, got %+v", req, res)
		}
	}

	// The name of another server's tool is an ordinary query.
	for _, hit := range search(sandbox.SearchToolsRequest{Query: "linear.publish-zeppelin", Server: "github"}).Tools {
		if hit.Server != "github" {
			t.Errorf("server filter ignored: %+v", hit)
		}
	}
	if res = search(sandbox.SearchToolsRequest{Query: "list_zeppelin"}); len(res.Tools) < 2 {
		t.Error("a bare tool name must stay a ranked search")
	}
}

func TestSearchToolsIgnoresOfflineLiveServer(t *testing.T) {
	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m.Gateway.TelemetryPath = ":memory:"
	m.UpstreamServers["offline_srv"] = &manifest.UpstreamServer{
		Transport: "stdio",
		Mode:      "live",
		Command:   manifest.CommandList{"offline-cmd"},
	}

	gw, err := sandbox.NewGateway(context.Background(), m,
		sandbox.WithPoolOptions(upstream.WithTransportFactory(func(ctx context.Context, server string, cfg manifest.UpstreamServer) (mcp.Transport, error) {
			return nil, errors.New("connection refused")
		})),
	)
	if err != nil {
		t.Fatalf("NewGateway failed: %v", err)
	}
	defer gw.Close()

	res, err := gw.SearchTools(context.Background(), sandbox.SearchToolsRequest{
		Query: "github issues",
		Limit: 5,
	})
	if err != nil {
		t.Fatalf("SearchTools should succeed despite 1 offline server, got: %v", err)
	}
	if len(res.Tools) == 0 || res.Tools[0].Server != "github" {
		t.Fatalf("expected github hit despite offline server, got %+v", res.Tools)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "offline_srv") {
		t.Fatalf("expected warning mentioning offline_srv, got %v", res.Warnings)
	}
}

func TestExecuteConditionalsLoopsAnd142KBFiltering(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// Register a mock handler returning a ~142 KB JSON payload (500 verbose log records).
	gw.Pool().Mock().RegisterToolHandler("github__list_issues", func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
		records := make([]map[string]any, 500)
		pad := strings.Repeat("telemetry-diagnostic-stacktrace-payload-", 6) // ~240 bytes
		for i := range records {
			prio := "P2"
			if i == 42 || i == 314 {
				prio = "P0"
			}
			records[i] = map[string]any{
				"id":       1000 + i,
				"service":  fmt.Sprintf("svc-%d", i%10),
				"priority": prio,
				"body":     fmt.Sprintf("issue-%d: %s", i, pad),
			}
		}
		raw, _ := json.Marshal(records)
		if len(raw) < 140_000 {
			t.Fatalf("expected raw payload >= 140 KB, got %d bytes", len(raw))
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}},
		}, nil
	})

	// Filter 142 KB down to < 200 bytes inside the sandbox!
	res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const issues = mcp.github.list_issues({ repo: "core-platform" });
			const p0 = [];
			for (let i = 0; i < issues.length; i++) {
				if (issues[i].priority === "P0") {
					p0.push({ id: issues[i].id, service: issues[i].service });
				}
			}
			return { total: issues.length, p0_count: p0.length, p0: p0 };
		`,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if res.Offloaded {
		t.Fatalf("expected compact filtered output not to offload")
	}

	outBytes, _ := json.Marshal(res.Result)
	if len(outBytes) >= 200 {
		t.Fatalf("expected filtered output < 200 bytes, got %d bytes: %s", len(outBytes), string(outBytes))
	}

	m := res.Result.(map[string]any)
	if fmt.Sprint(m["total"]) != "500" || fmt.Sprint(m["p0_count"]) != "2" {
		t.Fatalf("unexpected filtered result: %+v", m)
	}
}

func TestExecuteBracketNotationCallAndBareExpression(t *testing.T) {
	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m.Gateway.TelemetryPath = ":memory:"
	m.UpstreamServers["my_custom_srv"] = &manifest.UpstreamServer{
		Transport:     "stdio",
		Mode:          "mock",
		Command:       manifest.CommandList{"mock"},
		ReadOnlyTools: []string{"fetch-data"},
	}

	gw, err := sandbox.NewGateway(context.Background(), m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	gw.Pool().Mock().RegisterToolHandler("my_custom_srv__fetch-data", func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(`{"ok":true,"q":%q}`, args["q"])}},
		}, nil
	})

	// Bracket notation + bare expression (no explicit `return`).
	res1, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
		Code: `mcp["my_custom_srv"]["fetch-data"]({ q: "hello" })`,
	})
	if err != nil {
		t.Fatalf("bracket notation execute failed: %v", err)
	}
	m1, ok := res1.Result.(map[string]any)
	if !ok || m1["q"] != "hello" {
		t.Fatalf("unexpected bracket notation result: %#v", res1.Result)
	}

	// mcp.call(server, tool, args) + object literal bare expression fallback.
	res2, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
		Code: `{ viaCall: mcp.call("my_custom_srv", "fetch-data", { q: "hello" }).ok }`,
	})
	if err != nil {
		t.Fatalf("mcp.call + object literal failed: %v", err)
	}
	m2, ok := res2.Result.(map[string]any)
	if !ok || m2["viaCall"] != true {
		t.Fatalf("unexpected mcp.call result: %#v", res2.Result)
	}
	// Identical args ("hello") should hit cache on second call!
	if res2.CacheHits != 1 || res2.UpstreamRPCs != 0 {
		t.Fatalf("expected cache hit on mcp.call, got hits=%d rpcs=%d", res2.CacheHits, res2.UpstreamRPCs)
	}
}

func TestExecuteParallelWaveConcurrencyTiming(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// Inject 100ms delay into two independent read-only tools.
	gw.Pool().Mock().SetToolDelay("github__list_issues", 100*time.Millisecond)
	gw.Pool().Mock().SetToolDelay("linear__list_tasks", 100*time.Millisecond)

	start := time.Now()
	res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const [issues, tasks] = mcp.parallel([
				{ server: "github", tool: "list_issues", args: { repo: "core-platform" } },
				{ call: "linear.list_tasks", args: { team: "platform" } }
			], { concurrency: 4 });
			return { issueCount: issues.length, taskCount: tasks.length };
		`,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("mcp.parallel failed: %v", err)
	}
	if elapsed >= 170*time.Millisecond {
		t.Fatalf("expected two 100ms parallel calls to finish < 170ms, took %v", elapsed)
	}
	if res.UpstreamRPCs != 2 || res.CacheHits != 0 {
		t.Fatalf("expected 2 cold RPCs and 0 hits, got rpcs=%d hits=%d", res.UpstreamRPCs, res.CacheHits)
	}
	out := res.Result.(map[string]any)
	if fmt.Sprint(out["issueCount"]) != "2" || fmt.Sprint(out["taskCount"]) != "2" {
		t.Fatalf("unexpected parallel result: %+v", out)
	}
}

// An upstream can apply a write and still report a failure, so the next read must not come
// from the cache.
func TestExecuteFailedMutationInvalidatesCache(t *testing.T) {
	cases := []struct {
		name string
		fail func(ctx context.Context) (*mcp.CallToolResult, error)
	}{
		{"tool error", func(context.Context) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: "saved, but the notification failed"}},
			}, nil
		}},
		{"timeout", func(ctx context.Context) (*mcp.CallToolResult, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			var note atomic.Value
			note.Store("old")
			srv := mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1.0.0"}, nil)
			schema := map[string]any{"type": "object"}
			srv.AddTool(&mcp.Tool{Name: "get_note", InputSchema: schema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: note.Load().(string)}}}, nil
				})
			srv.AddTool(&mcp.Tool{Name: "set_note", InputSchema: schema},
				func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					note.Store("new")
					return tc.fail(ctx)
				})

			m := manifest.DefaultManifest()
			m.Gateway.BlobsDir = t.TempDir()
			m.Gateway.TelemetryPath = ":memory:"
			m.UpstreamServers["notes"] = &manifest.UpstreamServer{
				Transport: "stdio",
				Mode:      "live",
				Command:   manifest.CommandList{"in-memory"},
			}
			gw, err := sandbox.NewGateway(ctx, m, sandbox.WithPoolOptions(upstream.WithTransportFactory(
				func(context.Context, string, manifest.UpstreamServer) (mcp.Transport, error) {
					ct, st := mcp.NewInMemoryTransports()
					if _, err := srv.Connect(ctx, st, nil); err != nil {
						return nil, err
					}
					return ct, nil
				})))
			if err != nil {
				t.Fatalf("NewGateway: %v", err)
			}
			defer gw.Close()

			read := func() (any, int) {
				t.Helper()
				res, err := gw.Execute(ctx, sandbox.ExecuteRequest{Code: `return mcp.notes.get_note({});`})
				if err != nil {
					t.Fatalf("read: %v", err)
				}
				return res.Result, int(res.CacheHits)
			}

			read()
			if got, hits := read(); got != "old" || hits != 1 {
				t.Fatalf("warm read = %v with %d cache hits, want old from the cache", got, hits)
			}
			if _, err := gw.Execute(ctx, sandbox.ExecuteRequest{Code: `return mcp.notes.set_note({});`, TimeoutMS: 500}); err == nil {
				t.Fatal("set_note succeeded, want a failure")
			}
			if got, hits := read(); got != "new" || hits != 0 {
				t.Fatalf("read after the failed write = %v with %d cache hits, want new from the upstream", got, hits)
			}
		})
	}
}

func TestExecuteCacheHitAndSurgicalPerServerInvalidation(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// Seed an offloaded blob to verify blobs survive cache invalidation untouched.
	blobRef, err := gw.Blobs().Put("text/plain", []byte("immutable-blob-content"))
	if err != nil {
		t.Fatalf("Blobs.Put: %v", err)
	}

	// 1. Cold parallel read across github + linear.
	res1, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const [g, l] = mcp.parallel([
				{ call: "github.list_issues", args: { repo: "core-platform" } },
				{ call: "linear.list_tasks", args: { team: "platform" } }
			]);
			return { g: g.length, l: l.length };
		`,
	})
	if err != nil {
		t.Fatalf("cold read failed: %v", err)
	}
	if res1.UpstreamRPCs != 2 || res1.CacheHits != 0 {
		t.Fatalf("expected 2 cold RPCs, got rpcs=%d hits=%d", res1.UpstreamRPCs, res1.CacheHits)
	}

	// 2. Warm repeat read -> 0 upstream RPCs, 2 cache hits!
	res2, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const g = mcp.github.list_issues({ repo: "core-platform" });
			const l = mcp.linear.list_tasks({ team: "platform" });
			return { g: g.length, l: l.length };
		`,
	})
	if err != nil {
		t.Fatalf("warm read failed: %v", err)
	}
	if res2.UpstreamRPCs != 0 || res2.CacheHits != 2 {
		t.Fatalf("expected 0 RPCs & 2 cache hits, got rpcs=%d hits=%d", res2.UpstreamRPCs, res2.CacheHits)
	}

	// 3. Mutate linear -> surgically invalidates ONLY linear, preserving github cache and blobs!
	res3, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			return mcp.linear.update_task_status({
				task_ids: ["LIN-215"],
				status: "in_progress",
				team: "platform"
			});
		`,
	})
	if err != nil {
		t.Fatalf("mutation failed: %v", err)
	}
	if len(res3.InvalidatedServers) != 1 || res3.InvalidatedServers[0] != "linear" {
		t.Fatalf("expected only [linear] invalidated, got %v", res3.InvalidatedServers)
	}

	// 4. Re-read github (MUST be cache hit!) and linear (MUST be cache miss -> 1 RPC!).
	res4, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: fmt.Sprintf(`
			const g = mcp.github.list_issues({ repo: "core-platform" });
			const l = mcp.linear.list_tasks({ team: "platform" });
			const b = blobs.read(%q);
			return { g: g.length, l: l.length, blob: b };
		`, blobRef.Path),
	})
	if err != nil {
		t.Fatalf("post-invalidation read failed: %v", err)
	}
	if res4.CacheHits != 1 || res4.UpstreamRPCs != 1 {
		t.Fatalf("expected surgical invalidation (1 github cache hit + 1 linear miss RPC), got hits=%d rpcs=%d",
			res4.CacheHits, res4.UpstreamRPCs)
	}
	out4 := res4.Result.(map[string]any)
	if out4["blob"] != "immutable-blob-content" {
		t.Fatalf("expected blob preserved intact, got %v", out4["blob"])
	}
}

func TestExecuteDryRunAndGlobalReadOnly(t *testing.T) {
	// 1. dry_run=true intercepts mutations without calling upstream.
	gw := newTestGateway(t)
	ctx := context.Background()

	res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		DryRun: true,
		Code: `
			const tasks = mcp.linear.list_tasks({ team: "platform" });
			const preview = mcp.linear.update_task_status({ task_ids: [tasks[0].task_id], status: "done" });
			return { tasks: tasks.length, preview: preview };
		`,
	})
	if err != nil {
		t.Fatalf("dry_run execute failed: %v", err)
	}
	if !res.DryRun || len(res.DryRunCalls) != 1 {
		t.Fatalf("expected 1 dry_run call, got dryRun=%v calls=%+v", res.DryRun, res.DryRunCalls)
	}
	if res.DryRunCalls[0].Server != "linear" || res.DryRunCalls[0].Tool != "update_task_status" {
		t.Fatalf("unexpected dry_run call: %+v", res.DryRunCalls[0])
	}
	// Only the read-only list_tasks should have called upstream (1 RPC, 0 mutation RPCs).
	if res.UpstreamRPCs != 1 {
		t.Fatalf("expected 1 upstream RPC (read-only only), got %d", res.UpstreamRPCs)
	}
	preview := res.Result.(map[string]any)["preview"].(map[string]any)
	if preview["dry_run"] != true {
		t.Fatalf("expected dry_run preview object, got %+v", preview)
	}

	// 2. Global read-only mode blocks non-dry-run mutations with policy.ErrReadOnlyMode.
	roGW := newTestGateway(t, sandbox.WithGlobalReadOnly(true))
	_, err = roGW.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.slack.post_message({ channel: "#alerts", text: "hi" });`,
	})
	if !errors.Is(err, policy.ErrReadOnlyMode) {
		t.Fatalf("expected policy.ErrReadOnlyMode in read-only gateway, got %v", err)
	}

	// Read-only calls still succeed in global read-only mode.
	roRead, err := roGW.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.github.list_issues({ repo: "core-platform" }).length;`,
	})
	if err != nil || fmt.Sprint(roRead.Result) != "2" {
		t.Fatalf("expected read-only tool to succeed under --read-only, got res=%+v err=%v", roRead, err)
	}
}

func TestExecuteHardTimeoutInterruptsInfiniteLoop(t *testing.T) {
	gw := newTestGateway(t)
	start := time.Now()
	_, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
		Code:      `while (true) {}`,
		TimeoutMS: 80,
	})
	elapsed := time.Since(start)
	if !errors.Is(err, sandbox.ErrExecutionTimeout) {
		t.Fatalf("expected ErrExecutionTimeout for while(true){}, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("timeout took too long to interrupt infinite loop: %v", elapsed)
	}
}

func TestExecuteContextFirewallAutoSpillAndTamperRejection(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// Produce > 16 KB JSON return value -> triggers Context Firewall offload to blobs.Store!
	res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const arr = [];
			for (let i = 0; i < 400; i++) {
				arr.push({ id: i, msg: "context-firewall-oversized-payload-entry-" + "x".repeat(60) });
			}
			return arr;
		`,
	})
	if err != nil {
		t.Fatalf("oversized execute failed: %v", err)
	}
	if !res.Offloaded || res.BlobOffloads != 1 {
		t.Fatalf("expected offloaded=true & blobOffloads=1, got offloaded=%v count=%d", res.Offloaded, res.BlobOffloads)
	}

	meta, ok := res.Result.(map[string]any)
	if !ok || meta["offloaded"] != true {
		t.Fatalf("expected offload metadata map, got %#v", res.Result)
	}
	blobPath, _ := meta["blob_path"].(string)
	preview, _ := meta["preview"].(string)
	if blobPath == "" || len(preview) == 0 || len(preview) > 2048 {
		t.Fatalf("unexpected offload metadata: path=%q previewLen=%d", blobPath, len(preview))
	}

	// Read back offloaded blob inside execute() via blobs.readJSON(path).
	readRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: fmt.Sprintf(`
			const items = blobs.readJSON(%q);
			return { count: items.length, firstId: items[0].id };
		`, blobPath),
	})
	if err != nil {
		t.Fatalf("blobs.readJSON failed: %v", err)
	}
	rm := readRes.Result.(map[string]any)
	if fmt.Sprint(rm["count"]) != "400" || fmt.Sprint(rm["firstId"]) != "0" {
		t.Fatalf("unexpected blobs.readJSON result: %+v", rm)
	}

	// Tamper with blob bytes on disk -> SHA-256 verification MUST reject with blobs.ErrDigestMismatch!
	diskPath := filepath.Join(gw.Blobs().Dir(), blobPath)
	if err := os.WriteFile(diskPath, []byte(`[{"tampered":true}]`), 0o644); err != nil {
		t.Fatalf("tamper write failed: %v", err)
	}
	_, err = gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: fmt.Sprintf(`return blobs.read(%q);`, blobPath),
	})
	if !errors.Is(err, blobs.ErrDigestMismatch) {
		t.Fatalf("expected blobs.ErrDigestMismatch after tampering, got %v", err)
	}
}

func TestExecuteBinaryContentOffloadResourcesAndConsoleIsolation(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4}
	gw.Pool().Mock().RegisterToolHandler("github__list_issues", func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.ImageContent{Data: pngBytes, MIMEType: "image/png"},
			},
		}, nil
	})

	res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			console.log("starting inspect", { step: 1 });
			console.warn("token leak test ghp_123456789012345678901234567890");
			const img = mcp.github.list_issues({ repo: "img-test" });
			const runbook = resources.read("sre_kb", "skill://sre-playbooks/auth-service/SKILL.md");
			return {
				blob_path: img.blob_path,
				mime_type: img.mime_type,
				size_bytes: img.size_bytes,
				has_runbook: runbook.indexOf("kubectl drain") >= 0
			};
		`,
	})
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if res.BlobOffloads != 1 {
		t.Fatalf("expected 1 binary blob offload, got %d", res.BlobOffloads)
	}
	out := res.Result.(map[string]any)
	if out["mime_type"] != "image/png" || out["has_runbook"] != true {
		t.Fatalf("unexpected output: %+v", out)
	}
	if len(res.Logs) != 2 {
		t.Fatalf("expected 2 captured console logs, got %v", res.Logs)
	}
	if strings.Contains(res.Logs[1], "ghp_1234567890") || !strings.Contains(res.Logs[1], "[REDACTED]") {
		t.Fatalf("expected console log secret redaction, got %q", res.Logs[1])
	}
}

func TestExecuteAsyncAwaitPromiseAllAndRejection(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// 1. Sync call inside async wrapper.
	syncRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `const ops = mcp.github.list_issues({}); return ops;`,
	})
	if err != nil {
		t.Fatalf("sync call failed: %v", err)
	}
	syncOps, ok := syncRes.Result.([]any)
	if !ok || len(syncOps) != 2 {
		t.Fatalf("expected 2 issues from sync call, got %#v", syncRes.Result)
	}

	// 2. await call (statement form with explicit return).
	awaitRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `const ops = await mcp.github.list_issues({}); return ops;`,
	})
	if err != nil {
		t.Fatalf("await call failed: %v", err)
	}
	awaitOps, ok := awaitRes.Result.([]any)
	if !ok || len(awaitOps) != 2 {
		t.Fatalf("expected 2 issues from await call, got %#v", awaitRes.Result)
	}

	// 3. await Promise.all([...]) as bare expression (no explicit return).
	promiseAllRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `await Promise.all([mcp.github.list_issues({}), mcp.linear.list_tasks({})])`,
	})
	if err != nil {
		t.Fatalf("await Promise.all failed: %v", err)
	}
	pair, ok := promiseAllRes.Result.([]any)
	if !ok || len(pair) != 2 {
		t.Fatalf("expected 2-element array from Promise.all, got %#v", promiseAllRes.Result)
	}
	ghItems, ok1 := pair[0].([]any)
	linItems, ok2 := pair[1].([]any)
	if !ok1 || !ok2 || len(ghItems) != 2 || len(linItems) != 2 {
		t.Fatalf("unexpected Promise.all elements: %#v", pair)
	}

	// 4. await mcp.parallel([...]).
	parallelRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const [issues, tasks] = await mcp.parallel([
				{ call: "github.list_issues", args: {} },
				{ call: "linear.list_tasks", args: {} }
			]);
			return { issueCount: issues.length, taskCount: tasks.length };
		`,
	})
	if err != nil {
		t.Fatalf("await mcp.parallel failed: %v", err)
	}
	parOut, ok := parallelRes.Result.(map[string]any)
	if !ok || fmt.Sprint(parOut["issueCount"]) != "2" || fmt.Sprint(parOut["taskCount"]) != "2" {
		t.Fatalf("unexpected await mcp.parallel result: %#v", parallelRes.Result)
	}

	// 5. Rejected error (throw new Error("boom") inside async) -> clean Go error.
	_, err = gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `await Promise.resolve(); throw new Error("boom");`,
	})
	if err == nil {
		t.Fatalf("expected error from thrown JS Error inside async")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected error message to contain 'boom', got: %v", err)
	}

	// 6. Unresolved pending promise -> clear Go error.
	_, err = gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `await new Promise(() => {});`,
	})
	if err == nil {
		t.Fatalf("expected error from unresolved pending promise")
	}
	if !strings.Contains(err.Error(), "unresolved pending promise") {
		t.Fatalf("expected unresolved pending promise error, got: %v", err)
	}
}

func TestExecuteRedactsClientFacingErrors(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()
	const secret = "ghp_0123456789abcdef0123456789abcdef"

	// 1. Upstream tool error leaking a secret must be redacted.
	gw.Pool().Mock().SetToolError("github__list_issues", errors.New("upstream auth failed: token="+secret))
	_, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.github.list_issues({});`,
	})
	gw.Pool().Mock().SetToolError("github__list_issues", nil)
	if err == nil {
		t.Fatalf("expected error from failing upstream tool")
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted Execute upstream error, got: %v", err)
	}

	// 2. Thrown JS error containing a secret must be redacted.
	_, err = gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: fmt.Sprintf(`throw new Error("leaked %s");`, secret),
	})
	if err == nil {
		t.Fatalf("expected error from JS throw")
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted Execute JS error, got: %v", err)
	}

	// 3. SearchTools error (e.g. unknown server name embedding secret) must be redacted.
	_, err = gw.SearchTools(ctx, sandbox.SearchToolsRequest{
		Query:  "issues",
		Server: "srv-" + secret,
	})
	if err == nil {
		t.Fatalf("expected unknown server error")
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted SearchTools error, got: %v", err)
	}
	if !errors.Is(err, upstream.ErrUnknownServer) {
		t.Fatalf("expected redacted error to preserve errors.Is(ErrUnknownServer), got: %v", err)
	}

	// 4. ReadResource error containing a secret must be redacted and preserve ErrUnknownResource.
	_, _, err = gw.ReadResource(ctx, "resource://missing/"+secret)
	if err == nil {
		t.Fatalf("expected ReadResource error")
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted ReadResource error, got: %v", err)
	}
	if !errors.Is(err, upstream.ErrUnknownResource) {
		t.Fatalf("expected redacted ReadResource error to preserve errors.Is(ErrUnknownResource), got: %v", err)
	}
}

func TestExecuteCallStackGuardCatchesInfiniteRecursion(t *testing.T) {
	gw := newTestGateway(t)
	_, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
		Code: `function recurse(n) { return recurse(n + 1); } return recurse(0);`,
	})
	if err == nil {
		t.Fatalf("expected stack overflow error for infinite recursion")
	}
	lower := strings.ToLower(err.Error())
	if !strings.Contains(lower, "stack") && !strings.Contains(lower, "overflow") && !strings.Contains(lower, "recursion") {
		t.Fatalf("expected call stack overflow error, got: %v", err)
	}
}

func TestExecuteMutatingToolsOverride(t *testing.T) {
	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m.Gateway.TelemetryPath = ":memory:"
	// Override github.list_issues (which has ReadOnlyHint=true) as mutating via MutatingTools!
	m.UpstreamServers["github"].ReadOnlyTools = []string{"list_issues"}
	m.UpstreamServers["github"].MutatingTools = []string{"list_issues"}

	gw, err := sandbox.NewGateway(context.Background(), m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	// Under per-call read-only enforcement, github.list_issues MUST now be blocked!
	_, err = gw.ExecuteWithReadOnly(context.Background(), sandbox.ExecuteRequest{
		Code: `return mcp.github.list_issues({ repo: "core" });`,
	}, true)
	if !errors.Is(err, policy.ErrReadOnlyMode) {
		t.Fatalf("expected policy.ErrReadOnlyMode for MutatingTools-overridden tool, got: %v", err)
	}

	// Under dry_run=true, github.list_issues MUST be intercepted without calling upstream!
	dryRes, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
		DryRun: true,
		Code:   `return mcp.github.list_issues({ repo: "core" });`,
	})
	if err != nil {
		t.Fatalf("dry_run execute failed: %v", err)
	}
	if len(dryRes.DryRunCalls) != 1 || dryRes.DryRunCalls[0].Tool != "list_issues" || dryRes.UpstreamRPCs != 0 {
		t.Fatalf("expected MutatingTools override to intercept dry_run with 0 RPCs, got %+v", dryRes)
	}
}

func TestSearchToolsOfflineServerCooldown(t *testing.T) {
	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m.Gateway.TelemetryPath = ":memory:"
	zero := 0
	m.UpstreamServers["offline_srv"] = &manifest.UpstreamServer{
		Transport:   "stdio",
		Mode:        "live",
		Command:     manifest.CommandList{"offline-cmd"},
		MaxRestarts: &zero,
	}

	var dials atomic.Int32
	gw, err := sandbox.NewGateway(context.Background(), m,
		sandbox.WithOfflineCooldown(5*time.Second),
		sandbox.WithPoolOptions(upstream.WithTransportFactory(func(ctx context.Context, server string, cfg manifest.UpstreamServer) (mcp.Transport, error) {
			dials.Add(1)
			return nil, errors.New("connection refused")
		})),
	)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	// 1st unfiltered SearchTools: dials offline_srv once and records cooldown.
	res1, err := gw.SearchTools(context.Background(), sandbox.SearchToolsRequest{Query: "github"})
	if err != nil {
		t.Fatalf("1st SearchTools failed: %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 1 dial on 1st SearchTools, got %d", dials.Load())
	}
	if len(res1.Warnings) == 0 || !strings.Contains(res1.Warnings[0], "offline_srv") {
		t.Fatalf("expected warning for offline_srv, got %v", res1.Warnings)
	}

	// 2nd unfiltered SearchTools within cooldown: MUST do 0 dials and still report concise cached warning!
	res2, err := gw.SearchTools(context.Background(), sandbox.SearchToolsRequest{Query: "github"})
	if err != nil {
		t.Fatalf("2nd SearchTools failed: %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 0 new dials during offline cooldown (total=1), got %d", dials.Load())
	}
	if len(res2.Warnings) == 0 || !strings.Contains(res2.Warnings[0], "offline_srv") {
		t.Fatalf("expected cached offline warning on 2nd SearchTools, got %v", res2.Warnings)
	}

	// Explicit server filter clears cooldown and re-dials.
	_, err = gw.SearchTools(context.Background(), sandbox.SearchToolsRequest{Query: "*", Server: "offline_srv"})
	if err != nil {
		t.Fatalf("explicit SearchTools failed: %v", err)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected explicit server SearchTools to clear cooldown and re-dial (total=2), got %d", dials.Load())
	}

	// ReloadManifest clears cooldown so next unfiltered SearchTools re-dials.
	if err := gw.ReloadManifest(context.Background(), m); err != nil {
		t.Fatalf("ReloadManifest failed: %v", err)
	}
	_, err = gw.SearchTools(context.Background(), sandbox.SearchToolsRequest{Query: "github"})
	if err != nil {
		t.Fatalf("post-reload SearchTools failed: %v", err)
	}
	if dials.Load() != 3 {
		t.Fatalf("expected ReloadManifest to clear cooldown and re-dial (total=3), got %d", dials.Load())
	}
}

func TestExecutePerCallReadOnlyEnforcement(t *testing.T) {
	gw := newTestGateway(t) // Read-write gateway.
	ctx := context.Background()

	// Per-call ForceReadOnly=true blocks mutation without affecting gateway global state.
	_, err := gw.ExecuteWithReadOnly(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.slack.post_message({ channel: "#ops", text: "blocked" });`,
	}, true)
	if !errors.Is(err, policy.ErrReadOnlyMode) {
		t.Fatalf("expected policy.ErrReadOnlyMode with ForceReadOnly=true, got: %v", err)
	}

	// Per-call ForceReadOnly=true still permits read-only tools.
	roRes, err := gw.ExecuteWithReadOnly(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.github.list_issues({ repo: "core" }).length;`,
	}, true)
	if err != nil || fmt.Sprint(roRes.Result) != "2" {
		t.Fatalf("expected read-only call to succeed under ForceReadOnly=true, got res=%+v err=%v", roRes, err)
	}

	// Sibling read-write request on the same gateway still succeeds!
	rwRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.slack.post_message({ channel: "#ops", text: "allowed" });`,
	})
	if err != nil || rwRes == nil {
		t.Fatalf("expected sibling RW mutation to succeed, got res=%+v err=%v", rwRes, err)
	}
}

func TestExecuteCOWMutationIsolationAndJSFidelity(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	var fetchCalls atomic.Int32
	gw.Pool().Mock().RegisterToolHandler("github__list_issues", func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
		fetchCalls.Add(1)
		if args["mode"] == "large" {
			big := make([]map[string]any, 600)
			for i := range big {
				big[i] = map[string]any{"idx": i, "val": fmt.Sprintf("orig-%d", i)}
			}
			raw, _ := json.Marshal(big)
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}},
			}, nil
		}
		payload := map[string]any{
			"meta": map[string]any{
				"tag":    "orig",
				"nested": map[string]any{"count": 1},
			},
			"items": []any{
				map[string]any{"id": 3, "name": "c"},
				map[string]any{"id": 1, "name": "a"},
				map[string]any{"id": 2, "name": "b"},
			},
			"nums":  []any{30, 10, 20},
			"extra": "keep",
		}
		raw, _ := json.Marshal(payload)
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}},
		}, nil
	})

	// 1. Prime cache (cold RPC).
	coldRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.github.list_issues({ mode: "rich" });`,
	})
	if err != nil {
		t.Fatalf("cold execute failed: %v", err)
	}
	if coldRes.UpstreamRPCs != 1 || coldRes.CacheHits != 0 {
		t.Fatalf("expected 1 cold RPC, got rpcs=%d hits=%d", coldRes.UpstreamRPCs, coldRes.CacheHits)
	}
	// Mutate the exported Go result directly — MUST NOT corrupt shared cache!
	coldMap := coldRes.Result.(map[string]any)
	coldMap["extra"] = "go-mutated"
	coldMap["meta"].(map[string]any)["tag"] = "go-mutated-meta"

	// 2. Warm cache hit aggressively mutating arrays, nested objects, keys, and verifying JS array/object fidelity.
	mutRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const obj = mcp.github.list_issues({ mode: "rich" });
			const isArrItems = Array.isArray(obj.items);
			const isArrNums = Array.isArray(obj.nums);
			const sameMetaRef = (obj.meta === obj.meta);
			const sameItemRef = (obj.items[0] === obj.items[0]);

			// Mutate nested object, add/delete properties, sort/push/splice/shrink/grow arrays.
			obj.meta.nested.count = 42;
			obj.meta.added = "new";
			delete obj.extra;
			obj.topAdded = true;

			obj.items.sort((a, b) => a.id - b.id);
			obj.items[0].name = "MUTATED";
			obj.items.push({ id: 99, name: "injected" });

			const spliced = obj.nums.splice(1, 1, 999);
			const popped = obj.nums.pop();
			obj.nums.length = 4; // indices 2 & 3 must be undefined, not resurrected 20!

			const mappedIds = obj.items.map(x => x.id);
			const filtered = obj.items.filter(x => x.id >= 2).length;
			const reducedSum = obj.items.reduce((acc, x) => acc + x.id, 0);
			const [firstItem] = obj.items;
			const keys = Object.keys(obj).sort();
			const serialized = JSON.stringify(obj);

			return {
				isArrItems,
				isArrNums,
				sameMetaRef,
				sameItemRef,
				nestedCount: obj.meta.nested.count,
				extraPresent: "extra" in obj,
				extraVal: obj.extra === undefined,
				spliced0: spliced[0],
				popped,
				numsLen: obj.nums.length,
				nums2Undef: obj.nums[2] === undefined,
				mappedIds,
				filtered,
				reducedSum,
				firstItemName: firstItem.name,
				keys,
				hasMutatedInJSON: serialized.indexOf("MUTATED") >= 0 && serialized.indexOf('"extra"') < 0,
				returnedObj: obj
			};
		`,
	})
	if err != nil {
		t.Fatalf("mutating warm execute failed: %v", err)
	}
	if mutRes.CacheHits != 1 || mutRes.UpstreamRPCs != 0 {
		t.Fatalf("expected cache hit on mutating call, got hits=%d rpcs=%d", mutRes.CacheHits, mutRes.UpstreamRPCs)
	}
	mm := mutRes.Result.(map[string]any)
	if mm["isArrItems"] != true || mm["isArrNums"] != true {
		t.Fatalf("expected Array.isArray=true on COW slices: %+v", mm)
	}
	if mm["sameMetaRef"] != true || mm["sameItemRef"] != true {
		t.Fatalf("expected stable JS object identity on repeated property reads: %+v", mm)
	}
	if fmt.Sprint(mm["nestedCount"]) != "42" || mm["extraPresent"] != false || mm["extraVal"] != true {
		t.Fatalf("unexpected local mutation visibility: %+v", mm)
	}
	if fmt.Sprint(mm["spliced0"]) != "10" || fmt.Sprint(mm["popped"]) != "20" || fmt.Sprint(mm["numsLen"]) != "4" || mm["nums2Undef"] != true {
		t.Fatalf("unexpected array splice/pop/length behavior: %+v", mm)
	}
	if mm["firstItemName"] != "MUTATED" || fmt.Sprint(mm["filtered"]) != "3" || fmt.Sprint(mm["reducedSum"]) != "105" {
		t.Fatalf("unexpected array HOF behavior: %+v", mm)
	}
	if mm["hasMutatedInJSON"] != true {
		t.Fatalf("expected JSON.stringify to reflect COW mutations: %+v", mm)
	}
	// Verify returned nested COW object was unwrapped into plain map[string]any.
	if _, ok := mm["returnedObj"].(map[string]any); !ok {
		t.Fatalf("expected returnedObj to unwrap to map[string]any, got %T", mm["returnedObj"])
	}

	// 3. Subsequent warm cache hit MUST see 100% pristine cached data!
	verifyRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const obj = mcp.github.list_issues({ mode: "rich" });
			return {
				tag: obj.meta.tag,
				count: obj.meta.nested.count,
				addedUndef: obj.meta.added === undefined,
				extra: obj.extra,
				topAddedUndef: obj.topAdded === undefined,
				itemsLen: obj.items.length,
				itemIds: obj.items.map(x => x.id),
				itemNames: obj.items.map(x => x.name),
				nums: obj.nums
			};
		`,
	})
	if err != nil {
		t.Fatalf("verify pristine execute failed: %v", err)
	}
	if verifyRes.CacheHits != 1 || verifyRes.UpstreamRPCs != 0 {
		t.Fatalf("expected cache hit on verify call, got hits=%d rpcs=%d", verifyRes.CacheHits, verifyRes.UpstreamRPCs)
	}
	vm := verifyRes.Result.(map[string]any)
	if vm["tag"] != "orig" || fmt.Sprint(vm["count"]) != "1" || vm["addedUndef"] != true || vm["extra"] != "keep" || vm["topAddedUndef"] != true {
		t.Fatalf("cache corruption detected in object fields: %+v", vm)
	}
	if fmt.Sprint(vm["itemsLen"]) != "3" || fmt.Sprint(vm["itemIds"]) != "[3 1 2]" || fmt.Sprint(vm["itemNames"]) != "[c a b]" || fmt.Sprint(vm["nums"]) != "[30 10 20]" {
		t.Fatalf("cache corruption detected in array fields: %+v", vm)
	}

	// 4. Exercise sparse child-cache path (array length > 512) + concurrent mutators under -race.
	if _, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `const big = mcp.github.list_issues({ mode: "large" }); big[550].val = "poison"; return big[550].val;`,
	}); err != nil {
		t.Fatalf("large array mutate failed: %v", err)
	}

	errCh := make(chan error, 8)
	for g := 0; g < 8; g++ {
		go func(id int) {
			res, e := gw.Execute(ctx, sandbox.ExecuteRequest{
				Code: fmt.Sprintf(`
					const [rich, big] = mcp.parallel([
						{ call: "github.list_issues", args: { mode: "rich" } },
						{ call: "github.list_issues", args: { mode: "large" } }
					]);
					const origVal = big[550].val;
					const origExtra = rich.extra;
					big[550].val = "goroutine-%d";
					big.push({ idx: 999 });
					rich.items.reverse();
					rich.meta.nested.count = %d;
					return { origVal, origExtra, len: big.length };
				`, id, id+100),
			})
			if e != nil {
				errCh <- e
				return
			}
			out := res.Result.(map[string]any)
			if out["origVal"] != "orig-550" || out["origExtra"] != "keep" || fmt.Sprint(out["len"]) != "601" {
				errCh <- fmt.Errorf("goroutine %d observed cache bleed: %+v", id, out)
				return
			}
			errCh <- nil
		}(g)
	}
	for g := 0; g < 8; g++ {
		if e := <-errCh; e != nil {
			t.Fatal(e)
		}
	}
	if fetchCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 upstream fetches (rich + large), got %d", fetchCalls.Load())
	}
}

func TestExecuteVirginVMIsolationPrototypePollution(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// Attempt prototype and global pollution in call 1.
	res1, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			Object.prototype.pwn = "polluted";
			Array.prototype.evil = 1337;
			globalThis.leakedSecret = "should-not-persist";
			return { pwn: ({}).pwn, evil: ([]).evil, leaked: globalThis.leakedSecret };
		`,
	})
	if err != nil {
		t.Fatalf("pollution execute failed: %v", err)
	}
	m1 := res1.Result.(map[string]any)
	if m1["pwn"] != "polluted" || fmt.Sprint(m1["evil"]) != "1337" {
		t.Fatalf("expected local prototype mutation to be visible within call 1, got %+v", m1)
	}

	// Run 12 subsequent calls (exceeding reservoir cap) verifying ZERO cross-call bleed!
	for i := 0; i < 12; i++ {
		res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
			Code: `
				return {
					hasPwn: "pwn" in ({}),
					pwnUndef: ({}).pwn === undefined,
					evilUndef: ([]).evil === undefined,
					globalUndef: typeof leakedSecret === "undefined"
				};
			`,
		})
		if err != nil {
			t.Fatalf("isolation check %d failed: %v", i, err)
		}
		m := res.Result.(map[string]any)
		if m["hasPwn"] != false || m["pwnUndef"] != true || m["evilUndef"] != true || m["globalUndef"] != true {
			t.Fatalf("virgin VM isolation broken on call %d: %+v", i, m)
		}
	}
}

func TestExecuteSyncVsAsyncPendingPromiseAndProgramCacheLRU(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// 1. Sync script (no `await`) returning a fulfilled Promise still unwraps cleanly.
	res1, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return Promise.resolve(42);`,
	})
	if err != nil || fmt.Sprint(res1.Result) != "42" {
		t.Fatalf("expected sync Promise.resolve(42) -> 42, got res=%+v err=%v", res1, err)
	}

	// 2. Sync script (no `await`) returning a rejected Promise returns clean error.
	_, err = gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return Promise.reject(new Error("sync-rejected"));`,
	})
	if err == nil || !strings.Contains(err.Error(), "sync-rejected") {
		t.Fatalf("expected sync Promise.reject error, got %v", err)
	}

	// 3. Sync script (no `await`) returning an unresolved pending Promise MUST reject cleanly!
	_, err = gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return new Promise(() => {});`,
	})
	if err == nil || !strings.Contains(err.Error(), "unresolved pending promise") {
		t.Fatalf("expected unresolved pending promise error in sync wrapper, got %v", err)
	}

	// 4. Exercise bounded Clock-LRU program cache beyond cap (256) with bare expressions & statements.
	for i := 0; i < 270; i++ {
		res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
			Code: fmt.Sprintf(`%d + 1`, i),
		})
		if err != nil || fmt.Sprint(res.Result) != fmt.Sprint(i+1) {
			t.Fatalf("program cache iter %d failed: res=%+v err=%v", i, res, err)
		}
	}
}

func TestReloadManifestReadOnlyUnlatchAndDotPrefixOverrides(t *testing.T) {
	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m.Gateway.TelemetryPath = ":memory:"
	m.Policy.ReadOnly = true
	// Test server.tool dot-prefix normalization in MutatingTools!
	m.UpstreamServers["github"].MutatingTools = []string{"github.list_issues"}

	gw, err := sandbox.NewGateway(context.Background(), m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	if !gw.GlobalReadOnly() {
		t.Fatalf("expected GlobalReadOnly=true from manifest policy.read_only")
	}
	// github.list_issues overridden as mutating via dot prefix MUST be blocked in read-only mode.
	_, err = gw.Execute(context.Background(), sandbox.ExecuteRequest{
		Code: `return mcp.github.list_issues({});`,
	})
	if !errors.Is(err, policy.ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode for dot-prefix MutatingTools override, got %v", err)
	}

	// Reload manifest with policy.read_only=false -> MUST unlatch since CLI flag wasn't set!
	m2 := manifest.DefaultManifest()
	m2.Gateway.BlobsDir = filepath.Join(tmp, "blobs")
	m2.Gateway.TelemetryPath = ":memory:"
	m2.Policy.ReadOnly = false
	if err := gw.ReloadManifest(context.Background(), m2); err != nil {
		t.Fatalf("ReloadManifest: %v", err)
	}
	if gw.GlobalReadOnly() {
		t.Fatalf("expected GlobalReadOnly=false after reloading policy.read_only=false without CLI override")
	}
	if _, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
		Code: `return mcp.slack.post_message({ channel: "#ops", text: "after reload" });`,
	}); err != nil {
		t.Fatalf("expected mutation to succeed after unlatching policy.read_only, got %v", err)
	}

	// With explicit CLI WithGlobalReadOnly(true), reloading policy.read_only=false MUST stay read-only!
	cliRO := newTestGateway(t, sandbox.WithGlobalReadOnly(true))
	if err := cliRO.ReloadManifest(context.Background(), m2); err != nil {
		t.Fatalf("cliRO ReloadManifest: %v", err)
	}
	if !cliRO.GlobalReadOnly() {
		t.Fatalf("expected CLI WithGlobalReadOnly(true) to remain enforced across ReloadManifest")
	}
}

func TestExecuteResultMarshalJSONSplicesRawBytes(t *testing.T) {
	gw := newTestGateway(t)
	res, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
		Code: `
			console.log("hello", { n: 1 });
			return { msg: "ok", nums: [1, 2, 3], nested: { flag: true } };
		`,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Both pointer and value marshaling must produce valid identical JSON.
	rawPtr, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal(*ExecuteResult) failed: %v", err)
	}
	rawVal, err := json.Marshal(*res)
	if err != nil {
		t.Fatalf("json.Marshal(ExecuteResult) failed: %v", err)
	}
	if string(rawPtr) != string(rawVal) {
		t.Fatalf("pointer vs value MarshalJSON mismatch:\nptr=%s\nval=%s", rawPtr, rawVal)
	}

	var decoded sandbox.ExecuteResult
	if err := json.Unmarshal(rawPtr, &decoded); err != nil {
		t.Fatalf("unmarshal ExecuteResult failed: %v\nraw=%s", err, rawPtr)
	}
	if len(decoded.Logs) != 1 || decoded.Logs[0] != `hello {"n":1}` {
		t.Fatalf("unexpected decoded logs: %v", decoded.Logs)
	}
	rm, ok := decoded.Result.(map[string]any)
	if !ok || rm["msg"] != "ok" {
		t.Fatalf("unexpected decoded result: %#v", decoded.Result)
	}

	// Manually constructed ExecuteResult (without rawResultJSON) must also marshal cleanly.
	manual := sandbox.ExecuteResult{
		Result:             map[string]any{"manual": true},
		DryRun:             true,
		DryRunCalls:        []sandbox.DryRunCall{{Server: "linear", Tool: "update", Args: map[string]any{"id": 1}}},
		UpstreamRPCs:       2,
		CacheHits:          3,
		BlobOffloads:       1,
		InvalidatedServers: []string{"linear"},
		WallMS:             1.25,
	}
	rawManual, err := json.Marshal(manual)
	if err != nil {
		t.Fatalf("marshal manual ExecuteResult failed: %v", err)
	}
	var decodedManual sandbox.ExecuteResult
	if err := json.Unmarshal(rawManual, &decodedManual); err != nil {
		t.Fatalf("unmarshal manual ExecuteResult failed: %v\nraw=%s", err, rawManual)
	}
	if !decodedManual.DryRun || decodedManual.UpstreamRPCs != 2 || decodedManual.CacheHits != 3 || decodedManual.BlobOffloads != 1 || len(decodedManual.InvalidatedServers) != 1 {
		t.Fatalf("manual ExecuteResult round-trip mismatch: %+v", decodedManual)
	}
}

func TestResourceVersionReadResourceAndConsoleLogCap(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	v1 := gw.ResourceVersion()
	if v1 == 0 {
		t.Fatalf("expected non-zero ResourceVersion after mock bootstrap")
	}

	// ReadResource via O(1) index lookup.
	data, mt, err := gw.ReadResource(ctx, "skill://sre-playbooks/auth-service/SKILL.md")
	if err != nil || len(data) == 0 || mt == "" {
		t.Fatalf("ReadResource failed: len=%d mt=%q err=%v", len(data), mt, err)
	}

	gw.Index().UpsertServerResources("sre_kb", []*mcp.Resource{
		{URI: "skill://sre-playbooks/auth-service/SKILL.md", Name: "auth-service", MIMEType: "text/markdown"},
		{URI: "skill://sre-playbooks/new-runbook/SKILL.md", Name: "new-runbook", MIMEType: "text/markdown"},
	})
	v2 := gw.ResourceVersion()
	if v2 <= v1 {
		t.Fatalf("expected ResourceVersion to advance after UpsertServerResources: v1=%d v2=%d", v1, v2)
	}

	// Console log cap skips excess lines cleanly.
	logRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			for (let i = 0; i < 400; i++) {
				console.log("line", i);
			}
			return "ok";
		`,
	})
	if err != nil {
		t.Fatalf("console burst failed: %v", err)
	}
	if len(logRes.Logs) != 200 || logRes.Logs[0] != "line 0" || logRes.Logs[199] != "line 199" {
		t.Fatalf("unexpected capped logs: len=%d first=%q last=%q", len(logRes.Logs), logRes.Logs[0], logRes.Logs[len(logRes.Logs)-1])
	}
}

func TestRound2ZeroIIFEStrictModeAndASI(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// 1. Single return with inner arrow-function return compiles zero-IIFE cleanly.
	res, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return [1, 2, 3].map(x => { return x * 2; });`,
	})
	if err != nil || fmt.Sprint(res.Result) != "[2 4 6]" {
		t.Fatalf("expected [2 4 6], got res=%+v err=%v", res, err)
	}

	// 2. Strict mode MUST remain enforced in zero-IIFE bare expression and single-return forms.
	for _, code := range []string{`undeclaredVar = 1`, `return undeclaredVar = 1;`} {
		if _, err := gw.Execute(ctx, sandbox.ExecuteRequest{Code: code}); err == nil {
			t.Fatalf("expected strict-mode ReferenceError for %q, got nil", code)
		}
	}

	// 3. Automatic Semicolon Insertion (ASI) after `return\n` and `return // comment\n` must return undefined (nil).
	for _, code := range []string{"return\n42;", "return // comment\n42;"} {
		asiRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{Code: code})
		if err != nil {
			t.Fatalf("ASI script %q failed: %v", code, err)
		}
		if asiRes.Result != nil {
			t.Fatalf("expected ASI script %q to return nil (undefined), got %#v", code, asiRes.Result)
		}
	}

	// 4. Hoisted function after return still works via IIFE fallback.
	hoistRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return helper(); function helper() { return 7; }`,
	})
	if err != nil || fmt.Sprint(hoistRes.Result) != "7" {
		t.Fatalf("expected hoisted helper() -> 7, got res=%+v err=%v", hoistRes, err)
	}

	// 5. `this` in strict mode IIFE remains undefined.
	thisRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return this === undefined;`,
	})
	if err != nil || thisRes.Result != true {
		t.Fatalf("expected `this === undefined` -> true, got res=%+v err=%v", thisRes, err)
	}

	// 6. Dynamic global access via globalThis["mcp"] binds all globals cleanly.
	dynRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return globalThis["mcp"].github.list_issues({}).length;`,
	})
	if err != nil || fmt.Sprint(dynRes.Result) != "2" {
		t.Fatalf("expected globalThis[\"mcp\"] access -> 2, got res=%+v err=%v", dynRes, err)
	}
}

func TestRound2ParallelPeekSharedMixedAndPolicy(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	// Prime ONLY github (leave linear cold).
	if _, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.github.list_issues({ repo: "core-platform" }).length;`,
	}); err != nil {
		t.Fatalf("prime github failed: %v", err)
	}

	// Mixed parallel: 1 warm cache hit (PeekShared) + 1 cold miss (single miss inline).
	mixedRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const [g, l] = mcp.parallel([
				{ call: "github.list_issues", args: { repo: "core-platform" } },
				{ call: "linear.list_tasks", args: { team: "platform" } }
			]);
			return { g: g.length, l: l.length };
		`,
	})
	if err != nil {
		t.Fatalf("mixed parallel failed: %v", err)
	}
	if mixedRes.CacheHits != 1 || mixedRes.UpstreamRPCs != 1 {
		t.Fatalf("expected 1 cache hit + 1 RPC on mixed parallel, got hits=%d rpcs=%d", mixedRes.CacheHits, mixedRes.UpstreamRPCs)
	}

	// All-warm parallel: 2 hits via PeekShared, 0 RPCs!
	warmRes, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `
			const [g, l] = mcp.parallel([
				{ call: "github.list_issues", args: { repo: "core-platform" } },
				{ call: "linear.list_tasks", args: { team: "platform" } }
			]);
			return { g: g.length, l: l.length };
		`,
	})
	if err != nil {
		t.Fatalf("all-warm parallel failed: %v", err)
	}
	if warmRes.CacheHits != 2 || warmRes.UpstreamRPCs != 0 {
		t.Fatalf("expected 2 cache hits + 0 RPCs on warm parallel, got hits=%d rpcs=%d", warmRes.CacheHits, warmRes.UpstreamRPCs)
	}

	// Policy enforcement under ForceReadOnly still blocks mutation mixed with warm cache hit.
	_, err = gw.ExecuteWithReadOnly(ctx, sandbox.ExecuteRequest{
		Code: `
			return mcp.parallel([
				{ call: "github.list_issues", args: { repo: "core-platform" } },
				{ call: "slack.post_message", args: { channel: "#ops", text: "blocked" } }
			]);
		`,
	}, true)
	if !errors.Is(err, policy.ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode for mutation in mcp.parallel, got %v", err)
	}

	// Invalid args type in mcp.parallel yields clean error.
	if _, err := gw.Execute(ctx, sandbox.ExecuteRequest{
		Code: `return mcp.parallel([{ call: "github.list_issues", args: "not-an-object" }]);`,
	}); err == nil {
		t.Fatalf("expected TypeError for non-object args in mcp.parallel")
	}
}

func TestRound2ParentContextCancelAndPooledTimeoutIsolation(t *testing.T) {
	gw := newTestGateway(t)

	// 1. Parent context cancellation interrupts infinite loop promptly before 30s sandbox timeout.
	cctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := gw.Execute(cctx, sandbox.ExecuteRequest{
		Code: `while (true) {}`,
	})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("parent cancel took too long: %v", time.Since(start))
	}

	// 2. Repeated short timeouts must NOT poison pooledTimeout for subsequent fast executions.
	for i := 0; i < 4; i++ {
		_, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
			Code:      `while (true) {}`,
			TimeoutMS: 25,
		})
		if !errors.Is(err, sandbox.ErrExecutionTimeout) {
			t.Fatalf("timeout iter %d: expected ErrExecutionTimeout, got %v", i, err)
		}
	}
	for i := 0; i < 10; i++ {
		res, err := gw.Execute(context.Background(), sandbox.ExecuteRequest{
			Code: `return 1 + 2;`,
		})
		if err != nil || fmt.Sprint(res.Result) != "3" {
			t.Fatalf("post-timeout fast exec %d failed: res=%+v err=%v", i, res, err)
		}
	}
}

func TestRound2SlabAndSparseCOWSliceIsolation(t *testing.T) {
	gw := newTestGateway(t)
	ctx := context.Background()

	gw.Pool().Mock().RegisterToolHandler("github__list_issues", func(_ context.Context, args map[string]any) (*mcp.CallToolResult, error) {
		n := 600 // dense slab path (<= 2048)
		if args["size"] == "huge" {
			n = 2500 // sparse path (> 2048)
		}
		rows := make([]map[string]any, n)
		for i := range rows {
			rows[i] = map[string]any{"idx": i, "tag": fmt.Sprintf("t-%d", i)}
		}
		raw, _ := json.Marshal(rows)
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}},
		}, nil
	})

	for _, tc := range []struct {
		size    string
		probe   int
		wantTag string
	}{
		{size: "slab", probe: 500, wantTag: "t-500"},
		{size: "huge", probe: 2300, wantTag: "t-2300"},
	} {
		// Prime cache.
		if _, err := gw.Execute(ctx, sandbox.ExecuteRequest{
			Code: fmt.Sprintf(`return mcp.github.list_issues({ size: %q }).length;`, tc.size),
		}); err != nil {
			t.Fatalf("prime %s failed: %v", tc.size, err)
		}

		// Filter + mutate across slab/sparse slice.
		res1, err := gw.Execute(ctx, sandbox.ExecuteRequest{
			Code: fmt.Sprintf(`
				const rows = mcp.github.list_issues({ size: %q });
				const found = rows.filter(r => r.idx === %d);
				found[0].tag = "POISON";
				rows[0].tag = "POISON0";
				rows.reverse();
				return { mutated: found[0].tag, firstAfterRev: rows[0].idx };
			`, tc.size, tc.probe),
		})
		if err != nil {
			t.Fatalf("mutate %s failed: %v", tc.size, err)
		}
		if res1.Result.(map[string]any)["mutated"] != "POISON" {
			t.Fatalf("expected local mutation visibility for %s: %+v", tc.size, res1.Result)
		}

		// Verify cache remains 100% pristine!
		res2, err := gw.Execute(ctx, sandbox.ExecuteRequest{
			Code: fmt.Sprintf(`
				const rows = mcp.github.list_issues({ size: %q });
				return { tag0: rows[0].tag, probeTag: rows[%d].tag, idx0: rows[0].idx };
			`, tc.size, tc.probe),
		})
		if err != nil {
			t.Fatalf("verify %s failed: %v", tc.size, err)
		}
		m2 := res2.Result.(map[string]any)
		if m2["tag0"] != "t-0" || m2["probeTag"] != tc.wantTag || fmt.Sprint(m2["idx0"]) != "0" {
			t.Fatalf("cache corruption on %s slice: %+v", tc.size, m2)
		}
	}
}

func TestExecuteErrorsNameTheCall(t *testing.T) {
	boom := errors.New("HTTP 408 Request Timeout")
	setup := func(m *upstream.MockBackend) {
		m.SetToolError("github__list_issues", boom)
		m.SetToolError("linear__update_task_status", boom)
		m.SetResourceError("runbook://oncall", boom)
	}
	for _, tc := range []struct{ name, code, want string }{
		{"read", `return mcp.github.list_issues({});`, "github.list_issues"},
		{"write", `return mcp.linear.update_task_status({title: "x"});`, "linear.update_task_status"},
		{"await", `return await mcp.call("github", "list_issues", {});`, "github.list_issues"},
		{"parallel", `return mcp.parallel([{call: "linear.list_tasks"}, {call: "github.list_issues"}]);`, "github.list_issues"},
		{"resource", `return resources.read("sre_kb", "runbook://oncall");`, "resources.read(sre_kb)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := newTestGateway(t)
			setup(gw.Pool().Mock())
			_, err := gw.Execute(t.Context(), sandbox.ExecuteRequest{Code: tc.code})
			if want := tc.want + ": " + boom.Error(); err == nil || err.Error() != want {
				t.Fatalf("got %v, want %q", err, want)
			}
			if !errors.Is(err, boom) {
				t.Fatalf("%v does not wrap the upstream error", err)
			}
		})
	}
}

func TestExecuteTimeoutNamesUnfinishedCalls(t *testing.T) {
	const (
		issues = `github\.list_issues \(\d+\.\ds\)`
		tasks  = `linear\.list_tasks \(\d+\.\ds\)`
	)
	for _, tc := range []struct{ name, code, waiting string }{
		{"one call", `return mcp.github.list_issues({});`, " while waiting for " + issues},
		{"await", `return await mcp.call("github", "list_issues", {});`, " while waiting for " + issues},
		{
			"parallel",
			`return mcp.parallel([{call: "github.list_issues"}, {call: "linear.list_tasks"}, {call: "prometheus.list_alerts"}]);`,
			" while waiting for (" + issues + ", " + tasks + "|" + tasks + ", " + issues + ")",
		},
		{"only the running call", `mcp.prometheus.list_alerts({}); return mcp.github.list_issues({});`, " while waiting for " + issues},
		{"failed call", `try { mcp.linear.update_task_status({}); } catch {} while (true) {}`, ""},
		{"no call", `while (true) {}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := newTestGateway(t)
			m := gw.Pool().Mock()
			m.SetToolDelay("github__list_issues", time.Minute)
			m.SetToolDelay("linear__list_tasks", time.Minute)
			m.SetToolError("linear__update_task_status", errors.New("boom"))
			_, err := gw.Execute(t.Context(), sandbox.ExecuteRequest{Code: tc.code, TimeoutMS: 150})
			if !errors.Is(err, sandbox.ErrExecutionTimeout) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("got %v, want a timeout", err)
			}
			want := `^sandbox: execution timeout after 150ms` + tc.waiting + `: context deadline exceeded$`
			if !regexp.MustCompile(want).MatchString(err.Error()) {
				t.Fatalf("got %q, want %s", err, want)
			}
		})
	}
}

func TestExecuteCancellationNamesUnfinishedCall(t *testing.T) {
	gw := newTestGateway(t)
	gw.Pool().Mock().SetToolDelay("github__list_issues", time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	_, err := gw.Execute(ctx, sandbox.ExecuteRequest{Code: `return mcp.github.list_issues({});`})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "cancelled while waiting for github.list_issues (") {
		t.Fatalf("got %v", err)
	}
}

func TestParallelSettledKeepsPartialResults(t *testing.T) {
	const failed = "linear.list_tasks: HTTP 408 Request Timeout"
	setup := func(t *testing.T) *sandbox.Gateway {
		gw := newTestGateway(t)
		gw.Pool().Mock().SetToolError("linear__list_tasks", errors.New("HTTP 408 Request Timeout"))
		return gw
	}
	run := func(t *testing.T, gw *sandbox.Gateway, req sandbox.ExecuteRequest) *sandbox.ExecuteResult {
		t.Helper()
		res, err := gw.Execute(t.Context(), req)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		return res
	}
	// summary returns "ok" or the error of each item, separated by "|".
	const summary = `.map(r => r.ok ? (r.value !== undefined && !("error" in r) ? "ok" : "bad") : r.error).join("|")`

	for _, tc := range []struct{ name, code, want string }{
		{"some fail", `mcp.parallel([{call: "github.list_issues"}, {call: "linear.list_tasks"}, {call: "prometheus.list_alerts"}], {settled: true})` + summary, "ok|" + failed + "|ok"},
		{"only call fails", `mcp.parallel([{call: "linear.list_tasks"}], {settled: true})` + summary, failed},
		{"unknown server", `mcp.parallel([{call: "nope.get"}, {call: "github.list_issues"}], {settled: true})` + summary, `upstream: unknown server: "nope"|ok`},
		{"with a limit", `mcp.parallel([{call: "linear.list_tasks"}, {call: "github.list_issues"}, {call: "prometheus.list_alerts"}], {settled: true, concurrency: 1})` + summary, failed + "|ok|ok"},
		{"empty", `mcp.parallel([], {settled: true}).length`, "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if res := run(t, setup(t), sandbox.ExecuteRequest{Code: tc.code}); fmt.Sprint(res.Result) != tc.want {
				t.Fatalf("got %v, want %s", res.Result, tc.want)
			}
		})
	}

	t.Run("default still throws", func(t *testing.T) {
		for _, opts := range []string{"", ", {}", ", {settled: false}"} {
			_, err := setup(t).Execute(t.Context(), sandbox.ExecuteRequest{
				Code: `mcp.parallel([{call: "github.list_issues"}, {call: "linear.list_tasks"}]` + opts + `)`,
			})
			if err == nil || err.Error() != failed {
				t.Fatalf("options %q: got %v, want %s", opts, err, failed)
			}
		}
	})

	t.Run("read-only mode still blocks writes", func(t *testing.T) {
		gw := setup(t)
		res := run(t, gw, sandbox.ExecuteRequest{
			Code:          `mcp.parallel([{call: "linear.update_task_status"}, {call: "github.list_issues"}], {settled: true})` + summary,
			ForceReadOnly: true,
		})
		got := fmt.Sprint(res.Result)
		if !strings.HasPrefix(got, "policy: mutations blocked") || !strings.HasSuffix(got, "|ok") {
			t.Fatalf("got %s", got)
		}
		if res.UpstreamRPCs != 1 || strings.Contains(strings.Join(gw.Pool().RPCHistory(), " "), "update_task_status") {
			t.Fatalf("blocked write reached the upstream: %v", gw.Pool().RPCHistory())
		}
	})

	t.Run("cache hits", func(t *testing.T) {
		gw := setup(t)
		run(t, gw, sandbox.ExecuteRequest{Code: `mcp.github.list_issues({})`})
		res := run(t, gw, sandbox.ExecuteRequest{Code: `
			const [a, b] = mcp.parallel([{call: "github.list_issues"}, {call: "nope.get"}], {settled: true});
			a.value[0].id = "changed";
			return a.ok && !b.ok && a.value[0].id;`})
		if fmt.Sprint(res.Result) != "changed" || res.CacheHits != 1 || res.UpstreamRPCs != 0 {
			t.Fatalf("got %+v", res)
		}
		res = run(t, gw, sandbox.ExecuteRequest{Code: `mcp.github.list_issues({})[0].id`})
		if fmt.Sprint(res.Result) == "changed" {
			t.Fatal("a program changed the cached value")
		}
	})

	t.Run("timeout still fails the program", func(t *testing.T) {
		gw := setup(t)
		gw.Pool().Mock().SetToolDelay("github__list_issues", time.Minute)
		// The deadline counts compilation but the timer does not, so slow compilation leaves time to return after it.
		slowToCompile := strings.Repeat("0;", 100_000)
		_, err := gw.Execute(t.Context(), sandbox.ExecuteRequest{
			Code:      slowToCompile + `return mcp.parallel([{call: "github.list_issues"}, {call: "prometheus.list_alerts"}], {settled: true});`,
			TimeoutMS: 1000,
		})
		if !errors.Is(err, sandbox.ErrExecutionTimeout) || !strings.Contains(err.Error(), "while waiting for github.list_issues (") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("malformed spec still throws", func(t *testing.T) {
		if _, err := setup(t).Execute(t.Context(), sandbox.ExecuteRequest{Code: `mcp.parallel([{call: "github"}], {settled: true})`}); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestExecuteLimitsEachCall(t *testing.T) {
	const (
		callLimit = 150 * time.Millisecond
		noAnswer  = " no answer within 150ms (default_rpc_timeout); set timeout_ms above 5000 to wait longer"
	)
	// The hung server connects but never answers tools/list or resources/read.
	setup := func(t *testing.T) *sandbox.Gateway {
		t.Helper()
		srv := mcp.NewServer(&mcp.Implementation{Name: "hung", Version: "1"}, nil)
		srv.AddResource(&mcp.Resource{URI: "x://y", Name: "y"}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{}, nil
		})
		srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == "tools/list" || method == "resources/read" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return next(ctx, method, req)
			}
		})
		m := manifest.DefaultManifest()
		m.Gateway.BlobsDir = t.TempDir()
		m.Gateway.TelemetryPath = ":memory:"
		m.Gateway.DefaultRPCTimeout = manifest.Duration(callLimit)
		m.Gateway.SandboxTimeout = manifest.Duration(5 * time.Second)
		m.UpstreamServers["hung"] = &manifest.UpstreamServer{Transport: "stdio", Mode: "live", Command: manifest.CommandList{"in-memory"}}
		gw, err := sandbox.NewGateway(t.Context(), m, sandbox.WithPoolOptions(upstream.WithTransportFactory(
			func(context.Context, string, manifest.UpstreamServer) (mcp.Transport, error) {
				ct, st := mcp.NewInMemoryTransports()
				_, err := srv.Connect(t.Context(), st, nil)
				return ct, err
			})))
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		t.Cleanup(func() { _ = gw.Close() })
		gw.Pool().Mock().SetToolDelay("github__list_issues", 600*time.Millisecond)
		gw.Pool().Mock().SetToolDelay("linear__update_task_status", 600*time.Millisecond)
		return gw
	}

	for _, tc := range []struct {
		name, code, want string
		readOnly         bool
	}{
		{"read", `mcp.github.list_issues({})`, "github.list_issues:" + noAnswer, false},
		{"write", `mcp.linear.update_task_status({})`, "linear.update_task_status:" + noAnswer, false},
		{"resource", `resources.read("hung", "x://y")`, "resources.read(hung):" + noAnswer, false},
		{"tool discovery", `mcp.hung.get({})`, "hung.get:" + noAnswer, false},
		{"tool discovery in read-only mode", `mcp.hung.get({})`, "hung.get:" + noAnswer, true},
		{"parallel", `mcp.parallel([{call: "prometheus.list_alerts"}, {call: "github.list_issues"}])`, "github.list_issues:" + noAnswer, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_, err := setup(t).Execute(t.Context(), sandbox.ExecuteRequest{Code: tc.code, ForceReadOnly: tc.readOnly})
			if err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
			if d := time.Since(start); d < callLimit || d > 3*time.Second {
				t.Fatalf("failed after %s, want about %s", d, callLimit)
			}
		})
	}

	t.Run("settled keeps the other results", func(t *testing.T) {
		res, err := setup(t).Execute(t.Context(), sandbox.ExecuteRequest{Code: `
			mcp.parallel([{call: "prometheus.list_alerts"}, {call: "github.list_issues"}, {call: "hung.a"}, {call: "hung.b"}], {settled: true})
				.map(r => r.ok ? "ok" : r.error).join("|")`, ForceReadOnly: true})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		want := "ok|github.list_issues:" + noAnswer + "|hung.a:" + noAnswer + "|hung.b:" + noAnswer
		if res.Result != want {
			t.Fatalf("got  %v\nwant %s", res.Result, want)
		}
	})

	t.Run("a longer timeout_ms removes the limit", func(t *testing.T) {
		if _, err := setup(t).Execute(t.Context(), sandbox.ExecuteRequest{Code: `mcp.github.list_issues({})`, TimeoutMS: 5001}); err != nil {
			t.Fatalf("Execute: %v", err)
		}
	})

	t.Run("a shorter timeout_ms still ends the program", func(t *testing.T) {
		_, err := setup(t).Execute(t.Context(), sandbox.ExecuteRequest{Code: `mcp.github.list_issues({})`, TimeoutMS: 50})
		if !errors.Is(err, sandbox.ErrExecutionTimeout) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("joining a longer fetch keeps the limit", func(t *testing.T) {
		gw := setup(t)
		done := make(chan error, 1)
		go func() {
			_, err := gw.Execute(t.Context(), sandbox.ExecuteRequest{Code: `mcp.github.list_issues({})`, TimeoutMS: 5001})
			done <- err
		}()
		for gw.Pool().RPCCount() == 0 {
			time.Sleep(time.Millisecond)
		}
		_, err := gw.Execute(t.Context(), sandbox.ExecuteRequest{Code: `mcp.github.list_issues({})`})
		if err == nil || err.Error() != "github.list_issues:"+noAnswer {
			t.Fatalf("got %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("the longer fetch failed: %v", err)
		}
		if n := gw.Pool().RPCCount(); n != 1 {
			t.Fatalf("got %d upstream calls, want 1", n)
		}
	})
}

func TestExecuteSurvivesAnotherProgramStopping(t *testing.T) {
	const delay = 400 * time.Millisecond
	setup := func(t *testing.T) *sandbox.Gateway {
		t.Helper()
		srv := mcp.NewServer(&mcp.Implementation{Name: "slow", Version: "1"}, nil)
		mcp.AddTool(srv, &mcp.Tool{Name: "get_x", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
			func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "x"}}}, nil, nil
			})
		srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == "tools/list" {
					time.Sleep(delay)
				}
				return next(ctx, method, req)
			}
		})
		m := manifest.DefaultManifest()
		m.Gateway.BlobsDir = t.TempDir()
		m.Gateway.TelemetryPath = ":memory:"
		m.UpstreamServers["slow"] = &manifest.UpstreamServer{Transport: "stdio", Mode: "live", Command: manifest.CommandList{"in-memory"}}
		gw, err := sandbox.NewGateway(t.Context(), m, sandbox.WithPoolOptions(upstream.WithTransportFactory(
			func(context.Context, string, manifest.UpstreamServer) (mcp.Transport, error) {
				ct, st := mcp.NewInMemoryTransports()
				_, err := srv.Connect(t.Context(), st, nil)
				return ct, err
			})))
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		t.Cleanup(func() { _ = gw.Close() })
		gw.Pool().Mock().SetToolDelay("github__list_issues", delay)
		return gw
	}

	for _, tc := range []struct {
		name, code string
		cancel     bool
	}{
		{"read, first runs out of time", `mcp.github.list_issues({}).length > 0`, false},
		{"read, first is cancelled", `mcp.github.list_issues({}).length > 0`, true},
		{"tool discovery, first runs out of time", `mcp.slow.get_x({}) === "x"`, false},
		{"tool discovery, first is cancelled", `mcp.slow.get_x({}) === "x"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := setup(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := sandbox.ExecuteRequest{Code: tc.code, ForceReadOnly: true}
			if tc.cancel {
				time.AfterFunc(delay/2, cancel)
			} else {
				first.TimeoutMS = int((delay / 2).Milliseconds())
			}
			firstErr := make(chan error, 1)
			go func() {
				_, err := gw.Execute(ctx, first)
				firstErr <- err
			}()
			for gw.Pool().RPCCount() == 0 {
				time.Sleep(time.Millisecond)
			}

			res, err := gw.Execute(t.Context(), sandbox.ExecuteRequest{Code: tc.code, ForceReadOnly: true})
			if err != nil || res.Result != true {
				t.Fatalf("got %+v, %v", res, err)
			}
			if err := <-firstErr; err == nil {
				t.Fatal("the first program succeeded, want it to stop early")
			}
		})
	}
}

func TestExecuteExplainsUnlistedTools(t *testing.T) {
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = t.TempDir()
	m.Gateway.TelemetryPath = ":memory:"
	m.UpstreamServers["down"] = &manifest.UpstreamServer{Transport: "stdio", Mode: "live", Command: manifest.CommandList{"in-memory"}}
	m.UpstreamServers["linear"].DenyTools = []string{"drop_everything"}
	m.UpstreamServers["linear"].ReadOnlyTools = append(m.UpstreamServers["linear"].ReadOnlyTools, "hidden_read")
	gw, err := sandbox.NewGateway(t.Context(), m, sandbox.WithPoolOptions(upstream.WithTransportFactory(
		func(context.Context, string, manifest.UpstreamServer) (mcp.Transport, error) {
			return nil, errors.New("connection refused")
		})))
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	handler := func(context.Context, map[string]any) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil
	}
	gw.Pool().Mock().RegisterToolHandler("github__hidden_write", handler)
	gw.Pool().Mock().RegisterToolHandler("linear__hidden_read", handler)

	const (
		unlisted = "github.list_issue: the server lists no such tool; closest names: list_issues"
		down     = "connection refused"
		blocked  = "policy: mutations blocked in read-only mode"
	)
	for _, tc := range []struct {
		name, code       string
		readOnly, dryRun bool
		wantErr          string // part of the error, or empty for success
	}{
		{"wrong name, read-only", `mcp.github.list_issue({})`, true, false, unlisted},
		{"wrong name, dry run", `mcp.github.list_issue({})`, false, true, unlisted},
		{"wrong name, read-only dry run", `mcp.github.list_issue({})`, true, true, unlisted},
		{"wrong name in parallel", `mcp.parallel([{call: "github.list_issue"}, {call: "github.list_issues"}])`, true, false, unlisted},
		{"server down, read-only", `mcp.down.get_x({})`, true, false, down},
		{"server down, dry run", `mcp.down.get_x({})`, false, true, down},
		{"listed write, read-only", `mcp.linear.update_task_status({})`, true, false, blocked},
		{"listed write, dry run", `mcp.linear.update_task_status({})`, false, true, ""},
		{"denied and unlisted", `mcp.linear.drop_everything({})`, true, true, "policy: tool denied"},
		{"unlisted but declared read-only", `mcp.linear.hidden_read({})`, true, false, ""},
		{"unlisted with writes allowed", `mcp.github.hidden_write({})`, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := gw.Pool().RPCCount()
			_, err := gw.Execute(t.Context(), sandbox.ExecuteRequest{Code: tc.code, ForceReadOnly: tc.readOnly, DryRun: tc.dryRun})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("got %v, want success", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want %s", err, tc.wantErr)
			}
			if tc.wantErr != blocked && strings.Contains(err.Error(), blocked) {
				t.Fatalf("got a blocked write: %v", err)
			}
			for _, rpc := range gw.Pool().RPCHistory()[before:] {
				if strings.HasPrefix(rpc, "tools/call:") && !strings.HasSuffix(rpc, ":list_issues") {
					t.Fatalf("the call reached the server: %s", rpc)
				}
			}
		})
	}
}
