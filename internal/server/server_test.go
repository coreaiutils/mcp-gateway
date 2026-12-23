package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/coreaiutils/mcp-gateway/internal/server"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRunSelfTest5Steps(t *testing.T) {
	rep, err := server.RunSelfTest(context.Background(), nil)
	if err != nil {
		t.Fatalf("RunSelfTest failed: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("expected RunSelfTest Passed=true, got %+v", rep)
	}
	if rep.ServerVersion != server.ServerVersion || server.ServerVersion != "0.1.0" {
		t.Fatalf("ServerVersion = %q (const/var %q), want 0.1.0", rep.ServerVersion, server.ServerVersion)
	}
	if rep.ToolCount != 2 {
		t.Fatalf("expected strictly 2 tools, got %d (%v)", rep.ToolCount, rep.Tools)
	}
	if rep.ToolsListTokens < 150 || rep.ToolsListTokens > 550 {
		t.Fatalf("expected compact O(1) tools/list footprint (~300-450 tokens), got %d tokens (%d bytes)",
			rep.ToolsListTokens, rep.ToolsListBytes)
	}
	if len(rep.Steps) != 5 {
		t.Fatalf("expected 5 self-test steps, got %d", len(rep.Steps))
	}
	if !rep.CacheHitVerified || !rep.SiblingCachePreserved || !rep.BlobsPreserved {
		t.Fatalf("expected all cache/invalidation/blob assertions true: %+v", rep)
	}
	t.Logf("SelfTest passed in %.2fms: %d tools, %d bytes (~%d tokens)",
		rep.TotalDurationMS, rep.ToolCount, rep.ToolsListBytes, rep.ToolsListTokens)
}

func TestGatewayServerToolsListO1AndResources(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = tmp + "/blobs"
	m.Gateway.TelemetryPath = ":memory:"

	gw, err := sandbox.NewGateway(ctx, m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	blobRef, err := gw.Blobs().Put("application/json", []byte(`{"status":"verified"}`))
	if err != nil {
		t.Fatalf("Blobs.Put: %v", err)
	}

	gSrv := server.New(gw)
	mcpSrv, cleanup := gSrv.NewMCPServer(ctx)
	defer cleanup()

	ct, st := mcp.NewInMemoryTransports()
	srvErr := make(chan error, 1)
	go func() { srvErr <- mcpSrv.Run(ctx, st) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	sess, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() {
		_ = sess.Close()
		cancel()
		<-srvErr
	}()

	// Verify strictly 2 tools and no verbose outputSchema bloat.
	toolsRes, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(toolsRes.Tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(toolsRes.Tools))
	}
	for _, tool := range toolsRes.Tools {
		if tool.OutputSchema != nil {
			t.Fatalf("tool %q unexpectedly advertised OutputSchema (bloats O(1) schema)", tool.Name)
		}
	}

	// Verify resources/list and resources/read for both upstream mock resource and blob:// template.
	resList, err := sess.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	if len(resList.Resources) < 4 {
		t.Fatalf("expected >= 4 mock resources, got %d", len(resList.Resources))
	}

	readRunbook, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "skill://sre-playbooks/auth-service/SKILL.md",
	})
	if err != nil || len(readRunbook.Contents) == 0 || !strings.Contains(readRunbook.Contents[0].Text, "auth-service") {
		t.Fatalf("ReadResource runbook failed: err=%v res=%+v", err, readRunbook)
	}

	readBlob, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "blob://" + blobRef.Path,
	})
	if err != nil || len(readBlob.Contents) == 0 {
		t.Fatalf("ReadResource blob:// failed: err=%v res=%+v", err, readBlob)
	}
	var blobObj map[string]any
	if err := json.Unmarshal([]byte(readBlob.Contents[0].Text), &blobObj); err != nil || blobObj["status"] != "verified" {
		t.Fatalf("unexpected blob resource payload: %q", readBlob.Contents[0].Text)
	}
}

func TestMCPServerForceReadOnlyAndErrorRedaction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = tmp + "/blobs"
	m.Gateway.TelemetryPath = ":memory:"

	gw, err := sandbox.NewGateway(ctx, m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	gSrv := server.New(gw)
	roSrv, cleanup := gSrv.NewMCPServerWithOptions(ctx, server.ServerOptions{ForceReadOnly: true})
	defer cleanup()

	ct, st := mcp.NewInMemoryTransports()
	srvErr := make(chan error, 1)
	go func() { srvErr <- roSrv.Run(ctx, st) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "ro-client", Version: "1.0.0"}, nil)
	sess, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() {
		_ = sess.Close()
		cancel()
		<-srvErr
	}()

	// Mutation must be rejected on ForceReadOnly session even though Gateway is RW.
	mutRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      server.ToolExecute,
		Arguments: map[string]any{"code": `return mcp.slack.post_message({ channel: "#ops", text: "blocked" });`},
	})
	if err == nil && (mutRes == nil || !mutRes.IsError) {
		t.Fatalf("expected read-only rejection for mutation, got res=%+v err=%v", mutRes, err)
	}

	// Refresh must preserve ForceReadOnly on existing managed servers.
	gSrv.Refresh(ctx)
	mutRes2, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      server.ToolExecute,
		Arguments: map[string]any{"code": `return mcp.slack.post_message({ channel: "#ops", text: "still blocked" });`},
	})
	if err == nil && (mutRes2 == nil || !mutRes2.IsError) {
		t.Fatalf("expected read-only rejection to persist after Refresh, got res=%+v err=%v", mutRes2, err)
	}

	// Secret in execute error must be redacted before reaching MCP client.
	const secret = "ghp_0123456789abcdef0123456789abcdef"
	secRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      server.ToolExecute,
		Arguments: map[string]any{"code": `throw new Error("boom ` + secret + `");`},
	})
	errText := ""
	if err != nil {
		errText = err.Error()
	} else if secRes != nil {
		for _, c := range secRes.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				errText += tc.Text
			}
		}
	}
	if strings.Contains(errText, secret) || !strings.Contains(errText, "[REDACTED]") {
		t.Fatalf("expected redacted MCP tool error, got: %q", errText)
	}

	// Secret in missing resource URI must be redacted in ResourceNotFoundError.
	_, resErr := sess.ReadResource(ctx, &mcp.ReadResourceParams{
		URI: "resource://missing/" + secret,
	})
	if resErr == nil {
		t.Fatalf("expected ReadResource error for missing URI")
	}
	if strings.Contains(resErr.Error(), secret) {
		t.Fatalf("expected missing resource error to redact secret, got: %v", resErr)
	}
}

func TestSingleMarshalPopulatesTextAndStructuredAndSyncResourcesVersioned(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = tmp + "/blobs"
	m.Gateway.TelemetryPath = ":memory:"

	gw, err := sandbox.NewGateway(ctx, m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	gSrv := server.New(gw)
	mcpSrv, cleanup := gSrv.NewMCPServer(ctx)
	defer cleanup()

	ct, st := mcp.NewInMemoryTransports()
	srvErr := make(chan error, 1)
	go func() { srvErr <- mcpSrv.Run(ctx, st) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "verify-client", Version: "1.0.0"}, nil)
	sess, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() {
		_ = sess.Close()
		cancel()
		<-srvErr
	}()

	// 1. Verify tools/list returns identical 2-tool surface across cached calls & Refresh.
	list1, err := sess.ListTools(ctx, nil)
	if err != nil || len(list1.Tools) != 2 {
		t.Fatalf("ListTools #1: err=%v len=%d", err, len(list1.Tools))
	}
	list2, err := sess.ListTools(ctx, nil)
	if err != nil || len(list2.Tools) != 2 {
		t.Fatalf("ListTools #2: err=%v len=%d", err, len(list2.Tools))
	}
	raw1, _ := json.Marshal(list1.Tools)
	raw2, _ := json.Marshal(list2.Tools)
	if string(raw1) != string(raw2) {
		t.Fatalf("cached tools/list diverged:\n1=%s\n2=%s", raw1, raw2)
	}

	// 2. Verify search_tools single-marshal populates BOTH TextContent and StructuredContent identically.
	searchRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      server.ToolSearchTools,
		Arguments: map[string]any{"query": "github issues", "limit": 5},
	})
	if err != nil || searchRes.IsError {
		t.Fatalf("search_tools failed: err=%v res=%+v", err, searchRes)
	}
	if searchRes.StructuredContent == nil || len(searchRes.Content) == 0 {
		t.Fatalf("expected both StructuredContent and TextContent on search_tools, got %+v", searchRes)
	}
	sText, ok := searchRes.Content[0].(*mcp.TextContent)
	if !ok || sText.Text == "" {
		t.Fatalf("expected non-empty TextContent on search_tools, got %#v", searchRes.Content[0])
	}
	var fromText, fromStructured sandbox.SearchToolsResult
	if err := json.Unmarshal([]byte(sText.Text), &fromText); err != nil {
		t.Fatalf("unmarshal search_tools TextContent: %v", err)
	}
	sStructRaw, _ := json.Marshal(searchRes.StructuredContent)
	if err := json.Unmarshal(sStructRaw, &fromStructured); err != nil {
		t.Fatalf("unmarshal search_tools StructuredContent: %v", err)
	}
	if len(fromText.Tools) == 0 || len(fromText.Tools) != len(fromStructured.Tools) {
		t.Fatalf("search_tools TextContent vs StructuredContent mismatch: text=%d struct=%d", len(fromText.Tools), len(fromStructured.Tools))
	}

	// 3. Verify execute single-marshal populates BOTH TextContent and StructuredContent identically.
	execRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      server.ToolExecute,
		Arguments: map[string]any{"code": `return mcp.github.list_issues({ repo: "core-platform" }).map(i => i.id);`},
	})
	if err != nil || execRes.IsError {
		t.Fatalf("execute failed: err=%v res=%+v", err, execRes)
	}
	if execRes.StructuredContent == nil || len(execRes.Content) == 0 {
		t.Fatalf("expected both StructuredContent and TextContent on execute, got %+v", execRes)
	}
	eText, ok := execRes.Content[0].(*mcp.TextContent)
	if !ok || eText.Text == "" {
		t.Fatalf("expected non-empty TextContent on execute, got %#v", execRes.Content[0])
	}
	var eFromText, eFromStructured sandbox.ExecuteResult
	if err := json.Unmarshal([]byte(eText.Text), &eFromText); err != nil {
		t.Fatalf("unmarshal execute TextContent: %v", err)
	}
	eStructRaw, _ := json.Marshal(execRes.StructuredContent)
	if err := json.Unmarshal(eStructRaw, &eFromStructured); err != nil {
		t.Fatalf("unmarshal execute StructuredContent: %v", err)
	}
	if eFromText.UpstreamRPCs != 1 || eFromText.UpstreamRPCs != eFromStructured.UpstreamRPCs {
		t.Fatalf("execute TextContent vs StructuredContent mismatch: text=%+v struct=%+v", eFromText, eFromStructured)
	}

	// 4. Verify O(1) resources/list steady state AND dynamic update when ResourceVersion increments.
	r1, err := sess.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources #1: %v", err)
	}
	r2, err := sess.ListResources(ctx, nil)
	if err != nil || len(r2.Resources) != len(r1.Resources) {
		t.Fatalf("ListResources #2 steady-state: err=%v len=%d vs %d", err, len(r2.Resources), len(r1.Resources))
	}

	gw.Index().UpsertServerResources("sre_kb", []*mcp.Resource{
		{
			URI:         "skill://sre-playbooks/dynamic/SKILL.md",
			Name:        "dynamic-runbook",
			Description: "Dynamically indexed runbook",
			MIMEType:    "text/markdown",
		},
	})

	r3, err := sess.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources #3 after version bump: %v", err)
	}
	foundDynamic := false
	for _, res := range r3.Resources {
		if res.URI == "skill://sre-playbooks/dynamic/SKILL.md" {
			foundDynamic = true
			break
		}
	}
	if !foundDynamic {
		t.Fatalf("expected dynamically added resource to appear after ResourceVersion bump, got %d resources", len(r3.Resources))
	}
}

// TestToolsListCacheScopeValidOnWire guards the wire contract of the cache-control
// fields the SDK adds to list results (SEP-2549). tools/list is served from a
// pre-marshaled O(1) cache built by cloneToolsListWithRawSchemas; results built
// there never pass through the SDK's cache normalization, so the gateway must
// carry the Cacheable decision over itself. Clients that validate the result
// against the schema (OpenCode, Claude Code) reject an empty cacheScope, since
// the field is an enum of "public" | "private" and defaults to "public".
func TestToolsListCacheScopeValidOnWire(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = tmp + "/blobs"
	m.Gateway.TelemetryPath = ":memory:"

	gw, err := sandbox.NewGateway(ctx, m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()

	gSrv := server.New(gw)
	mcpSrv, cleanup := gSrv.NewMCPServer(ctx)
	defer cleanup()

	// Raw JSON-RPC over pipes: the typed SDK client would accept an empty
	// cacheScope, so the assertion has to be made against the bytes on the wire.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer func() {
		_ = c2sW.Close()
		_ = s2cW.Close()
	}()

	srvErr := make(chan error, 1)
	go func() { srvErr <- mcpSrv.Run(ctx, &mcp.IOTransport{Reader: c2sR, Writer: s2cW}) }()

	// Unblock the decoder if the server never answers, so a regression fails
	// the test instead of hanging the suite.
	watchdog := time.AfterFunc(15*time.Second, func() {
		_ = c2sW.CloseWithError(errors.New("tools/list watchdog expired"))
		_ = s2cW.CloseWithError(errors.New("tools/list watchdog expired"))
	})
	defer watchdog.Stop()

	enc := json.NewEncoder(c2sW)
	dec := json.NewDecoder(bufio.NewReader(s2cR))

	send := func(v any) {
		if err := enc.Encode(v); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}
	receive := func() map[string]any {
		var msg map[string]any
		if err := dec.Decode(&msg); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return msg
	}

	send(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "wire-client", "version": "0"},
		},
	})
	if init := receive(); init["error"] != nil {
		t.Fatalf("initialize failed: %v", init["error"])
	}
	send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	// First call populates the cache, second call is served from it; both must
	// carry a schema-valid cacheScope.
	for id := 2; id <= 3; id++ {
		send(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/list"})
		resp := receive()

		result, ok := resp["result"].(map[string]any)
		if !ok {
			t.Fatalf("tools/list call %d: missing result: %v", id, resp)
		}
		tools, ok := result["tools"].([]any)
		if !ok || len(tools) != 2 {
			t.Fatalf("tools/list call %d: expected 2 O(1) tools, got %v", id, result["tools"])
		}

		scope, present := result["cacheScope"]
		if !present {
			t.Fatalf("tools/list call %d: result omits cacheScope: %v", id, result)
		}
		scopeStr, ok := scope.(string)
		if !ok || (scopeStr != "public" && scopeStr != "private") {
			t.Fatalf("tools/list call %d: cacheScope = %#v, want \"public\" or \"private\"", id, scope)
		}

		ttl, present := result["ttlMs"]
		if !present {
			t.Fatalf("tools/list call %d: result omits ttlMs: %v", id, result)
		}
		if _, ok := ttl.(float64); !ok {
			t.Fatalf("tools/list call %d: ttlMs = %#v, want a number", id, ttl)
		}
	}

	cancel()
	_ = c2sW.Close()
	if err := <-srvErr; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("server run: %v", err)
	}
}

// The SDK writes per-session annotations into the result it receives, so sessions
// must not share the cached tools/list value.
func TestToolsListCacheIsNotSharedBetweenSessions(t *testing.T) {
	ctx := t.Context()

	m := manifest.DefaultManifest()
	m.Gateway.BlobsDir = t.TempDir()
	m.Gateway.TelemetryPath = ":memory:"

	gw, err := sandbox.NewGateway(ctx, m)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer gw.Close()
	gSrv := server.New(gw)

	connect := func(protocolVersion string) *mcp.ClientSession {
		t.Helper()
		mcpSrv, cleanup := gSrv.NewMCPServer(ctx)
		t.Cleanup(cleanup)
		ct, st := mcp.NewInMemoryTransports()
		if _, err := mcpSrv.Connect(ctx, st, nil); err != nil {
			t.Fatalf("server connect: %v", err)
		}
		client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
		session, err := client.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: protocolVersion})
		if err != nil {
			t.Fatalf("client connect: %v", err)
		}
		t.Cleanup(func() { _ = session.Close() })
		if got := session.InitializeResult().ProtocolVersion; got != protocolVersion {
			t.Fatalf("negotiated protocol %q, want %q", got, protocolVersion)
		}
		return session
	}

	var wg sync.WaitGroup
	for range 4 {
		session := connect("2026-07-28")
		wg.Go(func() {
			for range 25 {
				res, err := session.ListTools(ctx, nil)
				if err != nil {
					t.Errorf("tools/list: %v", err)
					return
				}
				if _, ok := res.Meta[mcp.MetaKeyServerInfo]; !ok {
					t.Error("2026-07-28 result omits the server info annotation")
					return
				}
			}
		})
	}
	wg.Wait()

	res, err := connect("2025-06-18").ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if len(res.Meta) != 0 || res.ResultType != "" {
		t.Fatalf("2025-06-18 result carries annotations from another session: _meta=%v resultType=%q", res.Meta, res.ResultType)
	}
}
