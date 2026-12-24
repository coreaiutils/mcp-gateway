package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coreaiutils/mcp-gateway/internal/blobs"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/coreaiutils/mcp-gateway/internal/upstream"
	"github.com/dop251/goja"
	"github.com/dop251/goja/parser"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	segjson "github.com/segmentio/encoding/json"
	"golang.org/x/sync/errgroup"
)

const (
	defaultParallelConcurrency = 8
	maxParallelConcurrency     = 16
	maxCapturedLogLines        = 200
	maxSandboxCallStackSize    = 256
	maxProgCacheEntries        = 256
	maxCachedCodeBytes         = 64 * 1024
	vmReservoirCap             = 8
	cowDenseSliceThreshold     = 2048
	maxExportRecursionDepth    = 128
)

var (
	// ErrExecutionTimeout is returned when a sandboxed JavaScript program exceeds its timeout.
	ErrExecutionTimeout = errors.New("sandbox: execution timeout")
	// ErrEmptyCode is returned when Execute is invoked with empty JavaScript source.
	ErrEmptyCode = errors.New("sandbox: code must not be empty")
)

var jsReservedMetaKeys = map[string]bool{
	"then":        true,
	"toJSON":      true,
	"valueOf":     true,
	"toString":    true,
	"constructor": true,
	"__proto__":   true,
	"prototype":   true,
	"inspect":     true,
	"$$typeof":    true,
}

var stmtLeadingKeywords = []string{
	"const ", "let ", "var ", "function ", "function(", "class ",
	"if ", "if(", "for ", "for(", "while ", "while(", "do ", "do{",
	"switch ", "switch(", "try ", "try{", "throw ", "return ", "return;",
}

var smallIndexKeys = [16]string{
	"0", "1", "2", "3", "4", "5", "6", "7",
	"8", "9", "10", "11", "12", "13", "14", "15",
}

func indexKey(i int) string {
	if i >= 0 && i < len(smallIndexKeys) {
		return smallIndexKeys[i]
	}
	return strconv.Itoa(i)
}

// --- Pooled Execution Timeout Guard (0 allocs on normal non-timeout path) ---

type pooledTimeout struct {
	timer *time.Timer
	vm    atomic.Pointer[goja.Runtime]
	fired atomic.Bool
}

var timeoutPool = sync.Pool{
	New: func() any {
		pt := &pooledTimeout{}
		pt.timer = time.AfterFunc(24*time.Hour, func() {
			if vm := pt.vm.Load(); vm != nil {
				pt.fired.Store(true)
				vm.Interrupt(ErrExecutionTimeout)
			}
		})
		pt.timer.Stop()
		return pt
	},
}

func startPooledTimeout(vm *goja.Runtime, d time.Duration) *pooledTimeout {
	pt := timeoutPool.Get().(*pooledTimeout)
	pt.fired.Store(false)
	pt.vm.Store(vm)
	pt.timer.Reset(d)
	return pt
}

func (pt *pooledTimeout) stopAndRelease() (fired bool) {
	stopped := pt.timer.Stop()
	fired = pt.fired.Load()
	pt.vm.Store(nil)
	if stopped {
		timeoutPool.Put(pt)
	}
	return fired
}

// --- Bounded Clock-LRU Compiled Program Cache (lock-free steady-state hits under RLock) ---

type compiledProgram struct {
	prog          *goja.Program
	usesMCP       bool
	usesBlobs     bool
	usesResources bool
	usesConsole   bool
}

func (cp *compiledProgram) usesAnyGlobal() bool {
	return cp.usesMCP || cp.usesBlobs || cp.usesResources || cp.usesConsole
}

type progCacheEntry struct {
	code string
	cp   *compiledProgram
	used atomic.Uint32
}

type programCache struct {
	mu      sync.RWMutex
	entries map[string]*progCacheEntry
	ring    []*progCacheEntry
	hand    int
}

func (c *programCache) getOrCompile(code string) (*compiledProgram, error) {
	if len(code) <= maxCachedCodeBytes {
		c.mu.RLock()
		if c.entries != nil {
			if ent, ok := c.entries[code]; ok {
				c.mu.RUnlock()
				if ent.used.Load() == 0 {
					ent.used.Store(1)
				}
				return ent.cp, nil
			}
		}
		c.mu.RUnlock()
	}

	cp, err := compileSandboxProgram(code)
	if err != nil {
		return nil, err
	}
	if len(code) > maxCachedCodeBytes {
		return cp, nil
	}

	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*progCacheEntry, 32)
		c.ring = make([]*progCacheEntry, 0, maxProgCacheEntries)
	}
	if existing, ok := c.entries[code]; ok {
		c.mu.Unlock()
		if existing.used.Load() == 0 {
			existing.used.Store(1)
		}
		return existing.cp, nil
	}

	ent := &progCacheEntry{code: code, cp: cp}
	ent.used.Store(1)
	if len(c.ring) < maxProgCacheEntries {
		c.ring = append(c.ring, ent)
		c.entries[code] = ent
	} else {
		for {
			cand := c.ring[c.hand]
			if cand.used.Load() == 0 {
				delete(c.entries, cand.code)
				c.ring[c.hand] = ent
				c.entries[code] = ent
				c.hand = (c.hand + 1) % maxProgCacheEntries
				break
			}
			cand.used.Store(0)
			c.hand = (c.hand + 1) % maxProgCacheEntries
		}
	}
	c.mu.Unlock()
	return cp, nil
}

// --- Lazily-Activated Single-Use Bare Virgin VM Reservoir ---
// Starts empty (zero NewGateway startup latency / zero goroutines until first Execute).
// Pre-warms bare goja.New() runtimes with SetMaxCallStackSize(256) (~324 ns / 8 allocs).
// Only globals actually referenced by the compiled script are bound per execution;
// every VM is used for EXACTLY ONE Execute, detached, and discarded to GC for 100% isolation.

type vmReservoir struct {
	ch       chan *goja.Runtime
	stopCh   chan struct{}
	closed   atomic.Bool
	refillMu sync.Mutex
	refillOn bool
	wg       sync.WaitGroup
}

func newVMReservoir() *vmReservoir {
	return &vmReservoir{
		ch:     make(chan *goja.Runtime, vmReservoirCap),
		stopCh: make(chan struct{}),
	}
}

func newBareVirginVM() *goja.Runtime {
	vm := goja.New()
	vm.SetMaxCallStackSize(maxSandboxCallStackSize)
	return vm
}

func (r *vmReservoir) acquire() *goja.Runtime {
	select {
	case vm := <-r.ch:
		r.scheduleRefill()
		return vm
	default:
		r.scheduleRefill()
		return newBareVirginVM()
	}
}

func (r *vmReservoir) scheduleRefill() {
	if r.closed.Load() || len(r.ch) >= vmReservoirCap {
		return
	}
	r.refillMu.Lock()
	if r.closed.Load() || r.refillOn || len(r.ch) >= vmReservoirCap {
		r.refillMu.Unlock()
		return
	}
	r.refillOn = true
	r.wg.Add(1)
	r.refillMu.Unlock()

	go r.refillLoop()
}

func (r *vmReservoir) refillLoop() {
	defer r.wg.Done()
	for {
		if r.closed.Load() || len(r.ch) >= vmReservoirCap {
			r.refillMu.Lock()
			if r.closed.Load() || len(r.ch) >= vmReservoirCap {
				r.refillOn = false
				r.refillMu.Unlock()
				return
			}
			r.refillMu.Unlock()
		}

		vm := newBareVirginVM()

		select {
		case r.ch <- vm:
		case <-r.stopCh:
			r.refillMu.Lock()
			r.refillOn = false
			r.refillMu.Unlock()
			return
		default:
			r.refillMu.Lock()
			r.refillOn = false
			r.refillMu.Unlock()
			return
		}
	}
}

func (r *vmReservoir) close() {
	r.refillMu.Lock()
	if r.closed.Swap(true) {
		r.refillMu.Unlock()
		return
	}
	close(r.stopCh)
	r.refillMu.Unlock()

	r.wg.Wait()
	for {
		select {
		case <-r.ch:
		default:
			return
		}
	}
}

// ExecuteWithReadOnly runs Execute with an optional per-call read-only enforcement override.
func (g *Gateway) ExecuteWithReadOnly(ctx context.Context, req ExecuteRequest, forceReadOnly bool) (*ExecuteResult, error) {
	req.ForceReadOnly = req.ForceReadOnly || forceReadOnly
	return g.Execute(ctx, req)
}

// Execute runs a JavaScript program inside a fresh, single-use isolated goja runtime with hard timeout,
// selective lazy globals (mcp, blobs, resources, console), race-free mcp.parallel(), Copy-on-Write
// cache views, and automatic Context Firewall offloading.
func (g *Gateway) Execute(ctx context.Context, req ExecuteRequest) (*ExecuteResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()

	code := strings.TrimSpace(req.Code)
	if code == "" {
		g.recordTelemetry(ctx, "execute", elapsedMS(start), 0, 0, 0, ErrEmptyCode)
		return nil, ErrEmptyCode
	}

	if err := ctx.Err(); err != nil {
		timeout := g.effectiveSandboxTimeout(g.snap.Load(), req.TimeoutMS)
		outErr := g.redactError(formatRunError(ctx, false, err, timeout, ""))
		g.recordTelemetry(ctx, "execute", elapsedMS(start), 0, 0, 0, outErr)
		return nil, outErr
	}

	cp, compileErr := g.progCache.getOrCompile(code)
	if compileErr != nil {
		outErr := g.redactError(fmt.Errorf("sandbox: compile javascript: %w", compileErr))
		g.recordTelemetry(ctx, "execute", elapsedMS(start), 0, 0, 0, outErr)
		return nil, outErr
	}

	snap := g.snap.Load()
	timeout := g.effectiveSandboxTimeout(snap, req.TimeoutMS)
	vm := g.vmRes.acquire()

	pt := startPooledTimeout(vm, timeout)
	timeoutReleased := false
	defer func() {
		if !timeoutReleased {
			pt.stopAndRelease()
		}
	}()

	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				vm.Interrupt(ErrExecutionTimeout)
			} else {
				vm.Interrupt("execution cancelled")
			}
		})
		defer stopCancel()
	}

	var rt *execRuntime
	if cp.usesAnyGlobal() {
		rt = &execRuntime{
			gw:            g,
			vm:            vm,
			baseCtx:       ctx,
			deadline:      start.Add(timeout),
			callTimeout:   snap.callTimeout(timeout),
			pt:            pt,
			dryRun:        req.DryRun,
			forceReadOnly: req.ForceReadOnly,
		}
		if err := rt.bindSelectiveGlobals(cp); err != nil {
			outErr := g.redactError(fmt.Errorf("sandbox: install globals: %w", err))
			g.recordTelemetry(ctx, "execute", elapsedMS(start), 0, 0, 0, outErr)
			return nil, outErr
		}
		// Detach runtime after EXACTLY ONE Execute so the discarded VM holds zero references.
		defer rt.detachGlobals()
	}

	val, runErr := vm.RunProgram(cp.prog)

	timeoutReleased = true
	timedOut := pt.stopAndRelease()
	if stopCancel != nil {
		stopCancel()
	}

	var rpcs, hits, offloads int
	if rt != nil {
		rpcs = int(rt.upstreamRPCs.Load())
		hits = int(rt.cacheHits.Load())
		offloads = int(rt.blobOffloads.Load())
	}

	runError := func(err error) error {
		expired, waiting := timedOut, ""
		if rt != nil {
			// Calls hit the deadline slightly before the timer interrupts the VM.
			expired = expired || (errors.Is(err, context.DeadlineExceeded) && !time.Now().Before(rt.deadline))
			waiting = rt.unfinishedCalls()
		}
		return g.redactError(formatRunError(ctx, expired, err, timeout, waiting))
	}

	if runErr != nil {
		outErr := runError(runErr)
		g.recordTelemetry(ctx, "execute", elapsedMS(start), rpcs, hits, offloads, outErr)
		return nil, outErr
	}

	var exported any
	if val != nil && !goja.IsUndefined(val) && !goja.IsNull(val) {
		rawExport := val.Export()
		if promise, ok := rawExport.(*goja.Promise); ok && promise != nil {
			switch promise.State() {
			case goja.PromiseStateFulfilled:
				exported = exportJSValue(promise.Result())
			case goja.PromiseStateRejected:
				rejErr := runError(extractPromiseRejection(promise.Result()))
				g.recordTelemetry(ctx, "execute", elapsedMS(start), rpcs, hits, offloads, rejErr)
				return nil, rejErr
			case goja.PromiseStatePending:
				pendErr := runError(errors.New("sandbox: unresolved pending promise"))
				g.recordTelemetry(ctx, "execute", elapsedMS(start), rpcs, hits, offloads, pendErr)
				return nil, pendErr
			}
		} else {
			exported = unwrapCOW(rawExport, 0)
		}
	}

	rawJSON, err := segjson.Marshal(exported)
	if err != nil {
		wrapErr := g.redactError(fmt.Errorf("sandbox: marshal result to JSON: %w", err))
		g.recordTelemetry(ctx, "execute", elapsedMS(start), rpcs, hits, offloads, wrapErr)
		return nil, wrapErr
	}

	maxOutput := g.snap.Load().maxOutputBytes
	var (
		finalResult   any = exported
		rawResultJSON json.RawMessage
		offloaded     bool
	)

	if len(rawJSON) > maxOutput {
		ref, putErr := g.blobs.Put("application/json", rawJSON)
		if putErr != nil {
			wrapErr := g.redactError(fmt.Errorf("sandbox: offload oversized output (%d bytes): %w", len(rawJSON), putErr))
			g.recordTelemetry(ctx, "execute", elapsedMS(start), rpcs, hits, offloads, wrapErr)
			return nil, wrapErr
		}
		offloads++
		offloaded = true
		finalResult = map[string]any{
			"offloaded":  true,
			"blob_path":  ref.Path,
			"sha256":     ref.SHA256,
			"size_bytes": ref.SizeBytes,
			"preview":    truncateUTF8Bytes(rawJSON, defaultOffloadPreview),
			"hint":       "Output exceeded max_output_bytes; filter/aggregate inside execute() or inspect via blobs.read(blob_path)",
		}
	} else {
		rawResultJSON = json.RawMessage(rawJSON)
	}

	wallMS := elapsedMS(start)
	res := &ExecuteResult{
		Result:        finalResult,
		Offloaded:     offloaded,
		DryRun:        req.DryRun,
		UpstreamRPCs:  rpcs,
		CacheHits:     hits,
		BlobOffloads:  offloads,
		WallMS:        wallMS,
		rawResultJSON: rawResultJSON,
	}
	if rt != nil {
		res.Logs = rt.snapshotLogs()
		res.DryRunCalls = rt.snapshotDryRunCalls()
		res.InvalidatedServers = rt.snapshotInvalidatedServers()
	}

	g.recordTelemetry(ctx, "execute", wallMS, rpcs, hits, offloads, nil)
	return res, nil
}

func compileJS(src string, strict bool) (*goja.Program, error) {
	ast, err := goja.Parse("execute.js", src, parser.WithDisableSourceMaps)
	if err != nil {
		return nil, err
	}
	return goja.CompileAST(ast, strict)
}

func compileSandboxProgram(code string) (*compiledProgram, error) {
	hasAwait := containsIdent(code, "await")
	hasThisOrArgs := containsIdent(code, "this") || containsIdent(code, "arguments")

	usesAll := hasThisOrArgs ||
		containsIdent(code, "globalThis") ||
		containsIdent(code, "eval") ||
		containsIdent(code, "Function")

	wrapResult := func(prog *goja.Program) *compiledProgram {
		return &compiledProgram{
			prog:          prog,
			usesMCP:       usesAll || containsIdent(code, "mcp"),
			usesBlobs:     usesAll || containsIdent(code, "blobs"),
			usesResources: usesAll || containsIdent(code, "resources"),
			usesConsole:   usesAll || containsIdent(code, "console"),
		}
	}

	// Zero-IIFE fast path for synchronous pure expressions and single top-level `return <expr>;`
	// statements — eliminates IIFE closure creation (`newFunc.exec`) while enforcing strict mode.
	if !hasAwait && !hasThisOrArgs {
		if !containsIdent(code, "return") && !startsWithStatementKeyword(code) {
			directSrc := "(\n" + code + "\n)"
			if directProg, err := compileJS(directSrc, true); err == nil {
				return wrapResult(directProg), nil
			}
			// Fall back to synchronous statement IIFE (e.g. `console.log(1); console.log(2);`).
			stmtSrc := "(function(){\n\"use strict\";\n" + code + "\n})()"
			stmtProg, err := compileJS(stmtSrc, false)
			if err != nil {
				return nil, err
			}
			return wrapResult(stmtProg), nil
		}
		if inner, ok := stripSingleReturnExpr(code); ok {
			directSrc := "(\n" + inner + "\n)"
			if directProg, err := compileJS(directSrc, true); err == nil {
				return wrapResult(directProg), nil
			}
		}
	}

	fnHead := "(function(){\n\"use strict\";\n"
	if hasAwait {
		fnHead = "(async function(){\n\"use strict\";\n"
	}

	if !containsIdent(code, "return") && !startsWithStatementKeyword(code) {
		exprSrc := fnHead + "return (\n" + code + "\n);\n})()"
		if exprProg, exprErr := compileJS(exprSrc, false); exprErr == nil {
			return wrapResult(exprProg), nil
		}
		stmtSrc := fnHead + code + "\n})()"
		stmtProg, err := compileJS(stmtSrc, false)
		if err != nil {
			return nil, err
		}
		return wrapResult(stmtProg), nil
	}

	stmtSrc := fnHead + code + "\n})()"
	stmtProg, stmtErr := compileJS(stmtSrc, false)
	if stmtErr != nil {
		// Fallback for bare expressions that fail statement parsing (e.g. `{a: "return"}`).
		exprSrc := fnHead + "return (\n" + code + "\n);\n})()"
		if exprProg, exprErr := compileJS(exprSrc, false); exprErr == nil {
			return wrapResult(exprProg), nil
		}
		return nil, stmtErr
	}

	return wrapResult(stmtProg), nil
}

// stripSingleReturnExpr extracts `<expr>` from a top-level `return <expr>;` form when
// safe under JS Automatic Semicolon Insertion (horizontal whitespace only, no leading comment).
func stripSingleReturnExpr(code string) (string, bool) {
	if !strings.HasPrefix(code, "return") || len(code) <= len("return") {
		return "", false
	}
	sep := code[len("return")]
	if sep != ' ' && sep != '\t' {
		return "", false
	}
	rest := strings.TrimLeft(code[len("return")+1:], " \t")
	if rest == "" || rest[0] == '\n' || rest[0] == '\r' || rest[0] == ';' {
		return "", false
	}
	if strings.HasPrefix(rest, "//") || strings.HasPrefix(rest, "/*") {
		return "", false
	}
	rest = strings.TrimSpace(rest)
	if strings.HasSuffix(rest, ";") {
		rest = strings.TrimSpace(rest[:len(rest)-1])
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}

func containsIdent(code, ident string) bool {
	for i := 0; i < len(code); {
		idx := strings.Index(code[i:], ident)
		if idx < 0 {
			return false
		}
		pos := i + idx
		beforeOK := pos == 0 || !isIdentChar(code[pos-1])
		afterPos := pos + len(ident)
		afterOK := afterPos >= len(code) || !isIdentChar(code[afterPos])
		if beforeOK && afterOK {
			return true
		}
		i = afterPos
	}
	return false
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func startsWithStatementKeyword(code string) bool {
	trimmed := strings.TrimSpace(code)
	for _, kw := range stmtLeadingKeywords {
		if strings.HasPrefix(trimmed, kw) {
			return true
		}
	}
	return false
}

// formatRunError adds waiting, the output of unfinishedCalls, to timeouts and cancellations.
func formatRunError(baseCtx context.Context, timedOut bool, runErr error, timeout time.Duration, waiting string) error {
	var stackErr *goja.StackOverflowError
	if errors.As(runErr, &stackErr) {
		return fmt.Errorf("sandbox: call stack size exceeded (max %d): %w", maxSandboxCallStackSize, stackErr)
	}
	var interrupted *goja.InterruptedError
	if errors.As(runErr, &interrupted) {
		if timedOut || errors.Is(baseCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w after %s%s: %w", ErrExecutionTimeout, timeout, waiting, context.DeadlineExceeded)
		}
		if baseCtx.Err() != nil {
			return fmt.Errorf("sandbox: execution cancelled%s: %w", waiting, baseCtx.Err())
		}
		return fmt.Errorf("%w: %v", ErrExecutionTimeout, interrupted.Value())
	}
	if timedOut || errors.Is(baseCtx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w after %s%s: %w", ErrExecutionTimeout, timeout, waiting, context.DeadlineExceeded)
	}
	if baseCtx.Err() != nil && errors.Is(runErr, baseCtx.Err()) {
		return fmt.Errorf("sandbox: execution cancelled%s: %w", waiting, baseCtx.Err())
	}
	// Preserve clean unwrapped Go errors thrown via vm.NewGoError(err) consistently across sync and async execution.
	var jsExc *goja.Exception
	if errors.As(runErr, &jsExc) {
		if inner := jsExc.Unwrap(); inner != nil {
			return inner
		}
	}
	return runErr
}

func extractPromiseRejection(reason goja.Value) error {
	if reason == nil || goja.IsUndefined(reason) || goja.IsNull(reason) {
		return errors.New("sandbox: promise rejected")
	}
	if obj, ok := reason.(*goja.Object); ok && obj != nil {
		// Preserve wrapped Go errors produced by vm.NewGoError(err) so errors.Is works across async boundaries.
		if val := obj.Get("value"); val != nil && !goja.IsUndefined(val) && !goja.IsNull(val) {
			if goErr, ok := val.Export().(error); ok && goErr != nil {
				return goErr
			}
		}
		if str := strings.TrimSpace(obj.String()); str != "" && str != "[object Object]" {
			return errors.New(str)
		}
		if msgVal := obj.Get("message"); msgVal != nil && !goja.IsUndefined(msgVal) && !goja.IsNull(msgVal) {
			if msg := strings.TrimSpace(msgVal.String()); msg != "" {
				return errors.New(msg)
			}
		}
	}
	if exported := reason.Export(); exported != nil {
		if goErr, ok := exported.(error); ok {
			return goErr
		}
	}
	if str := strings.TrimSpace(reason.String()); str != "" {
		return errors.New(str)
	}
	return errors.New("sandbox: promise rejected")
}

type execRuntime struct {
	gw            *Gateway
	vm            *goja.Runtime
	baseCtx       context.Context
	deadline      time.Time
	pt            *pooledTimeout
	dryRun        bool
	forceReadOnly bool

	// callTimeout limits each upstream call, or is 0 when only the deadline applies.
	callTimeout time.Duration

	// Inline proxy structs avoid separate heap allocations when globals are selectively bound.
	mcpProxy  mcpRootProxy
	blobProxy blobsProxy
	resProxy  resourcesProxy
	conProxy  consoleProxy

	// Accessed only on the single goja thread.
	// Inline 1-slot cache avoids map allocation on single-server scripts.
	lastSrvName   string
	lastSrvObj    *goja.Object
	serverProxies map[string]*goja.Object
	logCount      int

	// Thread-safe counters and logs (also written by mcp.parallel goroutines).
	upstreamRPCs atomic.Int64
	cacheHits    atomic.Int64
	blobOffloads atomic.Int64

	mu             sync.Mutex
	logs           []string
	dryRunCalls    []DryRunCall
	invalidatedSet map[string]struct{}
	calls          []*upstreamCall
}

// upstreamCall is a call that is running or that the end of the program cut short.
type upstreamCall struct {
	name    string
	start   time.Time
	elapsed time.Duration
}

func (rt *execRuntime) startCall(name string) *upstreamCall {
	c := &upstreamCall{name: name, start: time.Now()}
	rt.mu.Lock()
	rt.calls = append(rt.calls, c)
	rt.mu.Unlock()
	return c
}

// endCall forgets c, unless it failed because the program ran out of time or was cancelled.
func (rt *execRuntime) endCall(c *upstreamCall, err error) {
	cutShort := err != nil && rt.stopErr() != nil
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if cutShort {
		c.elapsed = time.Since(c.start)
		return
	}
	rt.calls = slices.DeleteFunc(rt.calls, func(other *upstreamCall) bool { return other == c })
}

// unfinishedCalls names the calls that were cut short and how long each one had been running.
func (rt *execRuntime) unfinishedCalls() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.calls) == 0 {
		return ""
	}
	parts := make([]string, len(rt.calls))
	for i, c := range rt.calls {
		parts[i] = fmt.Sprintf("%s (%.1fs)", c.name, c.elapsed.Seconds())
	}
	return " while waiting for " + strings.Join(parts, ", ")
}

func (rt *execRuntime) bindSelectiveGlobals(cp *compiledProgram) error {
	if cp.usesMCP {
		rt.mcpProxy = mcpRootProxy{rt: rt}
		if err := rt.vm.Set("mcp", rt.vm.NewDynamicObject(&rt.mcpProxy)); err != nil {
			return err
		}
	}
	if cp.usesBlobs {
		rt.blobProxy = blobsProxy{rt: rt}
		if err := rt.vm.Set("blobs", rt.vm.NewDynamicObject(&rt.blobProxy)); err != nil {
			return err
		}
	}
	if cp.usesResources {
		rt.resProxy = resourcesProxy{rt: rt}
		if err := rt.vm.Set("resources", rt.vm.NewDynamicObject(&rt.resProxy)); err != nil {
			return err
		}
	}
	if cp.usesConsole {
		rt.conProxy = consoleProxy{rt: rt}
		if err := rt.vm.Set("console", rt.vm.NewDynamicObject(&rt.conProxy)); err != nil {
			return err
		}
	}
	return nil
}

func (rt *execRuntime) detachGlobals() {
	rt.mcpProxy.rt = nil
	rt.blobProxy.rt = nil
	rt.resProxy.rt = nil
	rt.conProxy.rt = nil
}

// rpcContext bounds c by its own limit or by the deadline of the program, whichever comes first.
// It lazily creates the context only when an actual upstream RPC
// (cache miss, mutation, resource read, or lazy indexing) runs, avoiding per-call context
// allocations on warm cache hits.
func (rt *execRuntime) rpcContext(parent context.Context, c *upstreamCall) (context.Context, context.CancelFunc) {
	limit := c.start.Add(rt.callTimeout)
	if rt.callTimeout <= 0 || !limit.Before(rt.deadline) {
		return context.WithDeadline(parent, rt.deadline)
	}
	return context.WithDeadlineCause(parent, limit, &callTimeoutError{
		limit:          rt.callTimeout,
		sandboxTimeout: rt.gw.snap.Load().sandboxTimeout,
	})
}

// callTimeoutError reports a call that reached default_rpc_timeout.
type callTimeoutError struct{ limit, sandboxTimeout time.Duration }

func (e *callTimeoutError) Error() string {
	return fmt.Sprintf("no answer within %s (default_rpc_timeout); set timeout_ms above %d to wait longer",
		e.limit, e.sandboxTimeout.Milliseconds())
}

func (e *callTimeoutError) Is(target error) bool { return target == context.DeadlineExceeded }

// deadlineCause explains err when it only says that the deadline of ctx passed.
func deadlineCause(ctx context.Context, err error) error {
	if errors.Is(err, context.DeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return context.Cause(ctx)
	}
	return err
}

func (rt *execRuntime) checkNotAborted(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rt.pt != nil && rt.pt.fired.Load() {
		return ErrExecutionTimeout
	}
	return nil
}

// stopErr reports why the program has to stop. The deadline passes slightly before the timer fires.
func (rt *execRuntime) stopErr() error {
	if err := rt.checkNotAborted(rt.baseCtx); err != nil {
		return err
	}
	if !time.Now().Before(rt.deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (rt *execRuntime) appendLog(prefix string, args []goja.Value) {
	// Fast cap check BEFORE exporting, marshaling, or redacting.
	if rt.logCount >= maxCapturedLogLines {
		return
	}

	parts := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == nil || goja.IsUndefined(arg) {
			parts = append(parts, "undefined")
			continue
		}
		if goja.IsNull(arg) {
			parts = append(parts, "null")
			continue
		}
		exported := exportJSValue(arg)
		switch v := exported.(type) {
		case string:
			parts = append(parts, v)
		case map[string]any, []any:
			if raw, err := segjson.Marshal(v); err == nil {
				parts = append(parts, string(raw))
			} else {
				parts = append(parts, fmt.Sprint(v))
			}
		default:
			parts = append(parts, fmt.Sprint(v))
		}
	}

	line := prefix + strings.Join(parts, " ")
	if snap := rt.gw.snap.Load(); snap != nil && snap.redactor != nil {
		line = snap.redactor.RedactString(line)
	}

	rt.logCount++
	rt.mu.Lock()
	rt.logs = append(rt.logs, line)
	rt.mu.Unlock()
}

func (rt *execRuntime) snapshotLogs() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.logs) == 0 {
		return nil
	}
	cp := make([]string, len(rt.logs))
	copy(cp, rt.logs)
	return cp
}

func (rt *execRuntime) snapshotDryRunCalls() []DryRunCall {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.dryRunCalls) == 0 {
		return nil
	}
	cp := make([]DryRunCall, len(rt.dryRunCalls))
	copy(cp, rt.dryRunCalls)
	return cp
}

func (rt *execRuntime) snapshotInvalidatedServers() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.invalidatedSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(rt.invalidatedSet))
	for s := range rt.invalidatedSet {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// --- Dynamic `mcp`, `blobs`, `resources`, and `console` proxy implementations ---

type mcpRootProxy struct {
	rt         *execRuntime
	callFn     goja.Value
	parallelFn goja.Value
}

func (p *mcpRootProxy) Get(key string) goja.Value {
	rt := p.rt
	if rt == nil {
		return nil
	}
	switch key {
	case "call":
		if p.callFn == nil {
			p.callFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
				cur := p.rt
				if cur == nil {
					panic(rt.vm.NewTypeError("sandbox runtime detached"))
				}
				if len(call.Arguments) < 2 {
					panic(cur.vm.NewTypeError("mcp.call(server, tool, args?) requires server and tool"))
				}
				server := strings.TrimSpace(call.Arguments[0].String())
				tool := strings.TrimSpace(call.Arguments[1].String())
				var args map[string]any
				if len(call.Arguments) >= 3 {
					args = extractArgsMap(cur.vm, call.Arguments[2])
				} else {
					args = map[string]any{}
				}
				val, err := cur.execSingleTool(cur.baseCtx, server, tool, args)
				if err != nil {
					panic(cur.vm.NewGoError(err))
				}
				return wrapCOWValue(cur.vm, val)
			})
		}
		return p.callFn
	case "parallel":
		if p.parallelFn == nil {
			p.parallelFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
				cur := p.rt
				if cur == nil {
					panic(rt.vm.NewTypeError("sandbox runtime detached"))
				}
				return cur.jsParallel(call)
			})
		}
		return p.parallelFn
	}

	if jsReservedMetaKeys[key] {
		return nil
	}
	// Check inline 1-slot cache and map cache BEFORE snapshot lookup on repeat accesses.
	if rt.lastSrvObj != nil && rt.lastSrvName == key {
		return rt.lastSrvObj
	}
	if rt.serverProxies != nil {
		if existing, ok := rt.serverProxies[key]; ok {
			return existing
		}
	}
	if _, ok := rt.gw.snap.Load().servers[key]; !ok {
		return nil
	}
	srvObj := rt.vm.NewDynamicObject(&mcpServerProxy{rt: rt, server: key})
	if rt.lastSrvObj == nil {
		rt.lastSrvName = key
		rt.lastSrvObj = srvObj
	} else {
		if rt.serverProxies == nil {
			rt.serverProxies = make(map[string]*goja.Object, 4)
			rt.serverProxies[rt.lastSrvName] = rt.lastSrvObj
		}
		rt.serverProxies[key] = srvObj
	}
	return srvObj
}

func (p *mcpRootProxy) Set(_ string, _ goja.Value) bool { return false }

func (p *mcpRootProxy) Has(key string) bool {
	if key == "call" || key == "parallel" {
		return true
	}
	rt := p.rt
	if rt == nil {
		return false
	}
	_, ok := rt.gw.snap.Load().servers[key]
	return ok
}

func (p *mcpRootProxy) Delete(_ string) bool { return false }

func (p *mcpRootProxy) Keys() []string {
	rt := p.rt
	if rt == nil {
		return []string{"call", "parallel"}
	}
	servers := rt.gw.snap.Load().sortedServers
	keys := make([]string, 0, len(servers)+2)
	keys = append(keys, "call", "parallel")
	keys = append(keys, servers...)
	return keys
}

type mcpServerProxy struct {
	rt           *execRuntime
	server       string
	lastToolName string
	lastToolFn   goja.Value
	tools        map[string]goja.Value // lazily allocated only when >=2 tools accessed
}

func (p *mcpServerProxy) Get(tool string) goja.Value {
	if jsReservedMetaKeys[tool] {
		return nil
	}
	if p.lastToolFn != nil && p.lastToolName == tool {
		return p.lastToolFn
	}
	if p.tools != nil {
		if fn, ok := p.tools[tool]; ok {
			return fn
		}
	}
	server := p.server
	toolName := tool
	rt := p.rt
	fn := rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
		var args map[string]any
		if len(call.Arguments) >= 1 {
			args = extractArgsMap(rt.vm, call.Arguments[0])
		} else {
			args = map[string]any{}
		}
		val, err := rt.execSingleTool(rt.baseCtx, server, toolName, args)
		if err != nil {
			panic(rt.vm.NewGoError(err))
		}
		return wrapCOWValue(rt.vm, val)
	})
	if p.lastToolFn == nil {
		p.lastToolName = tool
		p.lastToolFn = fn
	} else {
		if p.tools == nil {
			p.tools = make(map[string]goja.Value, 4)
			p.tools[p.lastToolName] = p.lastToolFn
		}
		p.tools[tool] = fn
	}
	return fn
}

func (p *mcpServerProxy) Set(_ string, _ goja.Value) bool { return false }

func (p *mcpServerProxy) Has(key string) bool {
	return !jsReservedMetaKeys[key]
}

func (p *mcpServerProxy) Delete(_ string) bool { return false }

func (p *mcpServerProxy) Keys() []string {
	entries := p.rt.gw.index.ListServerTools(p.server)
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, e.Name)
	}
	return keys
}

type blobsProxy struct {
	rt         *execRuntime
	readFn     goja.Value
	readJSONFn goja.Value
}

func (p *blobsProxy) Get(key string) goja.Value {
	rt := p.rt
	if rt == nil {
		return nil
	}
	switch key {
	case "read":
		if p.readFn == nil {
			p.readFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
				cur := p.rt
				if cur == nil {
					panic(rt.vm.NewTypeError("sandbox runtime detached"))
				}
				if len(call.Arguments) < 1 {
					panic(cur.vm.NewTypeError("blobs.read(path) requires a blob path"))
				}
				relPath := strings.TrimSpace(call.Arguments[0].String())
				data, _, err := cur.gw.blobs.Read(relPath)
				if err != nil {
					panic(cur.vm.NewGoError(cur.gw.redactError(err)))
				}
				return cur.vm.ToValue(string(data))
			})
		}
		return p.readFn
	case "readJSON":
		if p.readJSONFn == nil {
			p.readJSONFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
				cur := p.rt
				if cur == nil {
					panic(rt.vm.NewTypeError("sandbox runtime detached"))
				}
				if len(call.Arguments) < 1 {
					panic(cur.vm.NewTypeError("blobs.readJSON(path) requires a blob path"))
				}
				relPath := strings.TrimSpace(call.Arguments[0].String())
				data, _, err := cur.gw.blobs.Read(relPath)
				if err != nil {
					panic(cur.vm.NewGoError(cur.gw.redactError(err)))
				}
				var parsed any
				if err := unmarshalJSONAny(data, &parsed); err != nil {
					panic(cur.vm.NewGoError(cur.gw.redactError(fmt.Errorf("blobs.readJSON(%q): %w", relPath, err))))
				}
				return wrapCOWValue(cur.vm, parsed)
			})
		}
		return p.readJSONFn
	default:
		return nil
	}
}

func (p *blobsProxy) Set(_ string, _ goja.Value) bool { return false }
func (p *blobsProxy) Has(key string) bool             { return key == "read" || key == "readJSON" }
func (p *blobsProxy) Delete(_ string) bool            { return false }
func (p *blobsProxy) Keys() []string                  { return []string{"read", "readJSON"} }

type resourcesProxy struct {
	rt     *execRuntime
	readFn goja.Value
}

func (p *resourcesProxy) Get(key string) goja.Value {
	if key != "read" {
		return nil
	}
	rt := p.rt
	if rt == nil {
		return nil
	}
	if p.readFn == nil {
		p.readFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
			cur := p.rt
			if cur == nil {
				panic(rt.vm.NewTypeError("sandbox runtime detached"))
			}
			if len(call.Arguments) < 2 {
				panic(cur.vm.NewTypeError("resources.read(server, uri) requires server and uri"))
			}
			server := strings.TrimSpace(call.Arguments[0].String())
			uri := strings.TrimSpace(call.Arguments[1].String())
			name := "resources.read(" + server + ")"
			tracked := cur.startCall(name)
			rpcCtx, cancel := cur.rpcContext(cur.baseCtx, tracked)
			data, mimeType, err := cur.gw.pool.ReadResource(rpcCtx, server, uri)
			err = deadlineCause(rpcCtx, err)
			cancel()
			cur.endCall(tracked, err)
			cur.upstreamRPCs.Add(1)
			if err != nil {
				panic(cur.vm.NewGoError(cur.gw.redactError(fmt.Errorf("%s: %w", name, err))))
			}
			if isBinaryMIME(mimeType, data) {
				ref, putErr := cur.gw.blobs.Put(mimeType, data)
				if putErr != nil {
					panic(cur.vm.NewGoError(cur.gw.redactError(putErr)))
				}
				cur.blobOffloads.Add(1)
				return wrapCOWValue(cur.vm, blobRefMap(ref))
			}
			return cur.vm.ToValue(string(data))
		})
	}
	return p.readFn
}

func (p *resourcesProxy) Set(_ string, _ goja.Value) bool { return false }
func (p *resourcesProxy) Has(key string) bool             { return key == "read" }
func (p *resourcesProxy) Delete(_ string) bool            { return false }
func (p *resourcesProxy) Keys() []string                  { return []string{"read"} }

type consoleProxy struct {
	rt      *execRuntime
	logFn   goja.Value
	warnFn  goja.Value
	errorFn goja.Value
}

func (p *consoleProxy) Get(key string) goja.Value {
	rt := p.rt
	if rt == nil {
		return nil
	}
	switch key {
	case "log":
		if p.logFn == nil {
			p.logFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
				if cur := p.rt; cur != nil {
					cur.appendLog("", call.Arguments)
				}
				return goja.Undefined()
			})
		}
		return p.logFn
	case "warn":
		if p.warnFn == nil {
			p.warnFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
				if cur := p.rt; cur != nil {
					cur.appendLog("[WARN] ", call.Arguments)
				}
				return goja.Undefined()
			})
		}
		return p.warnFn
	case "error":
		if p.errorFn == nil {
			p.errorFn = rt.vm.ToValue(func(call goja.FunctionCall) goja.Value {
				if cur := p.rt; cur != nil {
					cur.appendLog("[ERROR] ", call.Arguments)
				}
				return goja.Undefined()
			})
		}
		return p.errorFn
	default:
		return nil
	}
}

func (p *consoleProxy) Set(_ string, _ goja.Value) bool { return false }
func (p *consoleProxy) Has(key string) bool             { return key == "log" || key == "warn" || key == "error" }
func (p *consoleProxy) Delete(_ string) bool            { return false }
func (p *consoleProxy) Keys() []string                  { return []string{"log", "warn", "error"} }

// --- Copy-on-Write Goja Views over Immutable Shared Cached Values ---
// Reads traverse shared cache memory with O(1) allocations; any JS mutation lazily
// forks a VM-local overlay without ever touching the immutable cached map/slice.
// Dense slices of maps slab-allocate []cowMap in 1 allocation instead of N individual structs.

type cowMap struct {
	vm      *goja.Runtime
	base    map[string]any        // IMMUTABLE shared map — never mutated
	overlay map[string]goja.Value // lazily allocated on Set or nested container Get
	deleted map[string]struct{}   // lazily allocated on Delete
}

func (m *cowMap) Get(key string) goja.Value {
	if m.overlay != nil {
		if v, ok := m.overlay[key]; ok {
			return v
		}
	}
	if m.deleted != nil {
		if _, del := m.deleted[key]; del {
			return nil
		}
	}
	raw, ok := m.base[key]
	if !ok {
		return nil
	}
	if !isCOWContainer(raw) {
		return scalarToGoja(m.vm, raw)
	}
	v := wrapCOWValue(m.vm, raw)
	if m.overlay == nil {
		m.overlay = make(map[string]goja.Value, 4)
	}
	m.overlay[key] = v
	return v
}

func (m *cowMap) Set(key string, val goja.Value) bool {
	if val == nil {
		val = goja.Undefined()
	}
	if m.deleted != nil {
		delete(m.deleted, key)
	}
	if m.overlay == nil {
		m.overlay = make(map[string]goja.Value, 4)
	}
	m.overlay[key] = val
	return true
}

func (m *cowMap) Has(key string) bool {
	if m.overlay != nil {
		if _, ok := m.overlay[key]; ok {
			return true
		}
	}
	if m.deleted != nil {
		if _, del := m.deleted[key]; del {
			return false
		}
	}
	_, ok := m.base[key]
	return ok
}

func (m *cowMap) Delete(key string) bool {
	if m.overlay != nil {
		delete(m.overlay, key)
	}
	if _, inBase := m.base[key]; inBase {
		if m.deleted == nil {
			m.deleted = make(map[string]struct{}, 4)
		}
		m.deleted[key] = struct{}{}
	}
	return true
}

func (m *cowMap) Keys() []string {
	if len(m.overlay) == 0 && len(m.deleted) == 0 {
		keys := make([]string, 0, len(m.base))
		for k := range m.base {
			keys = append(keys, k)
		}
		return keys
	}
	keys := make([]string, 0, len(m.base)+len(m.overlay))
	for k := range m.base {
		if m.deleted != nil {
			if _, del := m.deleted[k]; del {
				continue
			}
		}
		keys = append(keys, k)
	}
	for k := range m.overlay {
		if _, inBase := m.base[k]; !inBase {
			keys = append(keys, k)
		}
	}
	return keys
}

type cowSlice struct {
	vm      *goja.Runtime
	base    []any              // IMMUTABLE shared slice — never mutated
	length  int                // current logical array length
	baseLen int                // valid prefix length still readable from base when elems[i] == nil
	mutated bool               // true once Set or SetLen has been invoked
	mapHits int                // tracks map accesses so single-element reads skip full slab allocation
	elems   []goja.Value       // dense cache/overlay; nil element falls back to base[i] if i < baseLen
	mapSlab []cowMap           // fixed-size slab of cowMap backing structs for dense slices of maps
	sparse  map[int]goja.Value // sparse child cache for unmutated large slices (len(base) > cowDenseSliceThreshold)
}

func (s *cowSlice) Len() int {
	return s.length
}

func (s *cowSlice) wrapBaseElem(idx int, raw any) goja.Value {
	if m, isMap := raw.(map[string]any); isMap {
		if len(s.base) <= cowDenseSliceThreshold && idx < len(s.base) {
			if s.mapSlab != nil {
				cm := &s.mapSlab[idx]
				cm.vm = s.vm
				cm.base = m
				return s.vm.NewDynamicObject(cm)
			}
			s.mapHits++
			if s.mapHits == 1 && len(s.base) > 8 {
				return s.vm.NewDynamicObject(&cowMap{vm: s.vm, base: m})
			}
			s.mapSlab = make([]cowMap, len(s.base))
			cm := &s.mapSlab[idx]
			cm.vm = s.vm
			cm.base = m
			return s.vm.NewDynamicObject(cm)
		}
		return s.vm.NewDynamicObject(&cowMap{vm: s.vm, base: m})
	}
	return wrapCOWValue(s.vm, raw)
}

func (s *cowSlice) Get(idx int) goja.Value {
	if idx < 0 || idx >= s.length {
		return nil
	}
	if s.elems != nil {
		if idx < len(s.elems) {
			if v := s.elems[idx]; v != nil {
				return v
			}
		}
		if idx < s.baseLen {
			raw := s.base[idx]
			if !isCOWContainer(raw) {
				return scalarToGoja(s.vm, raw)
			}
			v := s.wrapBaseElem(idx, raw)
			if idx < len(s.elems) {
				s.elems[idx] = v
			}
			return v
		}
		return goja.Undefined()
	}

	if s.sparse != nil {
		if v, ok := s.sparse[idx]; ok {
			return v
		}
	}
	raw := s.base[idx]
	if !isCOWContainer(raw) {
		return scalarToGoja(s.vm, raw)
	}
	v := s.wrapBaseElem(idx, raw)
	if len(s.base) <= cowDenseSliceThreshold {
		s.elems = make([]goja.Value, len(s.base))
		s.elems[idx] = v
	} else {
		if s.sparse == nil {
			s.sparse = make(map[int]goja.Value, 8)
		}
		s.sparse[idx] = v
	}
	return v
}

func (s *cowSlice) ensureForked(minLen int) {
	if !s.mutated {
		s.mutated = true
		if s.elems == nil {
			capLen := max(s.length, minLen)
			s.elems = make([]goja.Value, s.length, capLen)
			for k, v := range s.sparse {
				if k < len(s.elems) {
					s.elems[k] = v
				}
			}
			s.sparse = nil
		}
	}
	if minLen > len(s.elems) {
		if minLen <= cap(s.elems) {
			oldLen := len(s.elems)
			s.elems = s.elems[:minLen]
			clear(s.elems[oldLen:minLen])
		} else {
			newCap := max(minLen, len(s.elems)*2)
			next := make([]goja.Value, minLen, newCap)
			copy(next, s.elems)
			s.elems = next
		}
	}
}

func (s *cowSlice) Set(idx int, val goja.Value) bool {
	if idx < 0 {
		return false
	}
	if val == nil {
		val = goja.Undefined()
	}
	if idx >= s.length {
		s.ensureForked(idx + 1)
		s.length = idx + 1
	} else {
		s.ensureForked(s.length)
	}
	s.elems[idx] = val
	return true
}

func (s *cowSlice) SetLen(newLen int) bool {
	if newLen < 0 {
		return false
	}
	s.ensureForked(newLen)
	if newLen < s.length {
		if newLen < s.baseLen {
			s.baseLen = newLen
		}
		clear(s.elems[newLen:s.length])
		s.elems = s.elems[:newLen]
	} else if len(s.elems) < newLen {
		s.elems = s.elems[:newLen]
	}
	s.length = newLen
	return true
}

func isCOWContainer(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return true
	default:
		return false
	}
}

func scalarToGoja(vm *goja.Runtime, v any) goja.Value {
	if v == nil {
		return goja.Null()
	}
	return vm.ToValue(v)
}

func wrapCOWValue(vm *goja.Runtime, v any) goja.Value {
	switch val := v.(type) {
	case nil:
		return goja.Null()
	case map[string]any:
		return vm.NewDynamicObject(&cowMap{vm: vm, base: val})
	case []any:
		return vm.NewDynamicArray(&cowSlice{vm: vm, base: val, length: len(val), baseLen: len(val)})
	default:
		return vm.ToValue(val)
	}
}

// --- Parallel batch execution (100% race-free: Go goroutines never touch goja.Runtime) ---

type parallelSpec struct {
	Server string
	Tool   string
	Args   map[string]any
}

func getObjStringField(obj *goja.Object, field string) string {
	v := obj.Get(field)
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return ""
	}
	if s, ok := v.Export().(string); ok {
		return s
	}
	return ""
}

func (rt *execRuntime) jsParallel(call goja.FunctionCall) goja.Value {
	if len(call.Arguments) < 1 || call.Arguments[0] == nil || goja.IsUndefined(call.Arguments[0]) || goja.IsNull(call.Arguments[0]) {
		panic(rt.vm.NewTypeError("mcp.parallel(specs, opts?) requires an array of call specs"))
	}

	specsObj, ok := call.Arguments[0].(*goja.Object)
	if !ok || specsObj == nil || specsObj.ClassName() != "Array" {
		panic(rt.vm.NewTypeError("mcp.parallel(specs, opts?) first argument must be an array"))
	}

	concurrency := defaultParallelConcurrency
	settled := false
	if len(call.Arguments) >= 2 && call.Arguments[1] != nil && !goja.IsUndefined(call.Arguments[1]) && !goja.IsNull(call.Arguments[1]) {
		if optsObj, ok := call.Arguments[1].(*goja.Object); ok && optsObj != nil && optsObj.ClassName() != "Array" {
			if rawConc := optsObj.Get("concurrency"); rawConc != nil && !goja.IsUndefined(rawConc) && !goja.IsNull(rawConc) {
				if n, ok := toInt(rawConc.Export()); ok && n > 0 {
					concurrency = n
				}
			}
			if v := optsObj.Get("settled"); v != nil {
				settled = v.ToBoolean()
			}
		}
	}
	if concurrency > maxParallelConcurrency {
		concurrency = maxParallelConcurrency
	}

	specLen := 0
	if lv := specsObj.Get("length"); lv != nil && !goja.IsUndefined(lv) && !goja.IsNull(lv) {
		specLen = int(lv.ToInteger())
	}
	if specLen <= 0 {
		return wrapCOWValue(rt.vm, []any{})
	}

	// Parse call specs directly from *goja.Object without deep-exporting the outer array/spec objects.
	var stackSpecs [8]parallelSpec
	var specs []parallelSpec
	if specLen <= len(stackSpecs) {
		specs = stackSpecs[:specLen]
	} else {
		specs = make([]parallelSpec, specLen)
	}

	for i := 0; i < specLen; i++ {
		itemVal := specsObj.Get(indexKey(i))
		if itemVal == nil || goja.IsUndefined(itemVal) || goja.IsNull(itemVal) {
			panic(rt.vm.NewTypeError(fmt.Sprintf("mcp.parallel: spec[%d] must be an object", i)))
		}
		itemObj, ok := itemVal.(*goja.Object)
		if !ok || itemObj == nil || itemObj.ClassName() == "Array" {
			panic(rt.vm.NewTypeError(fmt.Sprintf("mcp.parallel: spec[%d] must be an object", i)))
		}

		server := strings.TrimSpace(getObjStringField(itemObj, "server"))
		tool := strings.TrimSpace(getObjStringField(itemObj, "tool"))
		if server == "" || tool == "" {
			if callExpr := strings.TrimSpace(getObjStringField(itemObj, "call")); callExpr != "" {
				s, t, splitOK := splitCallExpr(callExpr)
				if !splitOK {
					panic(rt.vm.NewTypeError(fmt.Sprintf("mcp.parallel: spec[%d].call %q must have format 'server.tool'", i, callExpr)))
				}
				server, tool = s, t
			}
		}
		if server == "" || tool == "" {
			panic(rt.vm.NewTypeError(fmt.Sprintf("mcp.parallel: spec[%d] requires {server, tool} or {call: 'server.tool'}", i)))
		}

		var args map[string]any
		if rawArgs := itemObj.Get("args"); rawArgs != nil && !goja.IsUndefined(rawArgs) && !goja.IsNull(rawArgs) {
			argObj, ok := rawArgs.(*goja.Object)
			if !ok || argObj == nil || argObj.ClassName() == "Array" {
				panic(rt.vm.NewTypeError(fmt.Sprintf("mcp.parallel: spec[%d].args must be an object", i)))
			}
			args = extractArgsMap(rt.vm, rawArgs)
		}
		specs[i] = parallelSpec{Server: server, Tool: tool, Args: args}
	}

	if err := rt.checkNotAborted(rt.baseCtx); err != nil {
		panic(rt.vm.NewGoError(err))
	}

	// Fast path: resolve warm read-only cache hits synchronously via PeekShared before spawning
	// any goroutines, enforcing identical server/policy/read-only invariants.
	snap := rt.gw.snap.Load()
	effectiveReadOnly := rt.forceReadOnly || snap.effectiveReadOnly
	results := make([]any, specLen)

	// succeed and fail store the outcome of one call. Without settled, any failure throws.
	succeed := func(i int, val any) {
		if settled {
			val = map[string]any{"ok": true, "value": val}
		}
		results[i] = val
	}
	fail := func(i int, err error) {
		if !settled {
			panic(rt.vm.NewGoError(err))
		}
		results[i] = map[string]any{"ok": false, "error": err.Error()}
	}

	var stackMisses [8]int
	misses := stackMisses[:0]
	localHits := 0
	defer func() { rt.cacheHits.Add(int64(localHits)) }()

	for i := 0; i < specLen; i++ {
		sp := specs[i]
		srvEntry, ok := snap.servers[sp.Server]
		if !ok || srvEntry == nil {
			fail(i, rt.gw.redactError(fmt.Errorf("%w: %q", upstream.ErrUnknownServer, sp.Server)))
			continue
		}
		rt.gw.clearOfflineCooldown(sp.Server)

		known := false
		isReadOnly := false
		if len(srvEntry.mutatingSet) > 0 {
			if _, mut := srvEntry.mutatingSet[normalizeToolOverrideName(sp.Server, sp.Tool)]; mut {
				known = true
				isReadOnly = false
			}
		}
		if !known {
			if te, found := rt.gw.index.GetTool(sp.Server, sp.Tool); found {
				known = true
				isReadOnly = te.ReadOnly
			}
		}
		if !known {
			misses = append(misses, i)
			continue
		}

		if err := snap.policy.EvaluateTool(sp.Server, sp.Tool, isReadOnly, srvEntry.cfg, effectiveReadOnly, rt.dryRun); err != nil {
			fail(i, rt.gw.redactError(err))
			continue
		}

		if isReadOnly && srvEntry.cacheTTL > 0 {
			if val, hit := rt.gw.cache.PeekShared(sp.Server, sp.Tool, sp.Args); hit {
				succeed(i, val)
				localHits++
				continue
			}
		}
		misses = append(misses, i)
	}

	switch len(misses) {
	case 0:
		// All specs resolved synchronously from cache — zero errgroup, zero goroutines!
	case 1:
		idx := misses[0]
		sp := specs[idx]
		val, err := rt.execSingleTool(rt.baseCtx, sp.Server, sp.Tool, sp.Args)
		if err != nil {
			fail(idx, err)
		} else {
			succeed(idx, val)
		}
	default:
		// Execute remaining misses/mutations concurrently in pure Go (never touching rt.vm).
		eg, egCtx := errgroup.WithContext(rt.baseCtx)
		eg.SetLimit(concurrency)
		for _, idx := range misses {
			slotIdx := idx
			spec := specs[slotIdx]
			eg.Go(func() error {
				val, err := rt.execSingleTool(egCtx, spec.Server, spec.Tool, spec.Args)
				switch {
				case err == nil:
					succeed(slotIdx, val)
				case settled:
					fail(slotIdx, err)
				default:
					return err
				}
				return nil
			})
		}
		if err := eg.Wait(); err != nil {
			panic(rt.vm.NewGoError(err))
		}
	}

	if settled {
		// Running out of time fails the whole program, as it does everywhere else.
		if err := rt.stopErr(); err != nil {
			panic(rt.vm.NewGoError(err))
		}
	}

	// Wrap results in a COW array so cached elements remain 100% mutation-isolated in JS.
	return wrapCOWValue(rt.vm, results)
}

func splitCallExpr(expr string) (server, tool string, ok bool) {
	trimmed := strings.TrimSpace(expr)
	if idx := strings.IndexByte(trimmed, '.'); idx > 0 && idx+1 < len(trimmed) {
		return strings.TrimSpace(trimmed[:idx]), strings.TrimSpace(trimmed[idx+1:]), true
	}
	if idx := strings.Index(trimmed, "__"); idx > 0 && idx+2 < len(trimmed) {
		return strings.TrimSpace(trimmed[:idx]), strings.TrimSpace(trimmed[idx+2:]), true
	}
	return "", "", false
}

// --- Core single-tool dispatch (policy -> dry_run -> cache / upstream -> unwrap -> invalidate) ---

func (rt *execRuntime) execSingleTool(ctx context.Context, server, tool string, args map[string]any) (_ any, err error) {
	if err := rt.checkNotAborted(ctx); err != nil {
		return nil, err
	}

	snap := rt.gw.snap.Load()
	srvEntry, ok := snap.servers[server]
	if !ok || srvEntry == nil {
		return nil, rt.gw.redactError(fmt.Errorf("%w: %q", upstream.ErrUnknownServer, server))
	}

	name := server + "." + tool
	tracked := rt.startCall(name)
	defer func() { rt.endCall(tracked, err) }()

	// Explicit server call clears any cached SearchTools offline cooldown for this server (0 locks when count == 0).
	rt.gw.clearOfflineCooldown(server)

	// 1. Resolve tool read-only classification (lazily indexing server once via singleflight if unknown).
	isReadOnly, listErr := rt.resolveToolReadOnly(ctx, server, tool, srvEntry, tracked)

	// 2. Enforce policy authorization (honoring both global and per-session read-only enforcement).
	effectiveReadOnly := rt.forceReadOnly || snap.effectiveReadOnly
	policyErr := snap.policy.EvaluateTool(server, tool, isReadOnly, srvEntry.cfg, effectiveReadOnly, rt.dryRun)
	if listErr != nil && !isReadOnly {
		// The tool only counts as a write because it is not listed, so say that instead.
		blocked := errors.Is(policyErr, policy.ErrReadOnlyMode) || errors.Is(policyErr, policy.ErrDryRunOnly)
		preview := policyErr == nil && rt.dryRun
		if blocked || preview {
			return nil, rt.gw.redactError(fmt.Errorf("%s: %w", name, listErr))
		}
	}
	if policyErr != nil {
		return nil, rt.gw.redactError(policyErr)
	}
	if errors.Is(listErr, context.DeadlineExceeded) {
		return nil, rt.gw.redactError(fmt.Errorf("%s: %w", name, listErr))
	}

	// 3. Dry-run interception for mutating tools (zero upstream RPCs).
	if rt.dryRun && !isReadOnly {
		argsCopy := cloneArgsMap(args)
		rt.mu.Lock()
		rt.dryRunCalls = append(rt.dryRunCalls, DryRunCall{
			Server: server,
			Tool:   tool,
			Args:   argsCopy,
		})
		rt.mu.Unlock()
		return map[string]any{
			"dry_run": true,
			"server":  server,
			"tool":    tool,
			"args":    argsCopy,
		}, nil
	}

	// 4. Read-only path: TTL + singleflight shared cache (wrapped via COW views before exposing to JS).
	if isReadOnly {
		if srvEntry.cacheTTL > 0 {
			if val, hit := rt.gw.cache.PeekShared(server, tool, args); hit {
				rt.cacheHits.Add(1)
				return val, nil
			}
		}
		// The fetch may belong to another caller, so waiting for it needs a limit of its own.
		callCtx, cancelCall := rt.rpcContext(ctx, tracked)
		defer cancelCall()
		val, hit, loadErr := rt.gw.cache.EnsureLoadedShared(callCtx, server, tool, args, srvEntry.cacheTTL, func(fetchCtx context.Context) (any, error) {
			rpcCtx, cancel := rt.rpcContext(fetchCtx, tracked)
			defer cancel()
			callArgs := args
			if callArgs == nil {
				callArgs = map[string]any{}
			}
			res, callErr := rt.gw.pool.CallToolWithRetry(rpcCtx, server, tool, callArgs, true)
			if callErr != nil {
				return nil, deadlineCause(rpcCtx, callErr)
			}
			return rt.unwrapCallToolResult(res)
		})
		if loadErr != nil {
			return nil, rt.gw.redactError(fmt.Errorf("%s: %w", name, deadlineCause(callCtx, loadErr)))
		}
		if hit {
			rt.cacheHits.Add(1)
		} else {
			rt.upstreamRPCs.Add(1)
		}
		return val, nil
	}

	// 5. Mutating path: NEVER auto-retry after crash (retryable=false), then surgically invalidate ONLY this server's cache.
	rpcCtx, cancel := rt.rpcContext(ctx, tracked)
	callArgs := args
	if callArgs == nil {
		callArgs = map[string]any{}
	}
	res, callErr := rt.gw.pool.CallToolWithRetry(rpcCtx, server, tool, callArgs, false)
	callErr = deadlineCause(rpcCtx, callErr)
	cancel()
	rt.upstreamRPCs.Add(1)

	// A failed or timed-out call may still have changed upstream state.
	rt.gw.cache.InvalidateServer(server)
	rt.mu.Lock()
	if rt.invalidatedSet == nil {
		rt.invalidatedSet = make(map[string]struct{}, 2)
	}
	rt.invalidatedSet[server] = struct{}{}
	rt.mu.Unlock()

	if callErr != nil {
		return nil, rt.gw.redactError(fmt.Errorf("%s: %w", name, callErr))
	}
	unwrapped, unwrapErr := rt.unwrapCallToolResult(res)
	if unwrapErr != nil {
		return nil, rt.gw.redactError(fmt.Errorf("%s: %w", name, unwrapErr))
	}

	return unwrapped, nil
}

// resolveToolReadOnly reports whether the tool only reads.
// For a tool that is not in the list of the server, listErr says why.
func (rt *execRuntime) resolveToolReadOnly(ctx context.Context, server, tool string, srvEntry *serverEntry, c *upstreamCall) (readOnly bool, listErr error) {
	// Highest priority: explicit mutating_tools override always forces readOnly=false.
	if len(srvEntry.mutatingSet) > 0 {
		if _, ok := srvEntry.mutatingSet[normalizeToolOverrideName(server, tool)]; ok {
			return false, nil
		}
	}
	if entry, ok := rt.gw.index.GetTool(server, tool); ok {
		return entry.ReadOnly, nil
	}
	// Lazily fetch tools/list once for this server via singleflight.
	rpcCtx, cancel := rt.rpcContext(ctx, c)
	listErr = deadlineCause(rpcCtx, rt.gw.EnsureServerIndexed(rpcCtx, server))
	cancel()
	if entry, ok := rt.gw.index.GetTool(server, tool); ok {
		return entry.ReadOnly, nil
	}
	// Check explicit read_only_tools override even for custom/unadvertised tools.
	if len(srvEntry.readOnlySet) > 0 {
		if _, ok := srvEntry.readOnlySet[normalizeToolOverrideName(server, tool)]; ok {
			return true, listErr
		}
	}
	// Conservative default: unknown tools are treated as mutating so policy protects them.
	if listErr == nil {
		listErr = &unlistedToolError{closest: rt.gw.index.ClosestTools(server, tool, 3)}
	}
	return false, listErr
}

// unlistedToolError reports a tool that is not in the list of a server that answered.
type unlistedToolError struct{ closest []string }

func (e *unlistedToolError) Error() string {
	if len(e.closest) == 0 {
		return "the server lists no tools"
	}
	return "the server lists no such tool; closest names: " + strings.Join(e.closest, ", ")
}

// normalizeToolOverrideName strips optional "server__" or "server." prefixes (case-insensitively)
// and lowercases the tool name for O(1) override set matching.
func normalizeToolOverrideName(server, name string) string {
	s := strings.TrimSpace(name)
	if s == "" {
		return ""
	}
	n := len(server)
	if n > 0 {
		if len(s) > n+2 && s[n] == '_' && s[n+1] == '_' && strings.EqualFold(s[:n], server) {
			s = s[n+2:]
		} else if len(s) > n+1 && s[n] == '.' && strings.EqualFold(s[:n], server) {
			s = s[n+1:]
		}
	}
	return strings.ToLower(s)
}

// --- Universal Result Unwrapping ---

func (rt *execRuntime) unwrapCallToolResult(res *mcp.CallToolResult) (any, error) {
	if res == nil {
		return nil, nil
	}
	if res.IsError {
		msg := extractToolErrorText(res)
		if msg == "" {
			msg = "upstream tool returned isError=true"
		}
		return nil, errors.New(msg)
	}

	// 1. Prefer StructuredContent when present.
	if res.StructuredContent != nil {
		return normalizeStructuredValue(res.StructuredContent), nil
	}

	if len(res.Content) == 0 {
		return nil, nil
	}

	if len(res.Content) == 1 {
		return rt.unwrapSingleContent(res.Content[0])
	}

	items := make([]any, 0, len(res.Content))
	for _, c := range res.Content {
		unwrapped, err := rt.unwrapSingleContent(c)
		if err != nil {
			return nil, err
		}
		items = append(items, unwrapped)
	}
	return items, nil
}

func (rt *execRuntime) unwrapSingleContent(c mcp.Content) (any, error) {
	switch item := c.(type) {
	case *mcp.TextContent:
		if item == nil {
			return nil, nil
		}
		trimmed := strings.TrimSpace(item.Text)
		if parsed, ok := tryUnmarshalTextJSON(trimmed); ok {
			return parsed, nil
		}
		return item.Text, nil

	case *mcp.ImageContent:
		if item == nil {
			return nil, nil
		}
		mimeType := item.MIMEType
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		ref, err := rt.gw.blobs.Put(mimeType, item.Data)
		if err != nil {
			return nil, fmt.Errorf("offload image content: %w", err)
		}
		rt.blobOffloads.Add(1)
		return blobRefMap(ref), nil

	case *mcp.AudioContent:
		if item == nil {
			return nil, nil
		}
		mimeType := item.MIMEType
		if mimeType == "" {
			mimeType = "audio/octet-stream"
		}
		ref, err := rt.gw.blobs.Put(mimeType, item.Data)
		if err != nil {
			return nil, fmt.Errorf("offload audio content: %w", err)
		}
		rt.blobOffloads.Add(1)
		return blobRefMap(ref), nil

	case *mcp.EmbeddedResource:
		if item == nil || item.Resource == nil {
			return nil, nil
		}
		rc := item.Resource
		var data []byte
		mimeType := rc.MIMEType
		if len(rc.Blob) > 0 {
			data = rc.Blob
			if mimeType == "" {
				mimeType = "application/octet-stream"
			}
		} else {
			data = []byte(rc.Text)
			if mimeType == "" {
				mimeType = "text/plain"
			}
		}
		ref, err := rt.gw.blobs.Put(mimeType, data)
		if err != nil {
			return nil, fmt.Errorf("offload embedded resource: %w", err)
		}
		rt.blobOffloads.Add(1)
		out := blobRefMap(ref)
		if rc.URI != "" {
			out["uri"] = rc.URI
		}
		return out, nil

	default:
		// Best-effort JSON normalization for any other MCP content implementation.
		raw, err := segjson.Marshal(c)
		if err != nil {
			return fmt.Sprint(c), nil
		}
		var parsed any
		if unmarshalJSONAny(raw, &parsed) == nil {
			return parsed, nil
		}
		return string(raw), nil
	}
}

// tryUnmarshalTextJSON uses a first-byte + closing-delimiter JSON probe to avoid
// allocating/unmarshaling plain text while preserving exact JSON parsing semantics.
func tryUnmarshalTextJSON(trimmed string) (any, bool) {
	if len(trimmed) == 0 {
		return nil, false
	}
	switch trimmed[0] {
	case 't':
		if trimmed == "true" {
			return true, true
		}
		return nil, false
	case 'f':
		if trimmed == "false" {
			return false, true
		}
		return nil, false
	case 'n':
		if trimmed == "null" {
			return nil, true
		}
		return nil, false
	case '{':
		if trimmed[len(trimmed)-1] != '}' {
			return nil, false
		}
	case '[':
		if trimmed[len(trimmed)-1] != ']' {
			return nil, false
		}
	case '"':
		if len(trimmed) < 2 || trimmed[len(trimmed)-1] != '"' {
			return nil, false
		}
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		// Candidate JSON number; fall through to unmarshal validation.
	default:
		return nil, false
	}
	var parsed any
	if err := unmarshalJSONAny([]byte(trimmed), &parsed); err == nil {
		return parsed, true
	}
	return nil, false
}

// unmarshalJSONAny uses segmentio/encoding/json for >=1 KiB payloads (~2x faster)
// and stdlib encoding/json for tiny payloads (<1 KiB, ~10x fewer bytes allocated).
func unmarshalJSONAny(data []byte, dst *any) error {
	if len(data) >= 1024 {
		return segjson.Unmarshal(data, dst)
	}
	return json.Unmarshal(data, dst)
}

func blobRefMap(ref blobs.Ref) map[string]any {
	return map[string]any{
		"blob_path":  ref.Path,
		"mime_type":  ref.MimeType,
		"sha256":     ref.SHA256,
		"size_bytes": ref.SizeBytes,
	}
}

func extractToolErrorText(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc != nil && strings.TrimSpace(tc.Text) != "" {
			parts = append(parts, strings.TrimSpace(tc.Text))
		}
	}
	return strings.Join(parts, "\n")
}

func normalizeStructuredValue(v any) any {
	switch val := v.(type) {
	case nil, bool, string, int, int64, float64:
		return val
	case map[string]any, []any:
		return deepNormalizeJSON(val)
	default:
		// Normalize structs / typed slices (e.g., []map[string]any) via JSON round-trip
		// so JS property names always match JSON tags cleanly.
		raw, err := segjson.Marshal(v)
		if err != nil {
			return v
		}
		var out any
		if err := unmarshalJSONAny(raw, &out); err != nil {
			return v
		}
		return out
	}
}

func deepNormalizeJSON(v any) any {
	switch val := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(val))
		for k, elem := range val {
			cp[k] = normalizeStructuredValue(elem)
		}
		return cp
	case []any:
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = normalizeStructuredValue(elem)
		}
		return cp
	default:
		return val
	}
}

func extractArgsMap(vm *goja.Runtime, v goja.Value) map[string]any {
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return map[string]any{}
	}
	exported := exportJSValue(v)
	m, ok := exported.(map[string]any)
	if !ok {
		panic(vm.NewTypeError("tool arguments must be an object"))
	}
	return m
}

func exportJSValue(v goja.Value) any {
	return exportJSValueDepth(v, 0)
}

func exportJSValueDepth(v goja.Value, depth int) any {
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) || depth > maxExportRecursionDepth {
		return nil
	}
	return unwrapCOW(v.Export(), depth)
}

// unwrapCOW converts any top-level or nested *cowMap/*cowSlice into independent pure Go
// map[string]any / []any values so exported results never leak dynamic wrappers or alias
// immutable shared cache memory.
func unwrapCOW(v any, depth int) any {
	if depth > maxExportRecursionDepth {
		return nil
	}
	switch val := v.(type) {
	case nil, bool, string, int, int64, float64:
		return val
	case *cowMap:
		return exportCowMap(val, depth+1)
	case *cowSlice:
		return exportCowSlice(val, depth+1)
	case map[string]any:
		// Native Goja Export() already allocated this fresh map; unwrap nested COW values in place.
		for k, elem := range val {
			switch elem.(type) {
			case *cowMap, *cowSlice:
				val[k] = unwrapCOW(elem, depth+1)
			case map[string]any, []any:
				unwrapCOW(elem, depth+1)
			}
		}
		return val
	case []any:
		for i, elem := range val {
			switch elem.(type) {
			case *cowMap, *cowSlice:
				val[i] = unwrapCOW(elem, depth+1)
			case map[string]any, []any:
				unwrapCOW(elem, depth+1)
			}
		}
		return val
	default:
		return val
	}
}

func exportCowMap(m *cowMap, depth int) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m.base)+len(m.overlay))
	for k, baseVal := range m.base {
		if m.deleted != nil {
			if _, del := m.deleted[k]; del {
				continue
			}
		}
		if m.overlay != nil {
			if ov, hasOv := m.overlay[k]; hasOv {
				out[k] = exportJSValueDepth(ov, depth)
				continue
			}
		}
		out[k] = clonePureValue(baseVal)
	}
	for k, ov := range m.overlay {
		if _, inBase := m.base[k]; !inBase {
			out[k] = exportJSValueDepth(ov, depth)
		}
	}
	return out
}

func exportCowSlice(s *cowSlice, depth int) []any {
	if s == nil {
		return nil
	}
	out := make([]any, s.length)
	for i := 0; i < s.length; i++ {
		if s.elems != nil && i < len(s.elems) && s.elems[i] != nil {
			out[i] = exportJSValueDepth(s.elems[i], depth)
			continue
		}
		if s.sparse != nil {
			if sv, ok := s.sparse[i]; ok {
				out[i] = exportJSValueDepth(sv, depth)
				continue
			}
		}
		if i < s.baseLen {
			out[i] = clonePureValue(s.base[i])
		}
	}
	return out
}

func cloneArgsMap(args map[string]any) map[string]any {
	if len(args) == 0 {
		return map[string]any{}
	}
	cp := make(map[string]any, len(args))
	for k, v := range args {
		cp[k] = clonePureValue(v)
	}
	return cp
}

func clonePureValue(v any) any {
	switch val := v.(type) {
	case nil, bool, string, int, int64, int32, float64, float32, json.Number:
		return val
	case map[string]any:
		if val == nil {
			return nil
		}
		cp := make(map[string]any, len(val))
		for k, elem := range val {
			cp[k] = clonePureValue(elem)
		}
		return cp
	case []any:
		if val == nil {
			return nil
		}
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = clonePureValue(elem)
		}
		return cp
	case []map[string]any:
		if val == nil {
			return nil
		}
		cp := make([]map[string]any, len(val))
		for i, elem := range val {
			if elem != nil {
				m := make(map[string]any, len(elem))
				for k, mv := range elem {
					m[k] = clonePureValue(mv)
				}
				cp[i] = m
			}
		}
		return cp
	case []string:
		if val == nil {
			return nil
		}
		cp := make([]string, len(val))
		copy(cp, val)
		return cp
	case map[string]string:
		if val == nil {
			return nil
		}
		cp := make(map[string]string, len(val))
		for k, elem := range val {
			cp[k] = elem
		}
		return cp
	default:
		return val
	}
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case int32:
		return int(n), true
	case float64:
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func isBinaryMIME(mimeType string, data []byte) bool {
	mt := strings.ToLower(strings.TrimSpace(mimeType))
	if idx := strings.IndexByte(mt, ';'); idx >= 0 {
		mt = strings.TrimSpace(mt[:idx])
	}
	if strings.HasPrefix(mt, "image/") || strings.HasPrefix(mt, "audio/") || strings.HasPrefix(mt, "video/") || mt == "application/pdf" || mt == "application/octet-stream" {
		return true
	}
	if strings.HasPrefix(mt, "text/") || mt == "application/json" || mt == "application/yaml" || mt == "application/xml" || mt == "application/javascript" {
		return false
	}
	return !utf8.Valid(data)
}

func truncateUTF8Bytes(data []byte, maxBytes int) string {
	if len(data) <= maxBytes {
		return string(data)
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return string(data[:cut])
}
