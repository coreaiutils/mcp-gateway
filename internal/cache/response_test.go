package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestCanonicalArgsKeyDeterministic(t *testing.T) {
	t.Parallel()

	kNil, err := CanonicalArgsKey(nil)
	if err != nil {
		t.Fatalf("CanonicalArgsKey(nil): %v", err)
	}
	kEmpty, err := CanonicalArgsKey(map[string]any{})
	if err != nil {
		t.Fatalf("CanonicalArgsKey({}): %v", err)
	}
	if kNil != kEmpty || len(kNil) != 64 {
		t.Fatalf("nil vs empty hash mismatch: %q vs %q", kNil, kEmpty)
	}

	a := map[string]any{
		"repo":   "core-platform",
		"labels": []any{"P0", "bug"},
		"nested": map[string]any{"b": 2, "a": 1},
	}
	b := map[string]any{
		"nested": map[string]any{"a": 1, "b": 2},
		"repo":   "core-platform",
		"labels": []any{"P0", "bug"},
	}
	ka, err := CanonicalArgsKey(a)
	if err != nil {
		t.Fatalf("CanonicalArgsKey(a): %v", err)
	}
	kb, err := CanonicalArgsKey(b)
	if err != nil {
		t.Fatalf("CanonicalArgsKey(b): %v", err)
	}
	if ka != kb {
		t.Fatalf("CanonicalArgsKey not deterministic: %q vs %q", ka, kb)
	}

	c := map[string]any{"repo": "other"}
	kc, err := CanonicalArgsKey(c)
	if err != nil {
		t.Fatalf("CanonicalArgsKey(c): %v", err)
	}
	if kc == ka {
		t.Fatalf("different args produced identical hash %q", ka)
	}
}

func TestResponseCacheTTLHitExpiryAndDefensiveCopy(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curTime = curTime.Add(d)
		mu.Unlock()
	}

	rc := NewResponseCache(WithClock(clock))
	argsHash, err := CanonicalArgsKey(map[string]any{"repo": "core"})
	if err != nil {
		t.Fatal(err)
	}

	var fetches atomic.Int64
	fetcher := func(context.Context) (any, error) {
		n := fetches.Add(1)
		return map[string]any{
			"gen":  n,
			"meta": map[string]any{"tag": "v1"},
		}, nil
	}

	ctx := context.Background()
	v1, hit1, err := rc.EnsureLoaded(ctx, "github", "list_issues", argsHash, 30*time.Second, fetcher)
	if err != nil {
		t.Fatalf("first EnsureLoaded: %v", err)
	}
	m1 := v1.(map[string]any)
	if hit1 || fetches.Load() != 1 || m1["gen"] != int64(1) {
		t.Fatalf("unexpected first load: hit=%v fetches=%d val=%v", hit1, fetches.Load(), v1)
	}

	// Mutate caller's returned object and verify cache remains untouched.
	m1["gen"] = int64(999)
	m1["meta"].(map[string]any)["tag"] = "mutated"

	advance(10 * time.Second)
	v2, hit2, err := rc.EnsureLoaded(ctx, "github", "list_issues", argsHash, 30*time.Second, fetcher)
	if err != nil {
		t.Fatalf("second EnsureLoaded: %v", err)
	}
	m2 := v2.(map[string]any)
	if !hit2 || fetches.Load() != 1 {
		t.Fatalf("expected cache hit with 1 fetch, got hit=%v fetches=%d", hit2, fetches.Load())
	}
	if m2["gen"] != int64(1) || m2["meta"].(map[string]any)["tag"] != "v1" {
		t.Fatalf("cached value mutated by caller: %v", m2)
	}

	// Advance past TTL: must refetch.
	advance(25 * time.Second)
	v3, hit3, err := rc.EnsureLoaded(ctx, "github", "list_issues", argsHash, 30*time.Second, fetcher)
	if err != nil {
		t.Fatalf("post-expiry EnsureLoaded: %v", err)
	}
	if hit3 || fetches.Load() != 2 || v3.(map[string]any)["gen"] != int64(2) {
		t.Fatalf("expected post-TTL refetch, got hit=%v fetches=%d val=%v", hit3, fetches.Load(), v3)
	}

	stats := rc.Stats()
	if stats.Hits != 1 || stats.Misses != 2 || stats.Entries != 1 || stats.ActiveServers != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestResponseCacheSingleflightStampede(t *testing.T) {
	t.Parallel()

	rc := NewResponseCache()
	argsHash, _ := CanonicalArgsKey(map[string]any{"team": "platform"})

	var fetchCount atomic.Int64
	gate := make(chan struct{})
	fetcher := func(context.Context) (any, error) {
		fetchCount.Add(1)
		<-gate
		return map[string]any{"task_id": "LIN-1"}, nil
	}

	const goroutines = 20
	var ready sync.WaitGroup
	ready.Add(goroutines)
	var done sync.WaitGroup
	done.Add(goroutines)

	results := make([]map[string]any, goroutines)
	errs := make([]error, goroutines)

	for i := range goroutines {
		go func(id int) {
			defer done.Done()
			ready.Done()
			val, _, err := rc.EnsureLoaded(context.Background(), "linear", "list_tasks", argsHash, time.Minute, fetcher)
			if err == nil {
				m := val.(map[string]any)
				// Mutate local copy under -race to prove independent copy per caller.
				m["caller"] = id
				results[id] = m
			}
			errs[id] = err
		}(i)
	}

	ready.Wait()
	time.Sleep(25 * time.Millisecond)
	close(gate)
	done.Wait()

	if got := fetchCount.Load(); got != 1 {
		t.Fatalf("singleflight stampede failed: fetchCount = %d, want 1", got)
	}
	for i := range goroutines {
		if errs[i] != nil {
			t.Fatalf("goroutine %d failed: %v", i, errs[i])
		}
		if results[i]["task_id"] != "LIN-1" || results[i]["caller"] != i {
			t.Fatalf("goroutine %d got corrupted result: %v", i, results[i])
		}
	}
}

func TestResponseCacheInvalidateServerAndAll(t *testing.T) {
	t.Parallel()

	rc := NewResponseCache()
	ctx := context.Background()

	counts := map[string]*atomic.Int64{
		"linear:p1": {},
		"linear:p2": {},
		"github:p1": {},
		"prom:p1":   {},
	}
	makeFetcher := func(k string) func(context.Context) (any, error) {
		return func(context.Context) (any, error) {
			return counts[k].Add(1), nil
		}
	}

	h1, _ := CanonicalArgsKey(map[string]any{"p": 1})
	h2, _ := CanonicalArgsKey(map[string]any{"p": 2})

	_, _, _ = rc.EnsureLoaded(ctx, "linear", "list_tasks", h1, time.Minute, makeFetcher("linear:p1"))
	_, _, _ = rc.EnsureLoaded(ctx, "linear", "list_tasks", h2, time.Minute, makeFetcher("linear:p2"))
	_, _, _ = rc.EnsureLoaded(ctx, "github", "list_issues", h1, time.Minute, makeFetcher("github:p1"))
	_, _, _ = rc.EnsureLoaded(ctx, "prometheus", "list_alerts", h1, time.Minute, makeFetcher("prom:p1"))

	// Invalidate ONLY linear; github and prometheus must stay warm.
	evicted := rc.InvalidateServer("linear")
	if evicted != 2 {
		t.Fatalf("InvalidateServer(linear) = %d, want 2", evicted)
	}

	stats := rc.Stats()
	if stats.ActiveServers != 2 || stats.Entries != 2 || stats.Evictions != 2 {
		t.Fatalf("unexpected stats after InvalidateServer: %+v", stats)
	}

	_, hitLin1, _ := rc.EnsureLoaded(ctx, "linear", "list_tasks", h1, time.Minute, makeFetcher("linear:p1"))
	_, hitGH, _ := rc.EnsureLoaded(ctx, "github", "list_issues", h1, time.Minute, makeFetcher("github:p1"))
	_, hitProm, _ := rc.EnsureLoaded(ctx, "prometheus", "list_alerts", h1, time.Minute, makeFetcher("prom:p1"))

	if hitLin1 || counts["linear:p1"].Load() != 2 {
		t.Fatalf("expected linear miss & refetch: hit=%v count=%d", hitLin1, counts["linear:p1"].Load())
	}
	if !hitGH || counts["github:p1"].Load() != 1 {
		t.Fatalf("github should stay warm: hit=%v count=%d", hitGH, counts["github:p1"].Load())
	}
	if !hitProm || counts["prom:p1"].Load() != 1 {
		t.Fatalf("prometheus should stay warm: hit=%v count=%d", hitProm, counts["prom:p1"].Load())
	}

	// InvalidateAll evicts everything.
	evictedAll := rc.InvalidateAll()
	if evictedAll != 3 {
		t.Fatalf("InvalidateAll() = %d, want 3", evictedAll)
	}
	statsAfterAll := rc.Stats()
	if statsAfterAll.Entries != 0 || statsAfterAll.ActiveServers != 0 || statsAfterAll.Evictions != 5 {
		t.Fatalf("unexpected stats after InvalidateAll: %+v", statsAfterAll)
	}
}

func TestResponseCacheErrorAndInFlightInvalidation(t *testing.T) {
	t.Parallel()

	rc := NewResponseCache()
	h, _ := CanonicalArgsKey(nil)

	boom := errors.New("upstream unavailable")
	if _, _, err := rc.EnsureLoaded(context.Background(), "github", "list_issues", h, time.Minute, func(context.Context) (any, error) {
		return nil, boom
	}); !errors.Is(err, boom) {
		t.Fatalf("expected %v, got %v", boom, err)
	}
	if rc.Stats().Entries != 0 {
		t.Fatalf("failed fetch must not populate cache")
	}

	// Invalidation while fetch is in-flight must prevent stale storage.
	started := make(chan struct{})
	proceed := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		_, _, err := rc.EnsureLoaded(context.Background(), "linear", "list_tasks", h, time.Minute, func(context.Context) (any, error) {
			close(started)
			<-proceed
			return map[string]any{"stale": true}, nil
		})
		done <- err
	}()

	<-started
	rc.InvalidateServer("linear")
	close(proceed)
	if err := <-done; err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rc.Stats().Entries != 0 {
		t.Fatalf("in-flight fetch invalidated mid-call must not poison cache, got entries=%d", rc.Stats().Entries)
	}
}

// A read that starts after an invalidation must not share the result of one that started before it.
func TestResponseCacheReadAfterInvalidationDoesNotJoinInFlightFetch(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		invalidate func(*ResponseCache)
	}{
		{"server", func(rc *ResponseCache) { rc.InvalidateServer("linear") }},
		{"all", func(rc *ResponseCache) { rc.InvalidateAll() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rc := NewResponseCache()
				args := map[string]any{"team": "platform"}
				read := func(ctx context.Context, fetch func() string) (any, bool, error) {
					return rc.EnsureLoadedShared(ctx, "linear", "list_tasks", args, time.Minute, func(context.Context) (any, error) {
						return fetch(), nil
					})
				}

				release := make(chan struct{})
				go func() {
					_, _, _ = read(context.Background(), func() string {
						<-release
						return "old"
					})
				}()
				synctest.Wait()
				tc.invalidate(rc)

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if got, _, err := read(ctx, func() string { return "new" }); err != nil || got != "new" {
					t.Errorf("read after invalidation = %v, %v, want new without waiting for the earlier fetch", got, err)
				}

				close(release)
				synctest.Wait()
				if got, hit, err := read(t.Context(), func() string { return "refetched" }); err != nil || got != "new" || !hit {
					t.Errorf("read after the earlier fetch finished = %v (hit=%t), %v, want new from the cache", got, hit, err)
				}
			})
		})
	}
}

func TestResponseCacheMaxEntriesCapAndExpiredSweep(t *testing.T) {
	t.Parallel()

	// <= 0 falls back to DefaultMaxEntries (1000).
	defaultRC := NewResponseCache(WithMaxEntries(0))
	if defaultRC.maxEntries != DefaultMaxEntries {
		t.Fatalf("WithMaxEntries(0) maxEntries = %d, want %d", defaultRC.maxEntries, DefaultMaxEntries)
	}
	negRC := NewResponseCache(WithMaxEntries(-42))
	if negRC.maxEntries != DefaultMaxEntries {
		t.Fatalf("WithMaxEntries(-42) maxEntries = %d, want %d", negRC.maxEntries, DefaultMaxEntries)
	}

	var mu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curTime = curTime.Add(d)
		mu.Unlock()
	}

	rc := NewResponseCache(WithClock(clock), WithMaxEntries(3))
	ctx := context.Background()

	h1, _ := CanonicalArgsKey(map[string]any{"k": 1})
	h2, _ := CanonicalArgsKey(map[string]any{"k": 2})
	h3, _ := CanonicalArgsKey(map[string]any{"k": 3})
	h4, _ := CanonicalArgsKey(map[string]any{"k": 4})
	h5, _ := CanonicalArgsKey(map[string]any{"k": 5})

	var fetches atomic.Int64
	fetch := func(label string) func(context.Context) (any, error) {
		return func(context.Context) (any, error) {
			fetches.Add(1)
			return label, nil
		}
	}

	// Fill cache to capacity (3 entries across 2 servers).
	_, _, _ = rc.EnsureLoaded(ctx, "s1", "t", h1, 10*time.Second, fetch("v1"))
	advance(time.Second)
	_, _, _ = rc.EnsureLoaded(ctx, "s1", "t", h2, 10*time.Second, fetch("v2"))
	advance(time.Second)
	_, _, _ = rc.EnsureLoaded(ctx, "s2", "t", h3, 10*time.Second, fetch("v3"))

	if st := rc.Stats(); st.Entries != 3 || st.ActiveServers != 2 {
		t.Fatalf("expected 3 entries across 2 servers, got %+v", st)
	}

	// Touch h1 (LRU promotion), so h2 becomes oldest/least-recently-used.
	_, hit1, _ := rc.EnsureLoaded(ctx, "s1", "t", h1, 10*time.Second, fetch("v1"))
	if !hit1 {
		t.Fatalf("expected cache hit for h1")
	}

	// Insert h4 -> must evict h2 and strictly maintain maxEntries=3.
	_, hit4, _ := rc.EnsureLoaded(ctx, "s2", "t", h4, 30*time.Second, fetch("v4"))
	if hit4 {
		t.Fatalf("expected miss for new key h4")
	}
	if st := rc.Stats(); st.Entries != 3 || st.Evictions != 1 {
		t.Fatalf("expected entries=3 evictions=1 after cap eviction, got %+v", st)
	}

	// Verify h1, h3, h4 are still cached while h2 was evicted.
	if _, hit, _ := rc.EnsureLoaded(ctx, "s1", "t", h1, 10*time.Second, fetch("v1")); !hit {
		t.Fatalf("expected h1 to stay cached")
	}
	if _, hit, _ := rc.EnsureLoaded(ctx, "s2", "t", h3, 10*time.Second, fetch("v3")); !hit {
		t.Fatalf("expected h3 to stay cached")
	}
	if _, hit, _ := rc.EnsureLoaded(ctx, "s2", "t", h4, 30*time.Second, fetch("v4")); !hit {
		t.Fatalf("expected h4 to stay cached")
	}

	// Advance clock past h1/h3 TTL (10s) while h4 (30s) remains fresh, then insert h5.
	// Insert must sweep expired h1 & h3 first and clean up empty server s1, without evicting fresh h4!
	advance(15 * time.Second)
	_, hit5, _ := rc.EnsureLoaded(ctx, "s3", "t", h5, 30*time.Second, fetch("v5"))
	if hit5 {
		t.Fatalf("expected miss for h5")
	}
	st := rc.Stats()
	if st.Entries != 2 || st.ActiveServers != 2 {
		t.Fatalf("expected expired entries swept leaving 2 entries (h4, h5) across 2 servers (s2, s3), got %+v", st)
	}
	if _, hit, _ := rc.EnsureLoaded(ctx, "s2", "t", h4, 30*time.Second, fetch("v4")); !hit {
		t.Fatalf("expected fresh h4 to survive expired-entry sweep")
	}
}

func TestCanonicalArgsKeyMatchesStdlibJSON(t *testing.T) {
	t.Parallel()

	// Empty hash must match sha256("{}") exactly.
	wantEmptySum := sha256.Sum256([]byte("{}"))
	wantEmptyHex := hex.EncodeToString(wantEmptySum[:])
	gotEmpty, err := CanonicalArgsKey(nil)
	if err != nil || gotEmpty != wantEmptyHex {
		t.Fatalf("CanonicalArgsKey(nil) = (%q, %v), want (%q, nil)", gotEmpty, err, wantEmptyHex)
	}

	cases := []map[string]any{
		{"a": 1, "b": "hello"},
		{"z": map[string]any{"b": 2, "a": 1}, "a": []any{true, nil, 3.14, "<script>&</script>"}},
		{"unicode": "Transcrição de áudio", "nested": map[string]any{"k2": "v2", "k1": "v1"}},
	}
	for i, args := range cases {
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("case %d stdlib marshal: %v", i, err)
		}
		sum := sha256.Sum256(raw)
		want := hex.EncodeToString(sum[:])

		got, err := CanonicalArgsKey(args)
		if err != nil {
			t.Fatalf("case %d CanonicalArgsKey: %v", i, err)
		}
		if got != want {
			t.Fatalf("case %d hash mismatch: got %q, want %q", i, got, want)
		}
	}
}

func TestEnsureLoadedSharedZeroCloneAndTTLZero(t *testing.T) {
	t.Parallel()

	rc := NewResponseCache()
	ctx := context.Background()
	args := map[string]any{"repo": "core-platform", "limit": 10}

	var fetches atomic.Int64
	original := map[string]any{"items": []any{"a", "b"}, "count": 2}
	fetcher := func(context.Context) (any, error) {
		fetches.Add(1)
		return original, nil
	}

	// Miss via EnsureLoadedShared returns cached value without cloning.
	v1, hit1, err := rc.EnsureLoadedShared(ctx, "github", "list_issues", args, time.Minute, fetcher)
	if err != nil || hit1 || fetches.Load() != 1 {
		t.Fatalf("first EnsureLoadedShared: hit=%v fetches=%d err=%v", hit1, fetches.Load(), err)
	}
	// Hit via EnsureLoadedShared returns identical immutable value without fetching or cloning.
	v2, hit2, err := rc.EnsureLoadedShared(ctx, "github", "list_issues", args, time.Minute, fetcher)
	if err != nil || !hit2 || fetches.Load() != 1 {
		t.Fatalf("second EnsureLoadedShared: hit=%v fetches=%d err=%v", hit2, fetches.Load(), err)
	}
	if fmt.Sprintf("%p", v1) != fmt.Sprintf("%p", original) || fmt.Sprintf("%p", v2) != fmt.Sprintf("%p", original) {
		t.Fatalf("EnsureLoadedShared must return shared value without deep-cloning")
	}

	// EnsureLoaded with CanonicalArgsKey hits the exact same entry and returns an independent copy.
	argsHash, err := CanonicalArgsKey(args)
	if err != nil {
		t.Fatal(err)
	}
	v3, hit3, err := rc.EnsureLoaded(ctx, "github", "list_issues", argsHash, time.Minute, fetcher)
	if err != nil || !hit3 || fetches.Load() != 1 {
		t.Fatalf("EnsureLoaded interop hit: hit=%v fetches=%d err=%v", hit3, fetches.Load(), err)
	}
	if fmt.Sprintf("%p", v3) == fmt.Sprintf("%p", original) {
		t.Fatalf("EnsureLoaded must still return a defensive copy")
	}

	// ttl <= 0 skips hashing and caching, returning fetcher result directly.
	unhashable := map[string]any{"fn": func() {}}
	vNoTTL, hitNoTTL, err := rc.EnsureLoadedShared(ctx, "github", "list_issues", unhashable, 0, func(context.Context) (any, error) {
		return original, nil
	})
	if err != nil || hitNoTTL || fmt.Sprintf("%p", vNoTTL) != fmt.Sprintf("%p", original) {
		t.Fatalf("EnsureLoadedShared(ttl=0) unexpected: hit=%v err=%v", hitNoTTL, err)
	}
}

func TestCloneValueNilMapInSlice(t *testing.T) {
	t.Parallel()

	rc := NewResponseCache()
	ctx := context.Background()
	h, _ := CanonicalArgsKey(nil)

	input := []map[string]any{
		{"id": 1},
		nil,
		{"id": 2, "nested": map[string]any{"ok": true}},
	}
	v1, _, err := rc.EnsureLoaded(ctx, "srv", "tool", h, time.Minute, func(context.Context) (any, error) {
		return input, nil
	})
	if err != nil {
		t.Fatalf("EnsureLoaded with nil map in slice failed: %v", err)
	}
	s1 := v1.([]map[string]any)
	if len(s1) != 3 || s1[0]["id"] != 1 || s1[1] != nil || s1[2]["id"] != 2 {
		t.Fatalf("unexpected cloned slice: %#v", s1)
	}
	// Mutating returned slice element must not corrupt cached copy.
	s1[0]["id"] = 999

	v2, hit2, err := rc.EnsureLoaded(ctx, "srv", "tool", h, time.Minute, func(context.Context) (any, error) {
		t.Fatal("unexpected refetch")
		return nil, nil
	})
	if err != nil || !hit2 {
		t.Fatalf("expected hit: hit=%v err=%v", hit2, err)
	}
	s2 := v2.([]map[string]any)
	if s2[0]["id"] != 1 || s2[1] != nil {
		t.Fatalf("cached slice corrupted: %#v", s2)
	}
}

func TestSingleflightContextPoisoningPrevented(t *testing.T) {
	t.Parallel()

	rc := NewResponseCache()
	h, _ := CanonicalArgsKey(map[string]any{"q": "shared"})

	started := make(chan struct{})
	release := make(chan struct{})
	var fetchCalls atomic.Int64

	fetcher := func(fetchCtx context.Context) (any, error) {
		fetchCalls.Add(1)
		close(started)
		select {
		case <-release:
			return map[string]any{"status": "ok"}, nil
		case <-fetchCtx.Done():
			return nil, fetchCtx.Err()
		}
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	errChA := make(chan error, 1)
	go func() {
		_, _, err := rc.EnsureLoaded(ctxA, "github", "list_issues", h, time.Minute, fetcher)
		errChA <- err
	}()

	<-started

	// Caller B coalesces onto the same in-flight fetch with a healthy context.
	ctxB, cancelB := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelB()
	type resB struct {
		val any
		err error
	}
	resChB := make(chan resB, 1)
	go func() {
		val, _, err := rc.EnsureLoadedShared(ctxB, "github", "list_issues", map[string]any{"q": "shared"}, time.Minute, fetcher)
		resChB <- resB{val: val, err: err}
	}()

	// Give Caller B a moment to join the singleflight, then cancel Caller A.
	time.Sleep(15 * time.Millisecond)
	cancelA()

	// Caller A must return context.Canceled promptly BEFORE release is closed.
	select {
	case errA := <-errChA:
		if !errors.Is(errA, context.Canceled) {
			t.Fatalf("Caller A error = %v, want context.Canceled", errA)
		}
	case <-time.After(time.Second):
		t.Fatalf("Caller A did not return promptly after cancellation")
	}

	// Unblock fetcher: Caller B must succeed without being poisoned by Caller A's cancellation!
	close(release)
	select {
	case b := <-resChB:
		if b.err != nil {
			t.Fatalf("Caller B poisoned by Caller A cancellation: %v", b.err)
		}
		if b.val.(map[string]any)["status"] != "ok" {
			t.Fatalf("unexpected Caller B value: %#v", b.val)
		}
	case <-time.After(time.Second):
		t.Fatalf("Caller B timed out")
	}
	if fetchCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 coalesced fetch, got %d", fetchCalls.Load())
	}
}

func TestResponseCacheConcurrentMixedOperationsRace(t *testing.T) {
	t.Parallel()

	rc := NewResponseCache(WithMaxEntries(16))
	ctx := context.Background()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				srv := fmt.Sprintf("srv%d", (id+i)%4)
				args := map[string]any{"k": (id*7 + i) % 24}
				h, _ := CanonicalArgsKey(args)
				if i%2 == 0 {
					v, _, err := rc.EnsureLoaded(ctx, srv, "list", h, time.Minute, func(context.Context) (any, error) {
						return map[string]any{"v": i}, nil
					})
					if err == nil {
						v.(map[string]any)["mut"] = id
					}
				} else {
					_, _, _ = rc.EnsureLoadedShared(ctx, srv, "list", args, time.Minute, func(context.Context) (any, error) {
						return map[string]any{"v": i}, nil
					})
				}
				if i%17 == 0 {
					rc.InvalidateServer(srv)
				}
				if i%29 == 0 {
					_ = rc.Stats()
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestStackCanonicalDigestDifferentialParity(t *testing.T) {
	t.Parallel()

	cases := []map[string]any{
		nil,
		{},
		{"repo": "core-platform"},
		{"repo": "core-platform", "state": "open", "priority": "P0", "limit": 25},
		{"z": true, "a": false, "m": nil, "n": int64(-9007199254740991)},
		{"i32": int32(-42), "u": uint(77), "u64": uint64(18446744073709551615), "f": 3.141592653589793},
		{"zero": 0.0, "negZero": math.Copysign(0, -1), "tiny": 1e-7, "huge": 1e22},
		{"smallFloat": 1e-6, "justBelowSci": 1e20, "neg": -0.000125},
		{"html": "<script>a&b</script>", "quote": `say "hi"`, "slash": `c:\tmp`, "ctrl": "line1\nline2\t\x01"},
		{"uri": "skill://sre-playbooks/auth-service/SKILL.md", "channel": "#ops-prod"},
		{"unicode": "Transcrição de áudio", "k": "v"},
		{"k1": "v1", "k2": "v2", "k3": "v3", "k4": "v4", "k5": "v5"}, // >4 keys fallback
		{"long": strings.Repeat("a", 300)},                          // >256B fallback
		{"nested": map[string]any{"b": 2, "a": 1}, "arr": []any{1, "two", true}},
	}

	for i, args := range cases {
		var raw []byte
		var err error
		if len(args) == 0 {
			raw = []byte("{}")
		} else {
			raw, err = json.Marshal(args)
			if err != nil {
				t.Fatalf("case %d stdlib json.Marshal: %v", i, err)
			}
		}
		wantDigest := sha256.Sum256(raw)
		wantHex := hex.EncodeToString(wantDigest[:])

		gotDigest, err := canonicalArgsDigest(args)
		if err != nil {
			t.Fatalf("case %d canonicalArgsDigest: %v", i, err)
		}
		if gotDigest != wantDigest {
			t.Fatalf("case %d digest mismatch for %#v:\ngot:  %x\nwant: %x (json=%s)", i, args, gotDigest, wantDigest, raw)
		}

		gotHex, err := CanonicalArgsKey(args)
		if err != nil {
			t.Fatalf("case %d CanonicalArgsKey: %v", i, err)
		}
		if gotHex != wantHex {
			t.Fatalf("case %d hex mismatch: got %q, want %q", i, gotHex, wantHex)
		}
	}

	// Error cases (NaN, Inf, unmarshalable chan) must return errors rather than silently encoding.
	for i, bad := range []map[string]any{
		{"nan": math.NaN()},
		{"inf": math.Inf(1)},
		{"ch": make(chan int)},
	} {
		if _, err := canonicalArgsDigest(bad); err == nil {
			t.Fatalf("bad case %d expected error, got nil", i)
		}
	}
}

func TestResponseCachePeekSharedStatsExpiryAndInterop(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curTime = curTime.Add(d)
		mu.Unlock()
	}

	rc := NewResponseCache(WithClock(clock))
	ctx := context.Background()
	args := map[string]any{"repo": "core-platform", "limit": 25}

	// Cold miss via PeekShared must NOT increment Misses or Hits.
	if v, ok := rc.PeekShared("github", "list_issues", args); ok || v != nil {
		t.Fatalf("expected cold PeekShared miss, got (%v, %v)", v, ok)
	}
	if st := rc.Stats(); st.Hits != 0 || st.Misses != 0 {
		t.Fatalf("PeekShared miss must not alter counters, got %+v", st)
	}

	// Unhashable args via PeekShared returns (nil, false) without incrementing Misses.
	if v, ok := rc.PeekShared("github", "list_issues", map[string]any{"fn": func() {}}); ok || v != nil {
		t.Fatalf("expected unhashable PeekShared miss, got (%v, %v)", v, ok)
	}
	if st := rc.Stats(); st.Hits != 0 || st.Misses != 0 {
		t.Fatalf("unhashable PeekShared must not alter counters, got %+v", st)
	}

	// Populate via EnsureLoaded (using CanonicalArgsKey) and hit via PeekShared!
	argsHash, err := CanonicalArgsKey(args)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"items": []any{"i1", "i2"}}
	_, hit1, err := rc.EnsureLoaded(ctx, "github", "list_issues", argsHash, 30*time.Second, func(context.Context) (any, error) {
		return payload, nil
	})
	if err != nil || hit1 {
		t.Fatalf("EnsureLoaded seed: hit=%v err=%v", hit1, err)
	}

	// PeekShared hits the exact same entry populated by EnsureLoaded without cloning, incrementing Hits.
	peeked, ok := rc.PeekShared("github", "list_issues", args)
	if !ok {
		t.Fatalf("expected PeekShared hit for EnsureLoaded-populated key")
	}
	if fmt.Sprintf("%p", peeked) != fmt.Sprintf("%p", payload) {
		t.Fatalf("PeekShared must return shared immutable value without deep-cloning")
	}
	if st := rc.Stats(); st.Hits != 1 || st.Misses != 1 {
		t.Fatalf("expected Hits=1 Misses=1 after PeekShared hit, got %+v", st)
	}

	// Expiry: PeekShared returns (nil, false) without incrementing Misses.
	advance(31 * time.Second)
	if v, ok := rc.PeekShared("github", "list_issues", args); ok || v != nil {
		t.Fatalf("expected expired PeekShared miss, got (%v, %v)", v, ok)
	}
	if st := rc.Stats(); st.Hits != 1 || st.Misses != 1 {
		t.Fatalf("expired PeekShared must not alter counters, got %+v", st)
	}
}
