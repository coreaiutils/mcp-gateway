package cache

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	segjson "github.com/segmentio/encoding/json"
	"golang.org/x/sync/singleflight"
)

const (
	// DefaultMaxEntries is the default upper bound on cached entries across all servers.
	DefaultMaxEntries = 1000

	// emptyArgsHash is the precomputed SHA-256 hex digest of "{}".
	emptyArgsHash = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

	// maxTailExpirySweep bounds expired-tail cleanup per insert to guarantee O(1) amortized inserts.
	maxTailExpirySweep = 16

	// maxPooledArgsBuf caps pooled JSON serialization buffers to avoid retaining huge slices.
	maxPooledArgsBuf = 16 * 1024

	// maxStackArgsKeys is the maximum map size eligible for the 0-alloc stack canonical JSON encoder.
	maxStackArgsKeys = 4

	// stackArgsBufSize caps stack-encoded canonical JSON length before falling back to pooled encoding.
	stackArgsBufSize = 256
)

// emptyArgsDigest is the precomputed SHA-256 raw digest of "{}".
var emptyArgsDigest = sha256.Sum256([]byte("{}"))

var canonicalBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 256)
		return &b
	},
}

// CacheStats reports operational counters and occupancy of ResponseCache.
type CacheStats struct {
	Hits          int64 `json:"hits"`
	Misses        int64 `json:"misses"`
	Evictions     int64 `json:"evictions"`
	Entries       int   `json:"entries"`
	ActiveServers int   `json:"active_servers"`
}

// Option configures a ResponseCache.
type Option func(*ResponseCache)

// WithClock overrides the time source used for TTL evaluation (useful for deterministic tests).
func WithClock(now func() time.Time) Option {
	return func(c *ResponseCache) {
		if now != nil {
			c.now = now
		}
	}
}

// WithMaxEntries bounds the total number of cached entries across all servers.
// Values <= 0 fall back to DefaultMaxEntries (1000).
func WithMaxEntries(n int) Option {
	return func(c *ResponseCache) {
		if n <= 0 {
			c.maxEntries = DefaultMaxEntries
			return
		}
		c.maxEntries = n
	}
}

// lowerHexLUT maps ASCII bytes to their lowercase hex nibble (0..15), or 0xff if invalid.
var lowerHexLUT = func() [256]byte {
	var t [256]byte
	for i := range t {
		t[i] = 0xff
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = c - '0'
	}
	for c := byte('a'); c <= 'f'; c++ {
		t[c] = c - 'a' + 10
	}
	return t
}()

// digestKey is a compact 48-byte map key for canonical SHA-256 args digests
// (shared seamlessly across EnsureLoadedShared, PeekShared, and CanonicalArgsKey EnsureLoaded).
type digestKey struct {
	tool   string
	digest [sha256.Size]byte
}

// rawKey is a compact 32-byte fallback key for non-SHA-256 argsHash strings passed to EnsureLoaded.
type rawKey struct {
	tool    string
	rawHash string
}

type serverEntries struct {
	byDigest map[digestKey]*cacheEntry
	byRaw    map[rawKey]*cacheEntry
}

func (se *serverEntries) count() int {
	return len(se.byDigest) + len(se.byRaw)
}

type cacheEntry struct {
	server    string
	tool      string
	digest    [sha256.Size]byte
	rawHash   string
	hasDigest bool
	val       any
	loadedAt  time.Time
	expiresAt time.Time
	prev      *cacheEntry // closer to lruHead (MRU)
	next      *cacheEntry // closer to lruTail (LRU)
	accessed  atomic.Bool
}

type loadResult struct {
	val any
	hit bool
}

// ResponseCache is a thread-safe, TTL-bound, singleflight-deduplicated in-memory cache
// for read-only MCP tool responses keyed by (server, tool, canonicalArgsHash).
type ResponseCache struct {
	mu           sync.RWMutex
	servers      map[string]*serverEntries
	serverGen    map[string]uint64
	allGen       uint64
	maxEntries   int
	totalEntries int
	lruHead      *cacheEntry // MRU
	lruTail      *cacheEntry // LRU

	sf  singleflight.Group
	now func() time.Time

	// Cache-line padded atomic counters to prevent false sharing across read hits and misses.
	_         [64]byte
	hits      atomic.Int64
	_         [56]byte
	misses    atomic.Int64
	_         [56]byte
	evictions atomic.Int64
	_         [56]byte
}

// NewResponseCache initializes a new ResponseCache.
func NewResponseCache(opts ...Option) *ResponseCache {
	c := &ResponseCache{
		servers:    make(map[string]*serverEntries),
		serverGen:  make(map[string]uint64),
		maxEntries: DefaultMaxEntries,
		now:        time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.maxEntries <= 0 {
		c.maxEntries = DefaultMaxEntries
	}
	return c
}

type argPair struct {
	k string
	v any
}

// canonicalArgsDigest computes the deterministic SHA-256 digest of args without
// heap allocations for empty maps and small maps (<= 4 primitive ASCII entries).
// Output is guaranteed byte-for-byte identical to encoding/json.Marshal + sha256.Sum256.
func canonicalArgsDigest(args map[string]any) ([sha256.Size]byte, error) {
	n := len(args)
	if n == 0 {
		return emptyArgsDigest, nil
	}
	if n == 1 {
		if sum, ok := tryStackCanonicalDigest1(args); ok {
			return sum, nil
		}
	} else if n <= maxStackArgsKeys {
		if sum, ok := tryStackCanonicalDigest(args, n); ok {
			return sum, nil
		}
	}

	bp := canonicalBufPool.Get().(*[]byte)
	buf, err := segjson.Append((*bp)[:0], args, segjson.EscapeHTML|segjson.SortMapKeys)
	if err != nil {
		if cap(buf) <= maxPooledArgsBuf {
			*bp = buf[:0]
			canonicalBufPool.Put(bp)
		}
		return [sha256.Size]byte{}, fmt.Errorf("cache: marshal canonical args: %w", err)
	}
	sum := sha256.Sum256(buf)
	if cap(buf) <= maxPooledArgsBuf {
		*bp = buf[:0]
		canonicalBufPool.Put(bp)
	}
	return sum, nil
}

// tryStackCanonicalDigest1 handles single-key maps without allocating or zeroing a pair array.
func tryStackCanonicalDigest1(args map[string]any) ([sha256.Size]byte, bool) {
	var k string
	var v any
	for key, val := range args {
		k, v = key, val
	}
	var stackBuf [stackArgsBufSize]byte
	stackBuf[0] = '{'
	pos, ok := appendSafeJSONString(&stackBuf, 1, k)
	if !ok || pos >= stackArgsBufSize {
		return [sha256.Size]byte{}, false
	}
	stackBuf[pos] = ':'
	pos++
	pos, ok = appendSafeJSONPrimitive(&stackBuf, pos, v)
	if !ok || pos >= stackArgsBufSize {
		return [sha256.Size]byte{}, false
	}
	stackBuf[pos] = '}'
	pos++
	return sha256.Sum256(stackBuf[:pos]), true
}

func tryStackCanonicalDigest(args map[string]any, n int) ([sha256.Size]byte, bool) {
	var pairs [maxStackArgsKeys]argPair
	idx := 0
	for k, v := range args {
		pairs[idx] = argPair{k: k, v: v}
		idx++
	}
	// Insertion sort on stack (<= 4 elements -> at most 6 string compares, 0 allocs).
	for i := 1; i < n; i++ {
		p := pairs[i]
		j := i - 1
		for j >= 0 && pairs[j].k > p.k {
			pairs[j+1] = pairs[j]
			j--
		}
		pairs[j+1] = p
	}

	var stackBuf [stackArgsBufSize]byte
	pos := 0
	stackBuf[pos] = '{'
	pos++

	for i := 0; i < n; i++ {
		if i > 0 {
			if pos >= stackArgsBufSize {
				return [sha256.Size]byte{}, false
			}
			stackBuf[pos] = ','
			pos++
		}
		var ok bool
		pos, ok = appendSafeJSONString(&stackBuf, pos, pairs[i].k)
		if !ok || pos >= stackArgsBufSize {
			return [sha256.Size]byte{}, false
		}
		stackBuf[pos] = ':'
		pos++
		pos, ok = appendSafeJSONPrimitive(&stackBuf, pos, pairs[i].v)
		if !ok {
			return [sha256.Size]byte{}, false
		}
	}

	if pos >= stackArgsBufSize {
		return [sha256.Size]byte{}, false
	}
	stackBuf[pos] = '}'
	pos++
	return sha256.Sum256(stackBuf[:pos]), true
}

// appendSafeJSONString writes a JSON-quoted string directly into buf[pos:] when s
// contains only printable ASCII requiring no JSON or HTML escaping. Returns ok=false
// on any escaping need or buffer overflow so the caller falls back cleanly.
func appendSafeJSONString(buf *[stackArgsBufSize]byte, pos int, s string) (int, bool) {
	if pos+len(s)+2 > stackArgsBufSize {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x80 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return 0, false
		}
	}
	buf[pos] = '"'
	pos++
	copy(buf[pos:], s)
	pos += len(s)
	buf[pos] = '"'
	pos++
	return pos, true
}

func appendSafeJSONPrimitive(buf *[stackArgsBufSize]byte, pos int, v any) (int, bool) {
	switch val := v.(type) {
	case nil:
		if pos+4 > stackArgsBufSize {
			return 0, false
		}
		copy(buf[pos:], "null")
		return pos + 4, true
	case string:
		return appendSafeJSONString(buf, pos, val)
	case bool:
		if val {
			if pos+4 > stackArgsBufSize {
				return 0, false
			}
			copy(buf[pos:], "true")
			return pos + 4, true
		}
		if pos+5 > stackArgsBufSize {
			return 0, false
		}
		copy(buf[pos:], "false")
		return pos + 5, true
	case int:
		return appendIntFixed(buf, pos, int64(val))
	case int64:
		return appendIntFixed(buf, pos, val)
	case int32:
		return appendIntFixed(buf, pos, int64(val))
	case uint:
		return appendUintFixed(buf, pos, uint64(val))
	case uint64:
		return appendUintFixed(buf, pos, val)
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return 0, false
		}
		abs := math.Abs(val)
		// Match encoding/json 'f' formatting range exactly; fall back for scientific notation.
		if abs != 0 && (abs < 1e-6 || abs >= 1e21) {
			return 0, false
		}
		var tmp [32]byte
		res := strconv.AppendFloat(tmp[:0], val, 'f', -1, 64)
		if pos+len(res) > stackArgsBufSize {
			return 0, false
		}
		copy(buf[pos:], res)
		return pos + len(res), true
	default:
		return 0, false
	}
}

func appendIntFixed(buf *[stackArgsBufSize]byte, pos int, v int64) (int, bool) {
	var tmp [24]byte
	res := strconv.AppendInt(tmp[:0], v, 10)
	if pos+len(res) > stackArgsBufSize {
		return 0, false
	}
	copy(buf[pos:], res)
	return pos + len(res), true
}

func appendUintFixed(buf *[stackArgsBufSize]byte, pos int, v uint64) (int, bool) {
	var tmp [24]byte
	res := strconv.AppendUint(tmp[:0], v, 10)
	if pos+len(res) > stackArgsBufSize {
		return 0, false
	}
	copy(buf[pos:], res)
	return pos + len(res), true
}

func decodeLowerHex32(s string) ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	if len(s) != sha256.Size*2 {
		return out, false
	}
	var bad byte
	for i := 0; i < sha256.Size; i++ {
		hi := lowerHexLUT[s[2*i]]
		lo := lowerHexLUT[s[2*i+1]]
		bad |= hi | lo
		out[i] = (hi << 4) | lo
	}
	if bad >= 16 {
		return [sha256.Size]byte{}, false
	}
	return out, true
}

// CanonicalArgsKey deterministically hashes tool arguments into a SHA-256 hex digest.
// Map keys are sorted lexicographically at every nesting level (matching encoding/json).
// nil and empty maps normalize identically to "{}".
func CanonicalArgsKey(args map[string]any) (string, error) {
	if len(args) == 0 {
		return emptyArgsHash, nil
	}
	sum, err := canonicalArgsDigest(args)
	if err != nil {
		return "", err
	}
	var hexBuf [sha256.Size * 2]byte
	hex.Encode(hexBuf[:], sum[:])
	return string(hexBuf[:]), nil
}

func sfCompositeKeyDigest(server, tool string, digest [sha256.Size]byte) string {
	b := make([]byte, 0, len(server)+len(tool)+sha256.Size+3)
	b = append(b, server...)
	b = append(b, 0)
	b = append(b, tool...)
	b = append(b, 0, 1)
	b = append(b, digest[:]...)
	return string(b)
}

func sfCompositeKeyRaw(server, tool, rawHash string) string {
	b := make([]byte, 0, len(server)+len(tool)+len(rawHash)+3)
	b = append(b, server...)
	b = append(b, 0)
	b = append(b, tool...)
	b = append(b, 0, 0)
	b = append(b, rawHash...)
	return string(b)
}

// PeekShared performs an O(1) cache lookup for (server, tool, args) without deep-cloning
// or invoking a fetcher. On a fresh hit it increments the hits counter and returns (val, true).
// On a miss, expiry, or unhashable args it returns (nil, false) without incrementing misses
// so callers can fall back to EnsureLoadedShared with accurate stats.
// Callers MUST NOT mutate the returned value.
func (c *ResponseCache) PeekShared(server, tool string, args map[string]any) (val any, ok bool) {
	digest, err := canonicalArgsDigest(args)
	if err != nil {
		return nil, false
	}
	dk := digestKey{tool: tool, digest: digest}
	now := c.now()

	c.mu.RLock()
	if se, existsSrv := c.servers[server]; existsSrv && se.byDigest != nil {
		if entry, exists := se.byDigest[dk]; exists && now.Before(entry.expiresAt) {
			if !entry.accessed.Load() {
				entry.accessed.Store(true)
			}
			cached := entry.val
			c.mu.RUnlock()
			c.hits.Add(1)
			return cached, true
		}
	}
	c.mu.RUnlock()
	return nil, false
}

// EnsureLoaded returns the cached value for (server, tool, argsHash) when fresh,
// or coordinates a singleflight fetch on a miss/expiry so N concurrent callers
// trigger exactly 1 upstream fetcher invocation.
// Returned values are defensively deep-copied so callers cannot mutate cached data.
func (c *ResponseCache) EnsureLoaded(
	ctx context.Context,
	server, tool, argsHash string,
	ttl time.Duration,
	fetcher func(context.Context) (any, error),
) (val any, hit bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if ttl <= 0 {
		c.misses.Add(1)
		fetched, err := fetcher(ctx)
		if err != nil {
			return nil, false, err
		}
		return fetched, false, nil
	}
	if digest, ok := decodeLowerHex32(argsHash); ok {
		return c.ensureLoadedDigest(ctx, server, tool, digest, ttl, fetcher, true)
	}
	return c.ensureLoadedRaw(ctx, server, tool, argsHash, ttl, fetcher, true)
}

// EnsureLoadedShared returns the cached immutable value for (server, tool, args)
// WITHOUT deep-cloning, for trusted read-only or copy-on-write callers.
// Callers MUST NOT mutate the returned value.
func (c *ResponseCache) EnsureLoadedShared(
	ctx context.Context,
	server, tool string,
	args map[string]any,
	ttl time.Duration,
	fetcher func(context.Context) (any, error),
) (val any, hit bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if ttl <= 0 {
		c.misses.Add(1)
		fetched, err := fetcher(ctx)
		if err != nil {
			return nil, false, err
		}
		return fetched, false, nil
	}
	digest, err := canonicalArgsDigest(args)
	if err != nil {
		return nil, false, err
	}
	return c.ensureLoadedDigest(ctx, server, tool, digest, ttl, fetcher, false)
}

func (c *ResponseCache) ensureLoadedDigest(
	ctx context.Context,
	server, tool string,
	digest [sha256.Size]byte,
	ttl time.Duration,
	fetcher func(context.Context) (any, error),
	cloneResult bool,
) (val any, hit bool, err error) {
	dk := digestKey{tool: tool, digest: digest}
	now := c.now()

	// Fast path: check fresh cache entry under read lock; never clone while holding RLock.
	c.mu.RLock()
	if se, ok := c.servers[server]; ok && se.byDigest != nil {
		if entry, exists := se.byDigest[dk]; exists && now.Before(entry.expiresAt) {
			if !entry.accessed.Load() {
				entry.accessed.Store(true)
			}
			cached := entry.val
			c.mu.RUnlock()
			c.hits.Add(1)
			if cloneResult {
				return cloneValue(cached), true, nil
			}
			return cached, true, nil
		}
	}
	c.mu.RUnlock()

	sfKey := sfCompositeKeyDigest(server, tool, digest)
	return c.slowFetch(ctx, server, sfKey, func(nowCheck time.Time) (any, bool) {
		if se, ok := c.servers[server]; ok && se.byDigest != nil {
			if existing, exists := se.byDigest[dk]; exists && nowCheck.Before(existing.expiresAt) {
				if !existing.accessed.Load() {
					existing.accessed.Store(true)
				}
				return existing.val, true
			}
		}
		return nil, false
	}, func(stored any, loadedAt time.Time) {
		c.insertDigestLocked(server, dk, stored, loadedAt, ttl)
	}, fetcher, cloneResult)
}

func (c *ResponseCache) ensureLoadedRaw(
	ctx context.Context,
	server, tool, rawHash string,
	ttl time.Duration,
	fetcher func(context.Context) (any, error),
	cloneResult bool,
) (val any, hit bool, err error) {
	rk := rawKey{tool: tool, rawHash: rawHash}
	now := c.now()

	c.mu.RLock()
	if se, ok := c.servers[server]; ok && se.byRaw != nil {
		if entry, exists := se.byRaw[rk]; exists && now.Before(entry.expiresAt) {
			if !entry.accessed.Load() {
				entry.accessed.Store(true)
			}
			cached := entry.val
			c.mu.RUnlock()
			c.hits.Add(1)
			if cloneResult {
				return cloneValue(cached), true, nil
			}
			return cached, true, nil
		}
	}
	c.mu.RUnlock()

	sfKey := sfCompositeKeyRaw(server, tool, rawHash)
	return c.slowFetch(ctx, server, sfKey, func(nowCheck time.Time) (any, bool) {
		if se, ok := c.servers[server]; ok && se.byRaw != nil {
			if existing, exists := se.byRaw[rk]; exists && nowCheck.Before(existing.expiresAt) {
				if !existing.accessed.Load() {
					existing.accessed.Store(true)
				}
				return existing.val, true
			}
		}
		return nil, false
	}, func(stored any, loadedAt time.Time) {
		c.insertRawLocked(server, rk, stored, loadedAt, ttl)
	}, fetcher, cloneResult)
}

func (c *ResponseCache) slowFetch(
	ctx context.Context,
	server, sfKey string,
	lookupRLocked func(time.Time) (any, bool),
	insertLocked func(any, time.Time),
	fetcher func(context.Context) (any, error),
	cloneResult bool,
) (val any, hit bool, err error) {
	// Detach caller cancellation so one canceled caller cannot poison coalesced healthy waiters;
	// each caller still observes its own ctx.Done() promptly in Share.
	fetchCtx := context.WithoutCancel(ctx)

	// Keyed by generation so a read that starts after an invalidation cannot join a fetch
	// that started before it.
	c.mu.RLock()
	genKey := binary.BigEndian.AppendUint64([]byte(sfKey), c.serverGen[server])
	genKey = binary.BigEndian.AppendUint64(genKey, c.allGen)
	c.mu.RUnlock()
	sfKey = string(genKey)

	doFetch := func() (loadResult, error) {
		nowCheck := c.now()
		c.mu.RLock()
		if cached, found := lookupRLocked(nowCheck); found {
			c.mu.RUnlock()
			c.hits.Add(1)
			return loadResult{val: cached, hit: true}, nil
		}
		sGen := c.serverGen[server]
		aGen := c.allGen
		c.mu.RUnlock()

		c.misses.Add(1)

		fetched, err := fetcher(fetchCtx)
		if err != nil {
			return loadResult{}, err
		}

		loadedAt := c.now()

		c.mu.Lock()
		if c.serverGen[server] == sGen && c.allGen == aGen {
			insertLocked(fetched, loadedAt)
		}
		c.mu.Unlock()

		return loadResult{val: fetched, hit: false}, nil
	}

	lr, err := Share(ctx, &c.sf, sfKey, doFetch)
	if err != nil {
		return nil, false, err
	}
	if cloneResult {
		// Independent copy per caller so coalesced waiters cannot mutate shared values.
		return cloneValue(lr.val), lr.hit, nil
	}
	return lr.val, lr.hit, nil
}

func (c *ResponseCache) pushFrontLocked(e *cacheEntry) {
	e.prev = nil
	e.next = c.lruHead
	if c.lruHead != nil {
		c.lruHead.prev = e
	} else {
		c.lruTail = e
	}
	c.lruHead = e
}

func (c *ResponseCache) unlinkLocked(e *cacheEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		c.lruHead = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		c.lruTail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (c *ResponseCache) moveToFrontLocked(e *cacheEntry) {
	if c.lruHead == e {
		return
	}
	c.unlinkLocked(e)
	c.pushFrontLocked(e)
}

func (c *ResponseCache) removeEntryLocked(e *cacheEntry) {
	c.unlinkLocked(e)
	if se, ok := c.servers[e.server]; ok {
		if e.hasDigest {
			delete(se.byDigest, digestKey{tool: e.tool, digest: e.digest})
		} else {
			delete(se.byRaw, rawKey{tool: e.tool, rawHash: e.rawHash})
		}
		if se.count() == 0 {
			delete(c.servers, e.server)
		}
	}
	c.totalEntries--
}

func (c *ResponseCache) sweepTailAndEvictLocked(loadedAt time.Time) {
	var swept int64
	for swept < maxTailExpirySweep && c.lruTail != nil && !loadedAt.Before(c.lruTail.expiresAt) {
		c.removeEntryLocked(c.lruTail)
		swept++
	}
	if swept > 0 {
		c.evictions.Add(swept)
	}
}

func (c *ResponseCache) evictToCapacityLocked(loadedAt time.Time) {
	var evicted int64
	for c.totalEntries >= c.maxEntries && c.lruTail != nil {
		cand := c.lruTail
		if !loadedAt.Before(cand.expiresAt) {
			c.removeEntryLocked(cand)
			evicted++
			continue
		}
		if cand.accessed.Load() {
			cand.accessed.Store(false)
			c.moveToFrontLocked(cand)
			continue
		}
		c.removeEntryLocked(cand)
		evicted++
	}
	if evicted > 0 {
		c.evictions.Add(evicted)
	}
}

func (c *ResponseCache) insertDigestLocked(server string, dk digestKey, stored any, loadedAt time.Time, ttl time.Duration) {
	c.sweepTailAndEvictLocked(loadedAt)

	if se, ok := c.servers[server]; ok && se.byDigest != nil {
		if old, exists := se.byDigest[dk]; exists {
			if !loadedAt.Before(old.expiresAt) {
				c.evictions.Add(1)
			}
			c.unlinkLocked(old)
			e := &cacheEntry{
				server:    server,
				tool:      dk.tool,
				digest:    dk.digest,
				hasDigest: true,
				val:       stored,
				loadedAt:  loadedAt,
				expiresAt: loadedAt.Add(ttl),
			}
			se.byDigest[dk] = e
			c.pushFrontLocked(e)
			return
		}
	}

	c.evictToCapacityLocked(loadedAt)

	se, ok := c.servers[server]
	if !ok {
		se = &serverEntries{}
		c.servers[server] = se
	}
	if se.byDigest == nil {
		se.byDigest = make(map[digestKey]*cacheEntry)
	}
	e := &cacheEntry{
		server:    server,
		tool:      dk.tool,
		digest:    dk.digest,
		hasDigest: true,
		val:       stored,
		loadedAt:  loadedAt,
		expiresAt: loadedAt.Add(ttl),
	}
	se.byDigest[dk] = e
	c.pushFrontLocked(e)
	c.totalEntries++
}

func (c *ResponseCache) insertRawLocked(server string, rk rawKey, stored any, loadedAt time.Time, ttl time.Duration) {
	c.sweepTailAndEvictLocked(loadedAt)

	if se, ok := c.servers[server]; ok && se.byRaw != nil {
		if old, exists := se.byRaw[rk]; exists {
			if !loadedAt.Before(old.expiresAt) {
				c.evictions.Add(1)
			}
			c.unlinkLocked(old)
			e := &cacheEntry{
				server:    server,
				tool:      rk.tool,
				rawHash:   rk.rawHash,
				val:       stored,
				loadedAt:  loadedAt,
				expiresAt: loadedAt.Add(ttl),
			}
			se.byRaw[rk] = e
			c.pushFrontLocked(e)
			return
		}
	}

	c.evictToCapacityLocked(loadedAt)

	se, ok := c.servers[server]
	if !ok {
		se = &serverEntries{}
		c.servers[server] = se
	}
	if se.byRaw == nil {
		se.byRaw = make(map[rawKey]*cacheEntry)
	}
	e := &cacheEntry{
		server:    server,
		tool:      rk.tool,
		rawHash:   rk.rawHash,
		val:       stored,
		loadedAt:  loadedAt,
		expiresAt: loadedAt.Add(ttl),
	}
	se.byRaw[rk] = e
	c.pushFrontLocked(e)
	c.totalEntries++
}

// InvalidateServer evicts all cached entries belonging to server while preserving
// all other servers untouched. Returns the number of evicted entries.
func (c *ResponseCache) InvalidateServer(server string) int {
	c.mu.Lock()
	c.serverGen[server]++
	var evicted int
	if se, ok := c.servers[server]; ok {
		evicted = se.count()
		for _, entry := range se.byDigest {
			c.unlinkLocked(entry)
		}
		for _, entry := range se.byRaw {
			c.unlinkLocked(entry)
		}
		delete(c.servers, server)
		c.totalEntries -= evicted
		c.evictions.Add(int64(evicted))
	}
	c.mu.Unlock()
	return evicted
}

// InvalidateAll evicts every cached entry across all servers.
// Returns the total number of evicted entries.
func (c *ResponseCache) InvalidateAll() int {
	c.mu.Lock()
	c.allGen++
	evicted := c.totalEntries
	for server := range c.servers {
		c.serverGen[server]++
	}
	clear(c.servers)
	c.lruHead = nil
	c.lruTail = nil
	c.totalEntries = 0
	if evicted > 0 {
		c.evictions.Add(int64(evicted))
	}
	c.mu.Unlock()
	return evicted
}

// Stats returns a point-in-time snapshot of cache counters and occupancy.
func (c *ResponseCache) Stats() CacheStats {
	c.mu.RLock()
	activeServers := len(c.servers)
	entries := c.totalEntries
	c.mu.RUnlock()

	return CacheStats{
		Hits:          c.hits.Load(),
		Misses:        c.misses.Load(),
		Evictions:     c.evictions.Load(),
		Entries:       entries,
		ActiveServers: activeServers,
	}
}

func cloneMap(val map[string]any) map[string]any {
	if val == nil {
		return nil
	}
	cp := make(map[string]any, len(val))
	for k, elem := range val {
		switch v := elem.(type) {
		case string, int, int64, float64, bool, nil:
			cp[k] = elem
		case map[string]any:
			if v != nil {
				cp[k] = cloneMap(v)
			}
		case []any:
			if v != nil {
				cp[k] = cloneSlice(v)
			}
		default:
			cp[k] = cloneValue(elem)
		}
	}
	return cp
}

func cloneSlice(val []any) []any {
	if val == nil {
		return nil
	}
	cp := make([]any, len(val))
	for i, elem := range val {
		switch v := elem.(type) {
		case string, int, int64, float64, bool, nil:
			cp[i] = elem
		case map[string]any:
			if v != nil {
				cp[i] = cloneMap(v)
			}
		case []any:
			if v != nil {
				cp[i] = cloneSlice(v)
			}
		default:
			cp[i] = cloneValue(elem)
		}
	}
	return cp
}

func cloneValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		if val == nil {
			return nil
		}
		return cloneMap(val)
	case []any:
		if val == nil {
			return nil
		}
		return cloneSlice(val)
	case []map[string]any:
		if val == nil {
			return nil
		}
		cp := make([]map[string]any, len(val))
		for i, elem := range val {
			if elem != nil {
				cp[i] = cloneMap(elem)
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
	case []byte:
		if val == nil {
			return nil
		}
		cp := make([]byte, len(val))
		copy(cp, val)
		return cp
	default:
		return val
	}
}

// Share runs fetch once for all concurrent callers that use the same key.
// The caller whose fetch runs may have less time than the others or be cancelled.
// When that stops the fetch, the others try again under their own ctx.
func Share[T any](ctx context.Context, sf *singleflight.Group, key string, fetch func() (T, error)) (T, error) {
	var zero T
	for {
		ours := false
		ch := sf.DoChan(key, func() (any, error) {
			ours = true
			return fetch()
		})
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case res := <-ch:
			if res.Err == nil {
				return res.Val.(T), nil
			}
			stopped := errors.Is(res.Err, context.DeadlineExceeded) || errors.Is(res.Err, context.Canceled)
			if ours || !stopped || ctx.Err() != nil {
				return zero, res.Err
			}
		}
	}
}
