package index

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	segjson "github.com/segmentio/encoding/json"
)

const (
	bm25K1             = 1.5
	bm25K1Plus1        = bm25K1 + 1.0
	bm25B              = 0.75
	maxStubProps       = 8
	maxStubDescRunes   = 120
	maxStubEnumDisplay = 4
	// maxFullHitBytes is the largest catalog JSON of a tool that SearchHit.Truncate keeps whole.
	maxFullHitBytes       = 1000
	maxTruncatedDescRunes = 200
)

// ToolEntry represents a single indexed upstream MCP tool with auto-classified
// read-only metadata and a compact TypeScript-style invocation stub.
type ToolEntry struct {
	Server      string         `json:"server"`
	Name        string         `json:"name"`
	FullName    string         `json:"full_name"` // "server.tool"
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
	ReadOnly    bool           `json:"read_only"`
	Destructive bool           `json:"destructive"`
	TSStub      string         `json:"ts_stub"`

	catalogBytes int // JSON size of the tool in a classic catalog.
}

// ResourceEntry represents a single indexed upstream MCP resource.
type ResourceEntry struct {
	Server      string `json:"server"`
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mime_type,omitempty"`
}

// SearchHit is a ranked tool or resource returned by Index.Search.
type SearchHit struct {
	Kind        string         `json:"kind"` // "tool" | "resource"
	Score       float64        `json:"score"`
	Server      string         `json:"server"`
	Name        string         `json:"name"`
	FullName    string         `json:"full_name,omitempty"`
	Description string         `json:"description"`
	ReadOnly    bool           `json:"read_only,omitempty"`
	Destructive bool           `json:"destructive,omitempty"`
	TSStub      string         `json:"ts_stub,omitempty"`
	URI         string         `json:"uri,omitempty"`
	MimeType    string         `json:"mime_type,omitempty"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
	Truncated   bool           `json:"truncated,omitzero"`

	catalogBytes int
}

// Truncate drops the schema and shortens the description of a large tool, and reports whether
// it did. A few large tools would otherwise fill the context that search_tools exists to save.
func (h *SearchHit) Truncate() bool {
	if h.catalogBytes <= maxFullHitBytes {
		return false
	}
	h.Description = compactDescription(h.Description, maxTruncatedDescRunes)
	h.InputSchema = nil
	h.Truncated = true
	return true
}

// IndexStats reports counts of indexed servers, tools, and resources.
type IndexStats struct {
	Servers   int `json:"servers"`
	Tools     int `json:"tools"`
	Resources int `json:"resources"`
}

type posting struct {
	docID int32
	tf    float64
}

type indexedDoc struct {
	kind        string // "tool" | "resource"
	server      string
	serverLower string
	name        string
	tool        ToolEntry
	resource    ResourceEntry
	docLen      float64
	bm25Norm    float64
}

type toolAnnotationMeta struct {
	readOnlyHint    bool
	destructiveHint bool
}

type classicToolPayload struct {
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Name        string         `json:"name"`
}

type searchScratch struct {
	scores      []float64
	touched     []int32
	termMatch   []uint32
	termGen     uint32
	prefBestTF  []float64
	prefBestIDF []float64
	prefTouched []int32
	topK        []int32
}

func (sc *searchScratch) ensureSize(n int) {
	if cap(sc.scores) < n {
		sc.scores = make([]float64, n)
		sc.termMatch = make([]uint32, n)
		sc.prefBestTF = make([]float64, n)
		sc.prefBestIDF = make([]float64, n)
		sc.termGen = 0
		return
	}
	prev := len(sc.scores)
	sc.scores = sc.scores[:n]
	sc.termMatch = sc.termMatch[:n]
	sc.prefBestTF = sc.prefBestTF[:n]
	sc.prefBestIDF = sc.prefBestIDF[:n]
	if n > prev {
		clear(sc.scores[prev:n])
		clear(sc.termMatch[prev:n])
	}
}

func (sc *searchScratch) nextGen() uint32 {
	sc.termGen++
	if sc.termGen == 0 {
		clear(sc.termMatch[:cap(sc.termMatch)])
		sc.termGen = 1
	}
	return sc.termGen
}

// Index is a thread-safe, zero-SQLite, pure-Go BM25 index of upstream MCP tools
// and resources with PT-BR/EN diacritic stripping and TypeScript stub generation.
type Index struct {
	mu                sync.RWMutex
	toolsByServer     map[string][]ToolEntry
	toolLookup        map[string]map[string]ToolEntry          // server -> normalized tool name -> ToolEntry
	toolAnnotations   map[string]map[string]toolAnnotationMeta // server -> normalized tool name -> raw MCP annotations
	resourcesByServer map[string][]ResourceEntry
	resourcesByURI    map[string]ResourceEntry       // O(1) lookup by URI
	readOnlyOverrides map[string]map[string]struct{} // server -> normalized tool name -> force read-only
	mutatingOverrides map[string]map[string]struct{} // server -> normalized tool name -> force mutating (highest priority)
	overrideGen       uint64

	serverSchemaBytes    map[string]int
	totalSchemaElemBytes int
	totalToolCount       int
	classicSchemaBytes   atomic.Int64
	cachedStats          atomic.Pointer[IndexStats]

	version atomic.Uint64

	docs                []indexedDoc
	postings            map[string][]posting
	idf                 map[string]float64
	vocab               []string
	docsByServerLower   map[string][]int32
	docsByNameLower     map[string][]int32
	docsByFullNameLower map[string][]int32
	avgLen              float64
	dirty               bool

	scratchPool sync.Pool
}

// New constructs an empty thread-safe Index.
func New() *Index {
	idx := &Index{
		toolsByServer:     make(map[string][]ToolEntry),
		toolLookup:        make(map[string]map[string]ToolEntry),
		toolAnnotations:   make(map[string]map[string]toolAnnotationMeta),
		resourcesByServer: make(map[string][]ResourceEntry),
		resourcesByURI:    make(map[string]ResourceEntry),
		readOnlyOverrides: make(map[string]map[string]struct{}),
		mutatingOverrides: make(map[string]map[string]struct{}),
		serverSchemaBytes: make(map[string]int),
	}
	idx.scratchPool = sync.Pool{
		New: func() any {
			return &searchScratch{}
		},
	}
	idx.cachedStats.Store(&IndexStats{})
	return idx
}

// Version returns a monotonically increasing counter incremented on any index mutation.
func (idx *Index) Version() uint64 {
	return idx.version.Load()
}

// ClassicSchemaBytes returns the O(1) precomputed JSON byte length of the classic
// tool catalog payload (matching EstimateTokenFootprint's JSON array format).
// Returns 0 when no tools are indexed.
func (idx *Index) ClassicSchemaBytes() int {
	return int(idx.classicSchemaBytes.Load())
}

func (idx *Index) updateClassicSchemaBytesLocked() {
	if idx.totalToolCount <= 0 {
		idx.classicSchemaBytes.Store(0)
	} else {
		// JSON array "[elem0,elem1,...]" has 2 brackets + (N-1) commas = N + 1 framing bytes.
		idx.classicSchemaBytes.Store(int64(1 + idx.totalToolCount + idx.totalSchemaElemBytes))
	}
	idx.refreshStatsLocked()
}

func (idx *Index) refreshStatsLocked() {
	toolsCount := 0
	resourcesCount := 0
	serverCount := len(idx.toolsByServer)
	for _, list := range idx.toolsByServer {
		toolsCount += len(list)
	}
	for s, list := range idx.resourcesByServer {
		resourcesCount += len(list)
		if _, inTools := idx.toolsByServer[s]; !inTools {
			serverCount++
		}
	}
	idx.cachedStats.Store(&IndexStats{
		Servers:   serverCount,
		Tools:     toolsCount,
		Resources: resourcesCount,
	})
}

// computeServerSchemaElemBytes also records the size of each entry in its catalogBytes.
func computeServerSchemaElemBytes(entries []ToolEntry) int {
	if len(entries) == 0 {
		return 0
	}
	buf := make([]byte, 0, 512)
	total := 0
	for i := range entries {
		t := &entries[i]
		payload := classicToolPayload{
			Description: t.Description,
			InputSchema: t.InputSchema,
			Name:        t.FullName,
		}
		var err error
		buf, err = segjson.Append(buf[:0], payload, segjson.EscapeHTML|segjson.SortMapKeys)
		if err == nil {
			t.catalogBytes = len(buf)
			total += len(buf)
		}
	}
	return total
}

func buildToolOverrideSet(server string, names []string) map[string]struct{} {
	if len(names) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(names))
	for _, t := range names {
		norm := normalizeToolName(server, t)
		if norm != "" {
			set[strings.ToLower(norm)] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

func (idx *Index) reclassifyServerLocked(srvName string) {
	entries, ok := idx.toolsByServer[srvName]
	if !ok {
		return
	}
	roOverrides := idx.readOnlyOverrides[srvName]
	mutOverrides := idx.mutatingOverrides[srvName]
	annMap := idx.toolAnnotations[srvName]
	lookup := idx.toolLookup[srvName]
	for i := range entries {
		var meta toolAnnotationMeta
		if annMap != nil {
			meta = annMap[entries[i].Name]
		}
		ro, dest := classifyTool(entries[i].Name, meta, roOverrides, mutOverrides)
		entries[i].ReadOnly = ro
		entries[i].Destructive = dest
		entries[i].TSStub = generateTSStub(entries[i])
		if lookup != nil {
			lookup[entries[i].Name] = entries[i]
		}
	}
	idx.toolsByServer[srvName] = entries
}

// ConfigureFromManifest applies per-server read_only_tools and mutating_tools overrides
// from m and cleanly re-classifies all already-indexed tools from scratch.
func (idx *Index) ConfigureFromManifest(m *manifest.Manifest) {
	if m == nil {
		return
	}

	newRO := make(map[string]map[string]struct{}, len(m.UpstreamServers))
	newMut := make(map[string]map[string]struct{}, len(m.UpstreamServers))
	for srvName, srv := range m.UpstreamServers {
		if srv == nil {
			continue
		}
		if set := buildToolOverrideSet(srvName, srv.ReadOnlyTools); set != nil {
			newRO[srvName] = set
		}
		if set := buildToolOverrideSet(srvName, srv.MutatingTools); set != nil {
			newMut[srvName] = set
		}
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()

	idx.readOnlyOverrides = newRO
	idx.mutatingOverrides = newMut
	idx.overrideGen++

	// Re-classify all already-indexed tools from their original annotations + new overrides.
	for srvName := range idx.toolsByServer {
		idx.reclassifyServerLocked(srvName)
	}
	idx.dirty = true
	idx.version.Add(1)
}

// SetServerReadOnlyTools configures explicit read-only tool overrides for server
// and re-classifies its already-indexed tools from scratch.
func (idx *Index) SetServerReadOnlyTools(server string, readOnlyTools []string) {
	set := buildToolOverrideSet(server, readOnlyTools)

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if set != nil {
		idx.readOnlyOverrides[server] = set
	} else {
		delete(idx.readOnlyOverrides, server)
	}
	idx.overrideGen++

	if _, ok := idx.toolsByServer[server]; ok {
		idx.reclassifyServerLocked(server)
		idx.dirty = true
		idx.version.Add(1)
	}
}

// SetServerMutatingTools configures explicit mutating tool overrides for server
// (highest priority, overriding annotations and heuristics) and re-classifies
// its already-indexed tools from scratch.
func (idx *Index) SetServerMutatingTools(server string, mutatingTools []string) {
	set := buildToolOverrideSet(server, mutatingTools)

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if set != nil {
		idx.mutatingOverrides[server] = set
	} else {
		delete(idx.mutatingOverrides, server)
	}
	idx.overrideGen++

	if _, ok := idx.toolsByServer[server]; ok {
		idx.reclassifyServerLocked(server)
		idx.dirty = true
		idx.version.Add(1)
	}
}

// UpsertServerTools replaces the indexed tool list for server, auto-classifying
// read-only/destructive hints and generating crisp TypeScript invocation stubs.
// Heavy work (schema conversion, classification, stub generation, sorting, and
// classic schema byte tallying) runs outside the write lock.
func (idx *Index) UpsertServerTools(server string, tools []*mcp.Tool) {
	// Snapshot immutable override maps under short read lock.
	idx.mu.RLock()
	roOverrides := idx.readOnlyOverrides[server]
	mutOverrides := idx.mutatingOverrides[server]
	ovGen := idx.overrideGen
	idx.mu.RUnlock()

	entries := make([]ToolEntry, 0, len(tools))
	lookup := make(map[string]ToolEntry, len(tools))
	annMap := make(map[string]toolAnnotationMeta, len(tools))

	for _, t := range tools {
		if t == nil || strings.TrimSpace(t.Name) == "" {
			continue
		}
		name := normalizeToolName(server, t.Name)
		schema := schemaToMap(t.InputSchema)
		meta := extractToolAnnotationMeta(t)
		readOnly, destructive := classifyTool(name, meta, roOverrides, mutOverrides)

		entry := ToolEntry{
			Server:      server,
			Name:        name,
			FullName:    server + "." + name,
			Description: strings.TrimSpace(t.Description),
			InputSchema: schema,
			ReadOnly:    readOnly,
			Destructive: destructive,
		}
		entry.TSStub = generateTSStub(entry)

		entries = append(entries, entry)
		lookup[name] = entry
		annMap[name] = meta
	}

	slices.SortFunc(entries, func(a, b ToolEntry) int {
		return strings.Compare(a.Name, b.Name)
	})

	newElemBytes := computeServerSchemaElemBytes(entries)

	idx.mu.Lock()
	defer idx.mu.Unlock()

	oldCount := len(idx.toolsByServer[server])
	oldBytes := idx.serverSchemaBytes[server]
	idx.totalToolCount += len(entries) - oldCount
	idx.totalSchemaElemBytes += newElemBytes - oldBytes

	if len(entries) == 0 {
		delete(idx.toolsByServer, server)
		delete(idx.toolLookup, server)
		delete(idx.toolAnnotations, server)
		delete(idx.serverSchemaBytes, server)
	} else {
		idx.toolsByServer[server] = entries
		idx.toolLookup[server] = lookup
		idx.toolAnnotations[server] = annMap
		idx.serverSchemaBytes[server] = newElemBytes
		if idx.overrideGen != ovGen {
			idx.reclassifyServerLocked(server)
		}
	}
	idx.updateClassicSchemaBytesLocked()
	idx.dirty = true
	idx.version.Add(1)
}

// UpsertServerResources replaces the indexed resource list for server.
func (idx *Index) UpsertServerResources(server string, resources []*mcp.Resource) {
	entries := make([]ResourceEntry, 0, len(resources))
	for _, r := range resources {
		if r == nil || strings.TrimSpace(r.URI) == "" {
			continue
		}
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = r.URI
		}
		entries = append(entries, ResourceEntry{
			Server:      server,
			URI:         r.URI,
			Name:        name,
			Description: strings.TrimSpace(r.Description),
			MimeType:    strings.TrimSpace(r.MIMEType),
		})
	}

	slices.SortFunc(entries, func(a, b ResourceEntry) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.URI, b.URI)
	})

	idx.mu.Lock()
	defer idx.mu.Unlock()

	for _, old := range idx.resourcesByServer[server] {
		if cur, ok := idx.resourcesByURI[old.URI]; ok && cur.Server == server {
			delete(idx.resourcesByURI, old.URI)
		}
	}

	if len(entries) == 0 {
		delete(idx.resourcesByServer, server)
	} else {
		idx.resourcesByServer[server] = entries
		for _, r := range entries {
			idx.resourcesByURI[r.URI] = r
		}
	}
	idx.refreshStatsLocked()
	idx.dirty = true
	idx.version.Add(1)
}

// RemoveServer removes all indexed tools and resources belonging to server.
func (idx *Index) RemoveServer(server string) {
	idx.mu.Lock()
	defer idx.mu.Unlock()

	oldCount := len(idx.toolsByServer[server])
	oldBytes := idx.serverSchemaBytes[server]
	idx.totalToolCount -= oldCount
	idx.totalSchemaElemBytes -= oldBytes

	delete(idx.toolsByServer, server)
	delete(idx.toolLookup, server)
	delete(idx.toolAnnotations, server)
	delete(idx.serverSchemaBytes, server)

	for _, old := range idx.resourcesByServer[server] {
		if cur, ok := idx.resourcesByURI[old.URI]; ok && cur.Server == server {
			delete(idx.resourcesByURI, old.URI)
		}
	}
	delete(idx.resourcesByServer, server)

	idx.updateClassicSchemaBytesLocked()
	idx.dirty = true
	idx.version.Add(1)
}

// GetTool looks up a single tool by server and tool name (accepting bare
// "list_issues", "github__list_issues", and "github.list_issues" forms).
func (idx *Index) GetTool(server, tool string) (ToolEntry, bool) {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	byTool, ok := idx.toolLookup[server]
	if !ok {
		return ToolEntry{}, false
	}
	if entry, found := byTool[tool]; found {
		return entry, true
	}
	norm := normalizeToolName(server, tool)
	if entry, found := byTool[norm]; found {
		return entry, true
	}
	return ToolEntry{}, false
}

// ClosestTools returns up to limit tool names of server, starting with the most similar to name.
func (idx *Index) ClosestTools(server, name string, limit int) []string {
	type candidate struct {
		name  string
		score float64
	}
	want := letterPairs(normalizeToolName(server, name))
	tools := idx.ListServerTools(server)
	candidates := make([]candidate, len(tools))
	for i, t := range tools {
		have := letterPairs(t.Name)
		common := 0
		for pair := range want {
			if have[pair] {
				common++
			}
		}
		candidates[i] = candidate{t.Name, 2 * float64(common) / float64(max(1, len(want)+len(have)))}
	}
	slices.SortStableFunc(candidates, func(a, b candidate) int { return cmp.Compare(b.score, a.score) })

	names := make([]string, 0, limit)
	for _, c := range candidates[:min(limit, len(candidates))] {
		names = append(names, c.name)
	}
	return names
}

// letterPairs returns the pairs of adjacent letters in s, ignoring case and separators.
func letterPairs(s string) map[string]bool {
	s = strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(s))
	pairs := make(map[string]bool, len(s))
	for i := range len(s) - 1 {
		pairs[s[i:i+2]] = true
	}
	return pairs
}

// FindByFullName returns the tool of one of servers whose full name ("server.tool") is fullName.
func (idx *Index) FindByFullName(servers []string, fullName string) (SearchHit, bool) {
	for _, server := range servers {
		if entry, ok := idx.GetTool(server, fullName); ok && strings.EqualFold(entry.FullName, fullName) {
			return toolToSearchHit(entry, 1.0), true
		}
	}
	return SearchHit{}, false
}

// GetResourceByURI performs an O(1) lookup for an indexed upstream resource by URI.
func (idx *Index) GetResourceByURI(uri string) (ResourceEntry, bool) {
	idx.mu.RLock()
	entry, ok := idx.resourcesByURI[uri]
	idx.mu.RUnlock()
	return entry, ok
}

// ListServers returns sorted server names currently represented in the index.
func (idx *Index) ListServers() []string {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	seen := make(map[string]struct{}, len(idx.toolsByServer)+len(idx.resourcesByServer))
	for s := range idx.toolsByServer {
		seen[s] = struct{}{}
	}
	for s := range idx.resourcesByServer {
		seen[s] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ListServerTools returns a defensive copy of all indexed tools for server.
func (idx *Index) ListServerTools(server string) []ToolEntry {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	src := idx.toolsByServer[server]
	if len(src) == 0 {
		return nil
	}
	out := make([]ToolEntry, len(src))
	copy(out, src)
	return out
}

// AllTools returns all indexed tools across all servers in deterministic order.
func (idx *Index) AllTools() []ToolEntry {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	servers := make([]string, 0, len(idx.toolsByServer))
	total := 0
	for s, list := range idx.toolsByServer {
		servers = append(servers, s)
		total += len(list)
	}
	if total == 0 {
		return nil
	}
	sort.Strings(servers)

	out := make([]ToolEntry, 0, total)
	for _, s := range servers {
		out = append(out, idx.toolsByServer[s]...)
	}
	return out
}

// AllResources returns all indexed resources across all servers in deterministic order.
func (idx *Index) AllResources() []ResourceEntry {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	servers := make([]string, 0, len(idx.resourcesByServer))
	total := 0
	for s, list := range idx.resourcesByServer {
		servers = append(servers, s)
		total += len(list)
	}
	if total == 0 {
		return nil
	}
	sort.Strings(servers)

	out := make([]ResourceEntry, 0, total)
	for _, s := range servers {
		out = append(out, idx.resourcesByServer[s]...)
	}
	return out
}

// Stats returns counts of distinct indexed servers, tools, and resources in O(1).
func (idx *Index) Stats() IndexStats {
	if st := idx.cachedStats.Load(); st != nil {
		return *st
	}
	return IndexStats{}
}

// Search ranks indexed tools and resources using pure-Go Okapi BM25 with Unicode
// case-folding and PT-BR/EN diacritic stripping. An empty or "*" query lists top
// entries deterministically (optionally filtered by serverFilter).
func (idx *Index) Search(query, serverFilter string, limit int) []SearchHit {
	return idx.SearchFiltered(query, serverFilter, limit, true)
}

// SearchFiltered ranks indexed tools (and optionally resources when includeResources
// is true) using an inverted Okapi BM25 index with deterministic binary-search prefix
// fallback, Unicode case-folding, and PT-BR/EN diacritic stripping.
func (idx *Index) SearchFiltered(query, server string, limit int, includeResources bool) []SearchHit {
	if limit <= 0 {
		limit = 10
	}

	idx.ensureBuilt()

	idx.mu.RLock()
	defer idx.mu.RUnlock()

	nDocs := len(idx.docs)
	if nDocs == 0 {
		return nil
	}

	srvFilter := strings.ToLower(strings.TrimSpace(server))
	qTrim := strings.TrimSpace(query)

	// Browse mode: empty query or "*" returns entries in deterministic order.
	if qTrim == "" || qTrim == "*" {
		hits := make([]SearchHit, 0, min(limit, nDocs))
		for i := range idx.docs {
			doc := &idx.docs[i]
			if !includeResources && doc.kind != "tool" {
				continue
			}
			if srvFilter != "" && doc.serverLower != srvFilter {
				continue
			}
			hits = append(hits, docToSearchHit(doc, 1.0))
			if len(hits) >= limit {
				break
			}
		}
		return hits
	}

	var qStack [16]string
	qTokens := tokenizeAppend(qStack[:0], qTrim)
	if len(qTokens) == 0 {
		return nil
	}

	// Deduplicate query tokens while preserving order (avoid map allocation for small queries).
	var uniqueQ []string
	if len(qTokens) <= 16 {
		uniqueQ = qTokens[:0]
		for _, qt := range qTokens {
			dup := false
			for _, u := range uniqueQ {
				if u == qt {
					dup = true
					break
				}
			}
			if !dup {
				uniqueQ = append(uniqueQ, qt)
			}
		}
	} else {
		seenQ := make(map[string]struct{}, len(qTokens))
		uniqueQ = make([]string, 0, len(qTokens))
		for _, qt := range qTokens {
			if _, ok := seenQ[qt]; !ok {
				seenQ[qt] = struct{}{}
				uniqueQ = append(uniqueQ, qt)
			}
		}
	}

	sc := idx.scratchPool.Get().(*searchScratch)
	sc.ensureSize(nDocs)
	defer func() {
		for _, docID := range sc.touched {
			sc.scores[docID] = 0
		}
		sc.touched = sc.touched[:0]
		sc.prefTouched = sc.prefTouched[:0]
		idx.scratchPool.Put(sc)
	}()

	docs := idx.docs
	scores := sc.scores
	termMatch := sc.termMatch

	for _, qt := range uniqueQ {
		exactGen := sc.nextGen()

		// 1. Exact inverted-index postings lookup.
		if plist := idx.postings[qt]; len(plist) > 0 {
			idf := idx.idf[qt]
			for _, p := range plist {
				docID := p.docID
				doc := &docs[docID]
				if !includeResources && doc.kind != "tool" {
					continue
				}
				if srvFilter != "" && doc.serverLower != srvFilter {
					continue
				}
				termMatch[docID] = exactGen
				add := idf * ((p.tf * bm25K1Plus1) / (p.tf + doc.bm25Norm))
				if scores[docID] == 0 {
					sc.touched = append(sc.touched, docID)
				}
				scores[docID] += add
			}
		}

		// 2. Deterministic prefix fallback for partial/inflected tokens (len >= 3):
		//    (a) indexed terms that are proper prefixes of qt (len(term) >= 4)
		//    (b) indexed terms starting with qt via O(log V) binary search on sorted vocab
		if len(qt) >= 3 {
			prefGen := sc.nextGen()
			considerPrefixTerm := func(term string) {
				plist := idx.postings[term]
				if len(plist) == 0 {
					return
				}
				idf := idx.idf[term]
				for _, p := range plist {
					docID := p.docID
					if termMatch[docID] == exactGen {
						continue
					}
					doc := &docs[docID]
					if !includeResources && doc.kind != "tool" {
						continue
					}
					if srvFilter != "" && doc.serverLower != srvFilter {
						continue
					}
					discTF := p.tf * 0.75
					if termMatch[docID] != prefGen {
						termMatch[docID] = prefGen
						sc.prefBestTF[docID] = discTF
						sc.prefBestIDF[docID] = idf
						sc.prefTouched = append(sc.prefTouched, docID)
					} else if discTF > sc.prefBestTF[docID] || (discTF == sc.prefBestTF[docID] && idf > sc.prefBestIDF[docID]) {
						sc.prefBestTF[docID] = discTF
						sc.prefBestIDF[docID] = idf
					}
				}
			}

			// (a) Shorter vocabulary terms of length >= 4 that are prefixes of qt.
			for l := 4; l < len(qt); l++ {
				considerPrefixTerm(qt[:l])
			}

			// (b) Vocabulary terms starting with qt (strictly longer than qt; exact qt already scored).
			start := sort.SearchStrings(idx.vocab, qt)
			for i := start; i < len(idx.vocab); i++ {
				term := idx.vocab[i]
				if !strings.HasPrefix(term, qt) {
					break
				}
				if term == qt {
					continue
				}
				considerPrefixTerm(term)
			}

			for _, docID := range sc.prefTouched {
				tf := sc.prefBestTF[docID]
				idf := sc.prefBestIDF[docID]
				doc := &docs[docID]
				add := idf * ((tf * bm25K1Plus1) / (tf + doc.bm25Norm))
				if scores[docID] == 0 {
					sc.touched = append(sc.touched, docID)
				}
				scores[docID] += add
			}
			sc.prefTouched = sc.prefTouched[:0]
		}
	}

	// 3. Hoisted exact server / name / full_name boost via O(1) lookup maps.
	normQ := normalizeText(qTrim)
	boostGen := sc.nextGen()
	applyBoost := func(docIDs []int32, boost float64) {
		for _, docID := range docIDs {
			if termMatch[docID] == boostGen {
				continue
			}
			doc := &docs[docID]
			if !includeResources && doc.kind != "tool" {
				continue
			}
			if srvFilter != "" && doc.serverLower != srvFilter {
				continue
			}
			termMatch[docID] = boostGen
			if scores[docID] == 0 {
				sc.touched = append(sc.touched, docID)
			}
			scores[docID] += boost
		}
	}
	if ids := idx.docsByServerLower[normQ]; len(ids) > 0 {
		applyBoost(ids, 2.0)
	}
	if ids := idx.docsByNameLower[normQ]; len(ids) > 0 {
		applyBoost(ids, 2.0)
	}
	if ids := idx.docsByFullNameLower[normQ]; len(ids) > 0 {
		applyBoost(ids, 3.0)
	}

	if len(sc.touched) == 0 {
		return nil
	}

	// Better-than comparator: returns true if doc a ranks strictly ahead of doc b.
	better := func(a, b int32) bool {
		sa, sb := scores[a], scores[b]
		if sa != sb {
			return sa > sb
		}
		da, db := &docs[a], &docs[b]
		if da.server != db.server {
			return da.server < db.server
		}
		return da.name < db.name
	}

	var topIDs []int32
	if len(sc.touched) > limit*2 && limit <= 128 {
		// O(M log K) min-heap partial top-K selection avoids full O(M log M) sort on broad queries.
		if cap(sc.topK) < limit {
			sc.topK = make([]int32, limit)
		} else {
			sc.topK = sc.topK[:limit]
		}
		heap := sc.topK
		copy(heap, sc.touched[:limit])
		siftDown := func(i int) {
			for {
				l := 2*i + 1
				if l >= limit {
					return
				}
				worst := l
				if r := l + 1; r < limit && better(heap[worst], heap[r]) {
					worst = r
				}
				if !better(heap[i], heap[worst]) {
					return
				}
				heap[i], heap[worst] = heap[worst], heap[i]
				i = worst
			}
		}
		for i := limit/2 - 1; i >= 0; i-- {
			siftDown(i)
		}
		for _, docID := range sc.touched[limit:] {
			// Fast rejection: single float compare avoids tie-break checks on ~95% of candidates.
			if scores[docID] < scores[heap[0]] {
				continue
			}
			if better(docID, heap[0]) {
				heap[0] = docID
				siftDown(0)
			}
		}
		slices.SortFunc(heap, func(a, b int32) int {
			if better(a, b) {
				return -1
			}
			if better(b, a) {
				return 1
			}
			return 0
		})
		topIDs = heap
	} else {
		slices.SortFunc(sc.touched, func(a, b int32) int {
			if better(a, b) {
				return -1
			}
			if better(b, a) {
				return 1
			}
			return 0
		})
		topIDs = sc.touched[:min(limit, len(sc.touched))]
	}

	hits := make([]SearchHit, len(topIDs))
	for i, docID := range topIDs {
		hits[i] = docToSearchHit(&docs[docID], scores[docID])
	}
	return hits
}

func (idx *Index) ensureBuilt() {
	idx.mu.RLock()
	dirty := idx.dirty
	idx.mu.RUnlock()
	if !dirty {
		return
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()
	if !idx.dirty {
		return
	}

	// Deterministic server order and precomputed capacity.
	srvSet := make(map[string]struct{}, len(idx.toolsByServer)+len(idx.resourcesByServer))
	totalDocs := 0
	for s, list := range idx.toolsByServer {
		srvSet[s] = struct{}{}
		totalDocs += len(list)
	}
	for s, list := range idx.resourcesByServer {
		srvSet[s] = struct{}{}
		totalDocs += len(list)
	}
	servers := make([]string, 0, len(srvSet))
	for s := range srvSet {
		servers = append(servers, s)
	}
	sort.Strings(servers)

	docs := make([]indexedDoc, 0, totalDocs)
	postings := make(map[string][]posting, totalDocs*4)
	docsByServerLower := make(map[string][]int32, len(servers))
	docsByNameLower := make(map[string][]int32, totalDocs)
	docsByFullNameLower := make(map[string][]int32, totalDocs)
	tfScratch := make(map[string]float64, 32)
	var totalLen float64

	for _, s := range servers {
		sLower := strings.ToLower(s)
		for _, tool := range idx.toolsByServer[s] {
			clear(tfScratch)
			dLen := fillToolTermFreqs(tool, tfScratch)
			docID := int32(len(docs))
			for tok, w := range tfScratch {
				postings[tok] = append(postings[tok], posting{docID: docID, tf: w})
			}
			totalLen += dLen
			docs = append(docs, indexedDoc{
				kind:        "tool",
				server:      tool.Server,
				serverLower: sLower,
				name:        tool.Name,
				tool:        tool,
				docLen:      dLen,
			})
			docsByServerLower[sLower] = append(docsByServerLower[sLower], docID)
			nLower := strings.ToLower(tool.Name)
			docsByNameLower[nLower] = append(docsByNameLower[nLower], docID)
			fnLower := strings.ToLower(tool.FullName)
			docsByFullNameLower[fnLower] = append(docsByFullNameLower[fnLower], docID)
		}
		for _, res := range idx.resourcesByServer[s] {
			clear(tfScratch)
			dLen := fillResourceTermFreqs(res, tfScratch)
			docID := int32(len(docs))
			for tok, w := range tfScratch {
				postings[tok] = append(postings[tok], posting{docID: docID, tf: w})
			}
			totalLen += dLen
			docs = append(docs, indexedDoc{
				kind:        "resource",
				server:      res.Server,
				serverLower: sLower,
				name:        res.Name,
				resource:    res,
				docLen:      dLen,
			})
			docsByServerLower[sLower] = append(docsByServerLower[sLower], docID)
			nLower := strings.ToLower(res.Name)
			docsByNameLower[nLower] = append(docsByNameLower[nLower], docID)
		}
	}

	var avgLen float64
	if len(docs) > 0 {
		avgLen = totalLen / float64(len(docs))
	}
	normAvgLen := avgLen
	if normAvgLen <= 0 {
		normAvgLen = 1.0
	}
	for i := range docs {
		docs[i].bm25Norm = bm25K1 * (1.0 - bm25B + bm25B*(docs[i].docLen/normAvgLen))
	}

	nDocsF := float64(len(docs))
	vocab := make([]string, 0, len(postings))
	idf := make(map[string]float64, len(postings))
	for tok, plist := range postings {
		vocab = append(vocab, tok)
		df := float64(len(plist))
		idf[tok] = math.Log(1.0 + (nDocsF-df+0.5)/(df+0.5))
	}
	slices.Sort(vocab)

	idx.docs = docs
	idx.postings = postings
	idx.idf = idf
	idx.vocab = vocab
	idx.docsByServerLower = docsByServerLower
	idx.docsByNameLower = docsByNameLower
	idx.docsByFullNameLower = docsByFullNameLower
	idx.avgLen = avgLen
	idx.dirty = false
}

func fillToolTermFreqs(t ToolEntry, tf map[string]float64) float64 {
	var tokBuf [32]string
	addWeighted := func(s string, weight float64) {
		for _, tok := range tokenizeAppend(tokBuf[:0], s) {
			tf[tok] += weight
		}
	}
	addWeighted(t.Server, 3.0)
	addWeighted(t.Name, 3.0)
	addWeighted(t.Description, 2.0)
	if t.InputSchema != nil {
		if props, ok := t.InputSchema["properties"].(map[string]any); ok {
			for propName, propVal := range props {
				addWeighted(propName, 1.0)
				if pm, ok := propVal.(map[string]any); ok {
					if desc, ok := pm["description"].(string); ok {
						addWeighted(desc, 0.5)
					}
				}
			}
		}
	}

	var docLen float64
	for _, w := range tf {
		docLen += w
	}
	return docLen
}

func fillResourceTermFreqs(r ResourceEntry, tf map[string]float64) float64 {
	var tokBuf [32]string
	addWeighted := func(s string, weight float64) {
		for _, tok := range tokenizeAppend(tokBuf[:0], s) {
			tf[tok] += weight
		}
	}
	addWeighted(r.Server, 3.0)
	addWeighted(r.Name, 3.0)
	addWeighted(r.URI, 1.5)
	addWeighted(r.Description, 2.0)

	var docLen float64
	for _, w := range tf {
		docLen += w
	}
	return docLen
}

func toolToSearchHit(t ToolEntry, score float64) SearchHit {
	return SearchHit{
		Kind:         "tool",
		Score:        score,
		Server:       t.Server,
		Name:         t.Name,
		FullName:     t.FullName,
		Description:  t.Description,
		ReadOnly:     t.ReadOnly,
		Destructive:  t.Destructive,
		TSStub:       t.TSStub,
		InputSchema:  t.InputSchema,
		catalogBytes: t.catalogBytes,
	}
}

func docToSearchHit(doc *indexedDoc, score float64) SearchHit {
	if doc.kind == "tool" {
		return toolToSearchHit(doc.tool, score)
	}
	r := doc.resource
	return SearchHit{
		Kind:        "resource",
		Score:       score,
		Server:      r.Server,
		Name:        r.Name,
		Description: r.Description,
		URI:         r.URI,
		MimeType:    r.MimeType,
	}
}

// BuildSearchToolsDescription returns the strictly O(1) tool description for search_tools.
// Combined with BuildExecuteDescription, total schema overhead stays fixed and compact
// regardless of whether 5 or 5,000 upstream tools are indexed.
func BuildSearchToolsDescription() string {
	return "Find upstream MCP tools and resources before calling execute. " +
		"Returns TS stubs (server.tool({params}) // [read-only|mutating]) and URIs. " +
		"Query \"*\" to browse, or a full tool name for its complete schema."
}

// BuildExecuteDescription returns the strictly O(1) tool description for execute.
// Combined with BuildSearchToolsDescription, total schema overhead stays strictly O(1).
func BuildExecuteDescription() string {
	return "Run sandboxed JS calling upstream tools via mcp.<server>.<tool>(args), mcp.call(server, tool, args), " +
		"or concurrent mcp.parallel([{call, args}]); add {settled: true} to get {ok, value|error} per call. Read resources via resources.read(server, uri) and blobs via " +
		"blobs.read(path) / blobs.readJSON(path). Filter/aggregate in JS and return compact JSON; large outputs offload to blobs. " +
		"Set dry_run: true to preview mutations."
}

var (
	readPrefixes = []string{
		"list_", "get_", "search_", "describe_", "audit_",
		"read_", "fetch_", "find_", "show_", "inspect_",
		"ping_", "health_", "count_", "check_", "view_",
	}
	readExactNames = map[string]bool{
		"list": true, "get": true, "search": true,
		"describe": true, "audit": true, "read": true, "fetch": true,
		"find": true, "show": true, "inspect": true, "lookup": true,
		"look": true, "status": true, "doctor": true, "info": true,
		"health": true, "ping": true, "whoami": true,
	}
	readSuffixes = []string{
		"_list", "_get", "_info", "_status", "_doctor", "_search", "_inspect", "_audit", "_health",
	}
	writePrefixes = []string{
		"create_", "update_", "delete_", "remove_", "post_", "put_",
		"patch_", "send_", "set_", "add_", "insert_", "drop_",
		"write_", "exec_", "run_", "trigger_", "publish_", "archive_",
		"close_", "merge_", "assign_", "cancel_", "revoke_", "submit_",
		"edit_", "apply_", "discard_",
	}
	mutatingVerbTokens = map[string]bool{
		"create": true, "delete": true, "remove": true, "update": true,
		"set": true, "put": true, "post": true, "write": true,
		"reset": true, "clear": true, "drop": true, "run": true,
		"exec": true, "execute": true, "apply": true, "import": true,
		"export": true, "render": true, "send": true, "trim": true,
		"merge": true, "add": true, "edit": true, "modify": true,
		"kill": true, "stop": true, "start": true, "restart": true,
		"promote": true, "drain": true,
	}
)

func extractToolAnnotationMeta(tool *mcp.Tool) toolAnnotationMeta {
	if tool == nil || tool.Annotations == nil {
		return toolAnnotationMeta{}
	}
	return toolAnnotationMeta{
		readOnlyHint:    tool.Annotations.ReadOnlyHint,
		destructiveHint: tool.Annotations.DestructiveHint != nil && *tool.Annotations.DestructiveHint,
	}
}

func extractToolNameTokens(raw string) []string {
	tokens := make([]string, 0, 4)
	tokStart := -1
	hasUpper := false
	prevLower := false

	flush := func(end int) {
		if tokStart < 0 {
			return
		}
		n := end - tokStart
		if n > 0 {
			if !hasUpper {
				tokens = append(tokens, raw[tokStart:end])
			} else {
				var stackBuf [64]byte
				var dst []byte
				if n <= len(stackBuf) {
					dst = stackBuf[:n]
				} else {
					dst = make([]byte, n)
				}
				for j := 0; j < n; j++ {
					b := raw[tokStart+j]
					if b >= 'A' && b <= 'Z' {
						b += 'a' - 'A'
					}
					dst[j] = b
				}
				tokens = append(tokens, string(dst))
			}
		}
		tokStart = -1
		hasUpper = false
	}

	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b >= 0x80 {
			return extractToolNameTokensUnicode(raw)
		}
		if b >= 'a' && b <= 'z' {
			if tokStart < 0 {
				tokStart = i
			}
			prevLower = true
		} else if b >= 'A' && b <= 'Z' {
			if prevLower {
				flush(i)
			}
			if tokStart < 0 {
				tokStart = i
			}
			hasUpper = true
			prevLower = false
		} else if b >= '0' && b <= '9' {
			if tokStart < 0 {
				tokStart = i
			}
			prevLower = false
		} else {
			flush(i)
			prevLower = false
		}
	}
	flush(len(raw))
	return tokens
}

func extractToolNameTokensUnicode(raw string) []string {
	tokens := make([]string, 0, 4)
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	var prevLower bool
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			isUpper := unicode.IsUpper(r)
			if isUpper && prevLower {
				flush()
			}
			lr := unicode.ToLower(r)
			cur.WriteRune(lr)
			prevLower = !isUpper && unicode.IsLetter(r)
		} else {
			flush()
			prevLower = false
		}
	}
	flush()
	return tokens
}

func classifyTool(normName string, meta toolAnnotationMeta, readOnlyOverrides, mutatingOverrides map[string]struct{}) (readOnly, destructive bool) {
	destructive = meta.destructiveHint
	lowerName := strings.ToLower(normName)

	// Highest priority: explicit mutating_tools override forces ReadOnly = false.
	if mutatingOverrides != nil {
		if _, ok := mutatingOverrides[lowerName]; ok {
			return false, destructive
		}
	}

	if readOnlyOverrides != nil {
		if _, ok := readOnlyOverrides[lowerName]; ok {
			return true, destructive
		}
	}

	if meta.readOnlyHint {
		return true, destructive
	}
	if destructive {
		return false, true
	}

	rawBase := normName
	if idx := strings.LastIndex(rawBase, "/"); idx >= 0 {
		rawBase = rawBase[idx+1:]
	}
	if idx := strings.LastIndex(rawBase, ":"); idx >= 0 {
		rawBase = rawBase[idx+1:]
	}

	tokens := extractToolNameTokens(rawBase)
	if len(tokens) == 0 {
		return false, destructive
	}
	for _, tok := range tokens {
		if mutatingVerbTokens[tok] {
			return false, destructive
		}
	}

	base := strings.Join(tokens, "_")
	for _, wp := range writePrefixes {
		if strings.HasPrefix(base, wp) {
			return false, destructive
		}
	}
	if readExactNames[base] {
		return true, destructive
	}
	for _, rp := range readPrefixes {
		if strings.HasPrefix(base, rp) {
			return true, destructive
		}
	}
	for _, rs := range readSuffixes {
		if strings.HasSuffix(base, rs) {
			return true, destructive
		}
	}
	return false, destructive
}

// normalizeToolName strips leading "server__" or "server." prefixes consistently.
func normalizeToolName(server, raw string) string {
	s := strings.TrimSpace(raw)
	if server != "" {
		n := len(server)
		if len(s) > n+2 && strings.EqualFold(s[:n], server) && s[n] == '_' && s[n+1] == '_' {
			s = s[n+2:]
		} else if len(s) > n+1 && strings.EqualFold(s[:n], server) && s[n] == '.' {
			s = s[n+1:]
		}
	}
	return s
}

func generateTSStub(entry ToolEntry) string {
	var b strings.Builder
	b.Grow(len(entry.FullName) + len(entry.Description) + 32)
	b.WriteString(entry.FullName)
	b.WriteByte('(')

	if entry.InputSchema != nil {
		if props, ok := entry.InputSchema["properties"].(map[string]any); ok && len(props) > 0 {
			reqSet := extractRequiredSet(entry.InputSchema)

			reqKeys := make([]string, 0, len(reqSet))
			optKeys := make([]string, 0, len(props))
			for k := range props {
				if reqSet[k] {
					reqKeys = append(reqKeys, k)
				} else {
					optKeys = append(optKeys, k)
				}
			}
			sort.Strings(reqKeys)
			sort.Strings(optKeys)
			ordered := append(reqKeys, optKeys...)

			b.WriteByte('{')
			shown := len(ordered)
			truncated := false
			if shown > maxStubProps {
				shown = maxStubProps
				truncated = true
			}
			for i := 0; i < shown; i++ {
				if i > 0 {
					b.WriteString(", ")
				}
				k := ordered[i]
				b.WriteString(k)
				if !reqSet[k] {
					b.WriteByte('?')
				}
				b.WriteString(": ")
				b.WriteString(jsonSchemaToTSType(props[k]))
			}
			if truncated {
				b.WriteString(fmt.Sprintf(", ...+%d", len(ordered)-shown))
			}
			b.WriteByte('}')
		}
	}

	b.WriteString(") // ")
	switch {
	case entry.ReadOnly:
		b.WriteString("[read-only]")
	case entry.Destructive:
		b.WriteString("[destructive]")
	default:
		b.WriteString("[mutating]")
	}

	if desc := compactDescription(entry.Description, maxStubDescRunes); desc != "" {
		b.WriteByte(' ')
		b.WriteString(desc)
	}
	return b.String()
}

func extractRequiredSet(schema map[string]any) map[string]bool {
	req := make(map[string]bool)
	switch raw := schema["required"].(type) {
	case []any:
		for _, item := range raw {
			if s, ok := item.(string); ok && s != "" {
				req[s] = true
			}
		}
	case []string:
		for _, s := range raw {
			if s != "" {
				req[s] = true
			}
		}
	}
	return req
}

func jsonSchemaToTSType(prop any) string {
	pm, ok := prop.(map[string]any)
	if !ok {
		return "any"
	}
	if enumRaw, ok := pm["enum"].([]any); ok && len(enumRaw) > 0 {
		limit := min(len(enumRaw), maxStubEnumDisplay)
		parts := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			if s, ok := enumRaw[i].(string); ok {
				parts = append(parts, fmt.Sprintf("%q", s))
			} else {
				parts = append(parts, fmt.Sprint(enumRaw[i]))
			}
		}
		res := strings.Join(parts, " | ")
		if len(enumRaw) > limit {
			res += " | ..."
		}
		return res
	}
	typ, _ := pm["type"].(string)
	switch typ {
	case "string":
		return "string"
	case "integer", "number":
		return "number"
	case "boolean":
		return "boolean"
	case "object":
		return "object"
	case "array":
		if items, ok := pm["items"]; ok {
			itemType := jsonSchemaToTSType(items)
			if strings.Contains(itemType, " ") {
				return "(" + itemType + ")[]"
			}
			return itemType + "[]"
		}
		return "any[]"
	default:
		return "any"
	}
}

func compactDescription(desc string, maxRunes int) string {
	s := strings.Join(strings.Fields(strings.TrimSpace(desc)), " ")
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return strings.TrimRight(string(runes[:maxRunes-3]), " ,;:") + "..."
}

func schemaToMap(schema any) map[string]any {
	if schema == nil {
		return nil
	}
	switch v := schema.(type) {
	case map[string]any:
		return v
	case json.RawMessage:
		var m map[string]any
		if segjson.Unmarshal(v, &m) == nil {
			return m
		}
	case []byte:
		var m map[string]any
		if segjson.Unmarshal(v, &m) == nil {
			return m
		}
	default:
		b, err := segjson.Marshal(v)
		if err != nil {
			return nil
		}
		var m map[string]any
		if segjson.Unmarshal(b, &m) == nil {
			return m
		}
	}
	return nil
}

// tokenize splits text into normalized lowercase ASCII-folded tokens,
// stripping PT-BR/EN diacritics (including unicode.Mn combining marks) and
// splitting camelCase / snake_case / punctuation boundaries.
func tokenize(s string) []string {
	if len(s) == 0 {
		return nil
	}
	tokens := tokenizeAppend(make([]string, 0, min(len(s)/4+1, 16)), s)
	if len(tokens) == 0 {
		return nil
	}
	return tokens
}

func appendTokenASCII(dst []string, s string, start, end int, hasUpper bool) []string {
	n := end - start
	if n < 2 && !(n == 1 && s[start] >= '0' && s[start] <= '9') {
		return dst
	}
	if !hasUpper {
		return append(dst, s[start:end])
	}
	var stackBuf [64]byte
	var buf []byte
	if n <= len(stackBuf) {
		buf = stackBuf[:n]
	} else {
		buf = make([]byte, n)
	}
	for j := 0; j < n; j++ {
		c := s[start+j]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[j] = c
	}
	return append(dst, string(buf))
}

// tokenizeAppend appends normalized tokens from s onto dst, allowing callers
// to supply a stack-backed slice for zero-allocation query tokenization.
func tokenizeAppend(dst []string, s string) []string {
	if len(s) == 0 {
		return dst
	}

	startLen := len(dst)
	tokStart := -1
	hasUpper := false
	prevLower := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return tokenizeUnicodeAppend(dst[:startLen], s)
		}
		if c >= 'a' && c <= 'z' {
			if tokStart < 0 {
				tokStart = i
			}
			prevLower = true
		} else if c >= 'A' && c <= 'Z' {
			if prevLower && tokStart >= 0 {
				dst = appendTokenASCII(dst, s, tokStart, i, hasUpper)
				tokStart = -1
				hasUpper = false
			}
			if tokStart < 0 {
				tokStart = i
			}
			hasUpper = true
			prevLower = false
		} else if c >= '0' && c <= '9' {
			if tokStart < 0 {
				tokStart = i
			}
			prevLower = false
		} else {
			if tokStart >= 0 {
				dst = appendTokenASCII(dst, s, tokStart, i, hasUpper)
				tokStart = -1
				hasUpper = false
			}
			prevLower = false
		}
	}
	if tokStart >= 0 {
		dst = appendTokenASCII(dst, s, tokStart, len(s), hasUpper)
	}
	return dst
}

func tokenizeUnicode(s string) []string {
	tokens := tokenizeUnicodeAppend(make([]string, 0, min(len(s)/4+1, 16)), s)
	if len(tokens) == 0 {
		return nil
	}
	return tokens
}

func tokenizeUnicodeAppend(dst []string, s string) []string {
	var cur strings.Builder

	flush := func() {
		if cur.Len() > 0 {
			tok := cur.String()
			if len(tok) >= 2 || (len(tok) == 1 && tok[0] >= '0' && tok[0] <= '9') {
				dst = append(dst, tok)
			}
			cur.Reset()
		}
	}

	var prevLower bool
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		isUpper := unicode.IsUpper(r)
		folded := foldRune(r)
		if (folded >= 'a' && folded <= 'z') || (folded >= '0' && folded <= '9') {
			if isUpper && prevLower {
				flush()
			}
			cur.WriteRune(folded)
			prevLower = !isUpper && folded >= 'a' && folded <= 'z'
		} else {
			flush()
			prevLower = false
		}
	}
	flush()
	return dst
}

func normalizeText(s string) string {
	// Fast ASCII path: return s directly with 0 allocations if already lowercase ASCII.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return normalizeTextUnicode(s)
		}
		if c >= 'A' && c <= 'Z' {
			buf := make([]byte, len(s))
			copy(buf, s[:i])
			buf[i] = c + ('a' - 'A')
			for j := i + 1; j < len(s); j++ {
				b := s[j]
				if b >= 0x80 {
					return normalizeTextUnicode(s)
				}
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
				buf[j] = b
			}
			return string(buf)
		}
	}
	return s
}

func normalizeTextUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		b.WriteRune(foldRune(r))
	}
	return b.String()
}

func foldRune(r rune) rune {
	r = unicode.ToLower(r)
	if mapped, ok := latinFoldMap[r]; ok {
		return mapped
	}
	return r
}

var latinFoldMap = map[rune]rune{
	'á': 'a', 'à': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a', 'ā': 'a', 'ă': 'a', 'ą': 'a',
	'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e', 'ē': 'e', 'ĕ': 'e', 'ė': 'e', 'ę': 'e', 'ě': 'e',
	'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i', 'ĩ': 'i', 'ī': 'i', 'ĭ': 'i', 'į': 'i',
	'ó': 'o', 'ò': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o', 'ō': 'o', 'ŏ': 'o', 'ő': 'o',
	'ú': 'u', 'ù': 'u', 'û': 'u', 'ü': 'u', 'ũ': 'u', 'ū': 'u', 'ŭ': 'u', 'ů': 'u', 'ű': 'u', 'ų': 'u',
	'ç': 'c', 'ć': 'c', 'ĉ': 'c', 'ċ': 'c', 'č': 'c',
	'ñ': 'n', 'ń': 'n', 'ņ': 'n', 'ň': 'n',
	'ý': 'y', 'ÿ': 'y', 'ŷ': 'y',
	'š': 's', 'ś': 's', 'ŝ': 's', 'ş': 's',
	'ž': 'z', 'ź': 'z', 'ż': 'z',
	'ř': 'r', 'ŕ': 'r', 'ŗ': 'r',
	'ł': 'l', 'ĺ': 'l', 'ļ': 'l', 'ľ': 'l',
	'đ': 'd', 'ď': 'd', 'ť': 't', 'ţ': 't', 'ğ': 'g',
}
