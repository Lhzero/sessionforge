package index

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Document represents one locally decrypted searchable unit (checkpoint or turn).
// Stored strictly on the trusted client endpoint — NEVER uploaded to the blind server.
type Document struct {
	DocID        string `json:"doc_id"`
	Topic        string `json:"topic"`
	DeviceID     string `json:"device_id"`
	Agent        string `json:"agent"`
	Kind         string `json:"kind"` // "checkpoint" | "turn"
	RefID        string `json:"ref_id"`
	Timestamp    string `json:"timestamp"`
	Title        string `json:"title"`
	Body         string `json:"body"`
	TokenCount   int    `json:"token_count"`
}

// SearchHit is one ranked BM25 search result.
type SearchHit struct {
	Doc     Document `json:"doc"`
	Score   float64  `json:"score"`
	Snippet string   `json:"snippet"`
}

// LocalIndex is a zero-CGO, CJK+English BM25 full-text search index persisted locally at 0600.
type LocalIndex struct {
	path string
	Docs map[string]Document `json:"docs"`
}

// Open loads or creates a local BM25 index file under stateDir/index/local_bm25.json.
func Open(stateDir string) (*LocalIndex, error) {
	p := filepath.Join(stateDir, "index", "local_bm25.json")
	idx := &LocalIndex{
		path: p,
		Docs: make(map[string]Document),
	}
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, idx); err != nil {
		return nil, err
	}
	if idx.Docs == nil {
		idx.Docs = make(map[string]Document)
	}
	return idx, nil
}

// Upsert adds or replaces a document in the local index.
func (idx *LocalIndex) Upsert(doc Document) {
	doc.TokenCount = len(Tokenize(doc.Title + " " + doc.Body))
	idx.Docs[doc.DocID] = doc
}

// ReplaceTopic performs a locked read-modify-write transaction replacing ALL documents belonging
// to topic with docs, preventing both lost concurrent updates and stale deleted documents.
func (idx *LocalIndex) ReplaceTopic(topic string, docs []Document) error {
	dir := filepath.Dir(idx.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	unlock, err := acquireIndexLock(filepath.Join(dir, "local_bm25.lock"))
	if err != nil {
		return err
	}
	defer unlock()

	// Reload latest on-disk state so concurrent updates to other topics are never lost.
	latest := make(map[string]Document)
	if raw, err := os.ReadFile(idx.path); err == nil {
		var tmp LocalIndex
		if json.Unmarshal(raw, &tmp) == nil && tmp.Docs != nil {
			latest = tmp.Docs
		}
	}
	for id, d := range latest {
		if d.Topic == topic {
			delete(latest, id)
		}
	}
	for _, doc := range docs {
		doc.TokenCount = len(Tokenize(doc.Title + " " + doc.Body))
		latest[doc.DocID] = doc
	}
	idx.Docs = latest
	return idx.Save()
}

func acquireIndexLock(lockPath string) (func(), error) {
	deadline := time.Now().Add(15 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid=%d\n", os.Getpid())
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if info, serr := os.Stat(lockPath); serr == nil && time.Since(info.ModTime()) > 2*time.Minute {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for local index lock %s", lockPath)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Save atomically persists the local index with 0600 permissions.
func (idx *LocalIndex) Save() error {
	if err := os.MkdirAll(filepath.Dir(idx.path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(idx.path), ".idx-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, idx.path); err != nil {
		return err
	}
	ok = true
	return nil
}

// Search performs Okapi BM25 ranking across both Chinese (CJK bigrams+unigrams) and English/code terms.
func (idx *LocalIndex) Search(query, topicFilter, deviceFilter string, limit int) []SearchHit {
	if limit <= 0 {
		limit = 10
	}
	qTerms := dedupTokens(Tokenize(query))
	if len(qTerms) == 0 || len(idx.Docs) == 0 {
		return nil
	}

	// Filter candidate docs & compute DF and average document length.
	var candidates []Document
	var totalLen float64
	df := make(map[string]int, len(qTerms))
	docTFs := make([]map[string]int, 0, len(idx.Docs))

	for _, d := range idx.Docs {
		if topicFilter != "" && d.Topic != topicFilter {
			continue
		}
		if deviceFilter != "" && d.DeviceID != deviceFilter {
			continue
		}
		toks := Tokenize(d.Title + " " + d.Title + " " + d.Body) // 2x boost on title
		tf := make(map[string]int, len(toks))
		for _, tok := range toks {
			tf[tok]++
		}
		for _, qt := range qTerms {
			if tf[qt] > 0 {
				df[qt]++
			}
		}
		candidates = append(candidates, d)
		docTFs = append(docTFs, tf)
		totalLen += float64(len(toks))
	}
	n := float64(len(candidates))
	if n == 0 {
		return nil
	}
	avgDL := totalLen / n
	if avgDL < 1 {
		avgDL = 1
	}

	const k1 = 1.5
	const b = 0.75
	var hits []SearchHit
	for i, d := range candidates {
		tf := docTFs[i]
		dl := float64(d.TokenCount)
		if dl < 1 {
			dl = 1
		}
		score := 0.0
		for _, qt := range qTerms {
			f := float64(tf[qt])
			if f == 0 {
				continue
			}
			dfq := float64(df[qt])
			idf := math.Log((n-dfq+0.5)/(dfq+0.5) + 1.0)
			score += idf * (f * (k1 + 1.0)) / (f + k1*(1.0-b+b*(dl/avgDL)))
		}
		if score > 0 {
			hits = append(hits, SearchHit{
				Doc:     d,
				Score:   score,
				Snippet: buildSnippet(d.Body, query, 220),
			})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score == hits[j].Score {
			return hits[i].Doc.Timestamp > hits[j].Doc.Timestamp
		}
		return hits[i].Score > hits[j].Score
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

// Tokenize splits ASCII words/identifiers AND emits CJK unigrams + bigrams for strong Chinese recall & precision.
func Tokenize(s string) []string {
	var out []string
	var asciiBuf strings.Builder
	var cjkRun []rune

	flushASCII := func() {
		if asciiBuf.Len() > 0 {
			out = append(out, strings.ToLower(asciiBuf.String()))
			asciiBuf.Reset()
		}
	}
	flushCJK := func() {
		if len(cjkRun) == 0 {
			return
		}
		for i, r := range cjkRun {
			out = append(out, string(r))
			if i+1 < len(cjkRun) {
				out = append(out, string(cjkRun[i:i+2]))
			}
		}
		cjkRun = cjkRun[:0]
	}

	for _, r := range s {
		switch {
		case unicode.Is(unicode.Han, r):
			flushASCII()
			cjkRun = append(cjkRun, r)
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-':
			flushCJK()
			asciiBuf.WriteRune(r)
		default:
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()
	return out
}

func dedupTokens(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, t := range in {
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

func buildSnippet(body, query string, maxRunes int) string {
	clean := strings.Join(strings.Fields(body), " ")
	runes := []rune(clean)
	if len(runes) <= maxRunes {
		return clean
	}
	// Center snippet around first matching term using Unicode-safe rune folding (never slices original bytes with lowercased offsets).
	lowRunes := make([]rune, len(runes))
	for i, r := range runes {
		lowRunes[i] = unicode.ToLower(r)
	}
	for _, term := range strings.Fields(query) {
		termRunes := []rune(strings.ToLower(term))
		if rIdx := indexRuneSlice(lowRunes, termRunes); rIdx >= 0 {
			start := rIdx - maxRunes/3
			if start < 0 {
				start = 0
			}
			end := start + maxRunes
			if end > len(runes) {
				end = len(runes)
			}
			prefix := ""
			suffix := ""
			if start > 0 {
				prefix = "…"
			}
			if end < len(runes) {
				suffix = "…"
			}
			return prefix + string(runes[start:end]) + suffix
		}
	}
	return string(runes[:maxRunes-1]) + "…"
}

func indexRuneSlice(haystack, needle []rune) int {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return -1
	}
	for i := 0; i <= len(haystack)-len(needle); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
