package index

import (
	"strings"
	"testing"
)

func TestReplaceTopicTransactionalAndUnicodeSnippetNoPanic(t *testing.T) {
	tmp := t.TempDir()
	idx1, err := Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if err := idx1.ReplaceTopic("topic-a", []Document{
		{DocID: "a:1", Topic: "topic-a", DeviceID: "wp", Title: "Alpha", Body: "old alpha content"},
	}); err != nil {
		t.Fatal(err)
	}

	idx2, err := Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if err := idx2.ReplaceTopic("topic-b", []Document{
		{DocID: "b:1", Topic: "topic-b", DeviceID: "win", Title: "Beta", Body: "beta content"},
	}); err != nil {
		t.Fatal(err)
	}

	// Replace topic-a using stale idx1 handle -> MUST preserve topic-b AND remove stale a:1!
	if err := idx1.ReplaceTopic("topic-a", []Document{
		{DocID: "a:2", Topic: "topic-a", DeviceID: "wp", Title: "AlphaV2", Body: "fresh alpha v2"},
	}); err != nil {
		t.Fatal(err)
	}

	reloaded, err := Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Docs["a:1"]; ok {
		t.Fatal("stale doc a:1 should have been removed by ReplaceTopic")
	}
	if _, ok := reloaded.Docs["a:2"]; !ok {
		t.Fatal("new doc a:2 missing")
	}
	if _, ok := reloaded.Docs["b:1"]; !ok {
		t.Fatal("concurrent topic-b doc b:1 was lost")
	}

	// L5: Turkish dotted capital İ (2 UTF-8 bytes) lowercases to i + combining dot (3 UTF-8 bytes) — must NOT panic!
	body := strings.Repeat("İ", 150) + " TARGET_KEYWORD " + strings.Repeat("z", 150)
	snip := buildSnippet(body, "target_keyword", 80)
	if !strings.Contains(snip, "TARGET_KEYWORD") {
		t.Fatalf("unicode snippet missing match: %q", snip)
	}
}
