package scope

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

type fakeGit struct {
	responses map[string][]byte
	failOn    string
	calls     []string
}

func (f *fakeGit) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	key := strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if f.failOn == key {
		return nil, fmt.Errorf("boom")
	}
	if out, ok := f.responses[key]; ok {
		return out, nil
	}
	return nil, fmt.Errorf("unexpected git call: %s", key)
}

func TestResolveIncrementalFreezesBothEnds(t *testing.T) {
	g := &fakeGit{responses: map[string][]byte{
		"rev-parse --verify --end-of-options HEAD^{commit}": []byte("aaaa1111\n"),
		"merge-base main aaaa1111":                          []byte("bbbb2222\n"),
		"diff --name-status -z bbbb2222..aaaa1111": []byte(
			"M\x00src/A.java\x00A\x00src/B.java\x00D\x00src/C.java\x00R100\x00src/Old.java\x00src/New.java\x00"),
	}}

	res, err := Resolve(context.Background(), g, "/repo", "main", "HEAD", ModeIncremental)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res.HeadSHA != "aaaa1111" {
		t.Errorf("head = %q", res.HeadSHA)
	}
	if res.BaseSHA != "bbbb2222" {
		t.Errorf("base = %q", res.BaseSHA)
	}
	if res.Range != "bbbb2222..aaaa1111" {
		t.Errorf("range = %q", res.Range)
	}
	if len(res.Changes) != 4 {
		t.Fatalf("expected 4 changes, got %d: %+v", len(res.Changes), res.Changes)
	}

	renamed := res.Changes[3]
	if renamed.OldPath != "src/Old.java" || renamed.Path != "src/New.java" || renamed.Status != "R" {
		t.Errorf("rename not parsed: %+v", renamed)
	}
	if !res.Changes[2].Deleted {
		t.Errorf("deleted file not flagged")
	}
}

func TestResolveFullListsTree(t *testing.T) {
	g := &fakeGit{responses: map[string][]byte{
		"rev-parse --verify --end-of-options HEAD^{commit}": []byte("cccc3333\n"),
		"ls-tree -r --name-only -z cccc3333":                []byte("src/A.java\x00README.md\x00"),
	}}

	res, err := Resolve(context.Background(), g, "/repo", "", "HEAD", ModeFull)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !res.IsFull || len(res.Changes) != 2 {
		t.Fatalf("unexpected resolution: %+v", res)
	}
	if res.Range != "" {
		t.Errorf("full scan must not have a range")
	}
}

func TestValidateRefRejectsOptionInjection(t *testing.T) {
	for _, ref := range []string{"", "-r", "--upload-pack=x", "a\nb"} {
		if err := ValidateRef(ref); err == nil {
			t.Errorf("ValidateRef(%q) should fail", ref)
		}
	}
	if err := ValidateRef("refs/heads/main"); err != nil {
		t.Errorf("valid ref rejected: %v", err)
	}
}

func TestFilterDropsDeletedAndForeignExtensions(t *testing.T) {
	changes := []Change{
		{Path: "src/A.java", Status: "M"},
		{Path: "src/config.yaml", Status: "M"},
		{Path: "src/Gone.java", Status: "D", Deleted: true},
	}
	kept, skipped := Filter(changes, []string{".java"})

	if len(kept) != 1 || kept[0].Path != "src/A.java" {
		t.Fatalf("unexpected kept set: %+v", kept)
	}
	if skipped["src/Gone.java"] != "deleted" {
		t.Errorf("deleted file not reported as deleted: %v", skipped)
	}
	if skipped["src/config.yaml"] == "" {
		t.Errorf("foreign extension not reported")
	}
}

func TestParseNameStatusHandlesLeadingEmptyField(t *testing.T) {
	got := ParseNameStatus([]byte("\x00M\x00a.java\x00"))
	if len(got) != 1 || got[0].Path != "a.java" {
		t.Fatalf("unexpected parse: %+v", got)
	}
}
