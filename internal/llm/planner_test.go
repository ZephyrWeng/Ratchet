package llm

import (
	"strings"
	"testing"

	"ratchet/internal/core/vuln"
	"ratchet/internal/fix"
)

func TestParsePatchAcceptsFencedJSON(t *testing.T) {
	content := "```json\n{\"diff\":\"--- a/A.java\\n+++ b/A.java\\n\",\"explanation\":\"parametrise\"}\n```"
	p, err := parsePatch(content)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Diff == "" || p.Explanation != "parametrise" {
		t.Fatalf("unexpected patch: %+v", p)
	}
}

func TestParsePatchToleratesPreamble(t *testing.T) {
	content := "Sure, here is the fix:\n{\"diff\":\"--- a/A.java\\n+++ b/A.java\\n\"}"
	if _, err := parsePatch(content); err != nil {
		t.Fatalf("preamble should be tolerated: %v", err)
	}
}

func TestParsePatchRejectsEmptyDiff(t *testing.T) {
	if _, err := parsePatch(`{"diff":"","explanation":"x"}`); err == nil {
		t.Fatal("empty diff must be rejected before it reaches the sandbox")
	}
}

func TestParsePatchRejectsNonJSON(t *testing.T) {
	if _, err := parsePatch("I cannot help with that."); err == nil {
		t.Fatal("non-JSON must be rejected")
	}
}

func TestPromptCarriesRelatedFilesAndTheFailedPatch(t *testing.T) {
	req := fix.PlanRequest{
		Finding:     vuln.Finding{VulnID: "v1", CWE: "CWE-89", Path: "a/B.java", Symbol: "B.f"},
		FileContent: "class B {}",
		Context: []fix.ContextFile{
			{Path: "a/C.java", Content: "class C {}", Reason: "same package as the target"},
			{Path: "b/D.java", Content: "class D {}", Reason: "references B"},
		},
		PrevLog:   "patch does not apply: corrupt patch at line 9",
		PrevDiff:  "--- a/a/B.java\n+++ b/a/B.java\n@@ broken",
		Iteration: 2, MaxIterations: 3,
	}

	got := buildUserPrompt(req)
	for _, want := range []string{
		"Related files",
		"a/C.java (same package as the target)",
		"b/D.java (references B)",
		"Your previous patch",
		"corrupt patch at line 9",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("prompt is missing %q", want)
		}
	}
}
