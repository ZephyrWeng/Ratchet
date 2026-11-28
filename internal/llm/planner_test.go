package llm

import "testing"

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
