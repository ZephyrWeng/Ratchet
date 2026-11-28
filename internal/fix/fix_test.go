package fix

import (
	"strings"
	"testing"
)

func diffFor(files ...string) string {
	var b strings.Builder
	for _, f := range files {
		b.WriteString("--- a/" + f + "\n")
		b.WriteString("+++ b/" + f + "\n")
		b.WriteString("@@ -1,2 +1,2 @@\n")
		b.WriteString("-old line\n")
		b.WriteString("+new line\n")
	}
	return b.String()
}

func TestValidatePatchAcceptsSourceChange(t *testing.T) {
	if err := ValidatePatch(diffFor("src/main/java/A.java")); err != nil {
		t.Fatalf("unexpected rejection: %v", err)
	}
}

func TestValidatePatchRejectsBuildFiles(t *testing.T) {
	err := ValidatePatch(diffFor("pom.xml"))
	if err == nil || !strings.Contains(err.Error(), "not a source file") {
		t.Fatalf("build file must be rejected, got %v", err)
	}
}

func TestValidatePatchRejectsTraversal(t *testing.T) {
	err := ValidatePatch(diffFor("../../etc/A.java"))
	if err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("traversal must be rejected, got %v", err)
	}
}

func TestValidatePatchRejectsFileDeletion(t *testing.T) {
	diff := "--- a/src/A.java\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
	if err := ValidatePatch(diff); err == nil {
		t.Fatal("deleting a file must be rejected")
	}
}

func TestValidatePatchRejectsTooManyFiles(t *testing.T) {
	files := []string{}
	for i := 0; i < maxPatchFiles+1; i++ {
		files = append(files, "src/F"+string(rune('A'+i))+".java")
	}
	if err := ValidatePatch(diffFor(files...)); err == nil {
		t.Fatal("expected file-count limit")
	}
}

func TestValidatePatchRejectsHugeChange(t *testing.T) {
	var b strings.Builder
	b.WriteString("--- a/src/A.java\n+++ b/src/A.java\n")
	b.WriteString("@@ -1,300 +1,300 @@\n")
	for i := 0; i < maxPatchLines+1; i++ {
		b.WriteString("+line\n")
	}
	if err := ValidatePatch(b.String()); err == nil {
		t.Fatal("expected line-count limit")
	}
}

func TestValidatePatchRejectsEmpty(t *testing.T) {
	if err := ValidatePatch("   \n"); err == nil {
		t.Fatal("empty patch must be rejected")
	}
}
