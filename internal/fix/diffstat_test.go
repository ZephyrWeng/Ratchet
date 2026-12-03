package fix

import "testing"

const nearbyDiff = `diff --git a/a/A.java b/a/A.java
--- a/a/A.java
+++ b/a/A.java
@@ -10,3 +10,3 @@ class A {
-        q("x" + n);
+        q("x ?", n);
 }
`

const roamingDiff = `diff --git a/a/A.java b/a/A.java
--- a/a/A.java
+++ b/a/A.java
@@ -10,2 +10,2 @@
-        q("x" + n);
+        q("x ?", n);
@@ -200,2 +200,2 @@
-        log("old text");
+        log("new text");
`

func TestAnalyzeDiffSeesAFocusedFix(t *testing.T) {
	stat := AnalyzeDiff(nearbyDiff, "a/A.java", 11)
	if stat.Changed != 2 {
		t.Errorf("changed = %d", stat.Changed)
	}
	if stat.MaxDistance > 5 {
		t.Errorf("max distance = %d, want the edit next to the finding", stat.MaxDistance)
	}
	if stat.Beyond() {
		t.Error("a one-line fix near the finding must not count as roaming")
	}
}

func TestAnalyzeDiffFlagsEditsFarFromTheFinding(t *testing.T) {
	stat := AnalyzeDiff(roamingDiff, "a/A.java", 11)
	if stat.MaxDistance < 150 {
		t.Errorf("max distance = %d, want the distant hunk to be visible", stat.MaxDistance)
	}
	if !stat.Beyond() {
		t.Error("an edit 190 lines away must be flagged")
	}
}

func TestAnalyzeDiffFlagsOtherFiles(t *testing.T) {
	diff := `diff --git a/a/A.java b/a/A.java
--- a/a/A.java
+++ b/a/A.java
@@ -1,1 +1,1 @@
-x
+y
diff --git a/b/B.java b/b/B.java
--- a/b/B.java
+++ b/b/B.java
@@ -1,1 +1,1 @@
-x
+y
`
	stat := AnalyzeDiff(diff, "a/A.java", 1)
	if len(stat.OtherFiles) != 1 || stat.OtherFiles[0] != "b/B.java" {
		t.Fatalf("other files = %v", stat.OtherFiles)
	}
}
