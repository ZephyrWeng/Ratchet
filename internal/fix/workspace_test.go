package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ratchet/internal/sandbox"
)

func workspaceWith(t *testing.T, files map[string]string) *LocalWorkspace {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		abs := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return NewLocalWorkspace(dir, nil, sandbox.Session{Dir: dir}, nil)
}

func TestWorkspaceEditsAnExistingSourceFile(t *testing.T) {
	w := workspaceWith(t, map[string]string{"a/A.java": "class A {\n  void f() { q(\"x\" + n); }\n}\n"})

	if err := w.Edit("a/A.java", `q("x" + n)`, `q("x ?", n)`); err != nil {
		t.Fatalf("edit: %v", err)
	}
	body, _ := w.Read("a/A.java")
	if !strings.Contains(body, `q("x ?", n)`) {
		t.Fatalf("file not updated: %s", body)
	}
	if got := w.Touched(); len(got) != 1 || got[0] != "a/A.java" {
		t.Fatalf("touched = %v", got)
	}
}

func TestWorkspaceRefusesBuildFiles(t *testing.T) {
	w := workspaceWith(t, map[string]string{"pom.xml": "<project/>"})
	err := w.Edit("pom.xml", "<project/>", "<project>")
	if err == nil || !strings.Contains(err.Error(), "build file") {
		t.Fatalf("err = %v", err)
	}
}

func TestWorkspaceRefusesNonSourceFiles(t *testing.T) {
	w := workspaceWith(t, map[string]string{"notes.md": "hello"})
	if err := w.Edit("notes.md", "hello", "bye"); err == nil {
		t.Fatal("editing a .md file must be refused")
	}
}

func TestWorkspaceRefusesPathsOutsideTheWorkspace(t *testing.T) {
	w := workspaceWith(t, map[string]string{"a/A.java": "class A {}\n"})
	for _, p := range []string{"../outside.java", "/etc/passwd", "a/../../x.java"} {
		if err := w.Edit(p, "x", "y"); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
}

func TestWorkspaceRequiresExactlyOneMatch(t *testing.T) {
	w := workspaceWith(t, map[string]string{"a/A.java": "int x;\nint x;\n"})
	if err := w.Edit("a/A.java", "int x;", "long x;"); err == nil {
		t.Fatal("ambiguous replacement must be refused, not applied to the first hit")
	}
	if err := w.Edit("a/A.java", "int y;", "long y;"); err == nil {
		t.Fatal("missing text must be refused")
	}
}

func TestWorkspaceCapsFilesAndLines(t *testing.T) {
	files := map[string]string{}
	for _, n := range []string{"a/A.java", "a/B.java", "a/C.java", "a/D.java", "a/E.java", "a/F.java"} {
		files[n] = "class X { int v = 1; }\n"
	}
	w := workspaceWith(t, files)

	for _, n := range []string{"a/A.java", "a/B.java", "a/C.java", "a/D.java", "a/E.java"} {
		if err := w.Edit(n, "int v = 1;", "int v = 2;"); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if err := w.Edit("a/F.java", "int v = 1;", "int v = 2;"); err == nil {
		t.Fatal("a sixth file must be refused")
	}
}

func TestWorkspaceGrepFindsCallSites(t *testing.T) {
	w := workspaceWith(t, map[string]string{
		"a/A.java": "class A { void f() {} }\n",
		"b/B.java": "class B { A a = new A(); a.f(); }\n",
	})
	hits, err := w.Grep("new A()")
	if err != nil {
		t.Fatalf("grep: %v", err)
	}
	if len(hits) != 1 || !strings.HasPrefix(hits[0], "b/B.java:1:") {
		t.Fatalf("hits = %v", hits)
	}
}
