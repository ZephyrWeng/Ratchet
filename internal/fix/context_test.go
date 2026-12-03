package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestContextCollectsPackagePeersAndCallSites(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "src/main/java/demo/UserService.java", "class UserService { void f() {} }\n")
	writeFile(t, root, "src/main/java/demo/OrderService.java", "class OrderService {}\n")
	writeFile(t, root, "src/main/java/demo/UserServiceTest.java", "class UserServiceTest {}\n")
	writeFile(t, root, "src/main/java/web/UserController.java", "class UserController { UserService s; }\n")

	got := CollectContext(root, "src/main/java/demo/UserService.java", "UserService.f", 0)
	byPath := map[string]string{}
	for _, c := range got {
		byPath[c.Path] = c.Reason
	}

	if _, ok := byPath["src/main/java/demo/UserService.java"]; ok {
		t.Error("the target file must not be repeated in context")
	}
	if !strings.Contains(byPath["src/main/java/demo/OrderService.java"], "same package") {
		t.Errorf("package peer missing: %v", byPath)
	}
	if !strings.Contains(byPath["src/main/java/web/UserController.java"], "references UserService") {
		t.Errorf("call site missing: %v", byPath)
	}
}

func TestContextHonoursTheBudget(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a/Target.java", "class Target {}\n")
	writeFile(t, root, "a/Peer.java", strings.Repeat("// padding\n", 100))

	if got := CollectContext(root, "a/Target.java", "Target.f", 10); len(got) != 0 {
		t.Fatalf("budget of 10 bytes admitted %d file(s)", len(got))
	}
}

func TestContextSkipsBuildOutputAndForeignTypes(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a/Target.java", "class Target {}\n")
	writeFile(t, root, "target/generated/Target.java", "class Target {}\n")
	writeFile(t, root, "a/notes.txt", "Target\n")

	got := CollectContext(root, "a/Target.java", "Target.f", 0)
	for _, c := range got {
		if strings.HasPrefix(c.Path, "target/") || strings.HasSuffix(c.Path, ".txt") {
			t.Errorf("collected %q", c.Path)
		}
	}
}

func TestClassNameFallsBackToTheFileName(t *testing.T) {
	if got := className("a/b/UserService.java", ""); got != "UserService" {
		t.Errorf("className = %q", got)
	}
	if got := className("a/b/UserService.java", "UserService.findByLogin"); got != "UserService" {
		t.Errorf("className from symbol = %q", got)
	}
}
