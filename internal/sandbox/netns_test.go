package sandbox

import (
	"context"
	"strings"
	"testing"
)

func TestNetnsWrapsCommandsInANamespace(t *testing.T) {
	n := Netns{Unshare: "/usr/bin/unshare"}
	got := strings.Join(n.command([]string{"mvn", "-o", "compile"}), " ")
	want := "/usr/bin/unshare --user --map-root-user --net -- mvn -o compile"
	if got != want {
		t.Fatalf("command = %q, want %q", got, want)
	}
}

func TestNetnsRejectsCommandsOutsideTheWhitelist(t *testing.T) {
	n := Netns{}
	if _, err := n.Exec(context.Background(), Session{Dir: t.TempDir()}, Cmd{Kind: "rm -rf /"}); err == nil {
		t.Fatal("a non-whitelisted command must be refused before any process starts")
	}
}

func TestNetnsPreflightReportsWhyItCannotIsolate(t *testing.T) {
	n := Netns{Unshare: "/usr/bin/false"}
	err := n.Preflight(context.Background())
	if err == nil {
		t.Skip("this host allows network namespaces; nothing to assert")
	}
	if !strings.Contains(err.Error(), "network namespace") {
		t.Fatalf("err = %v", err)
	}
}
