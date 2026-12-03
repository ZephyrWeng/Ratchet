package gitlab

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is required")
	}
	for _, kv := range [][2]string{
		{"GIT_AUTHOR_NAME", "t"}, {"GIT_AUTHOR_EMAIL", "t@example.com"},
		{"GIT_COMMITTER_NAME", "t"}, {"GIT_COMMITTER_EMAIL", "t@example.com"},
	} {
		t.Setenv(kv[0], kv[1])
	}
}

func repoWithRemote(t *testing.T) (work string, remote string) {
	t.Helper()
	remote = filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--bare", "-q", remote).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v %s", err, out)
	}
	work = t.TempDir()
	run(t, work, "init", "-q")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, work, "add", ".")
	run(t, work, "commit", "-q", "-m", "init")
	run(t, work, "checkout", "-q", "-b", "fix/CWE-89-abc")
	return work, remote
}

func TestPushCreatesBranchOnRemote(t *testing.T) {
	requireGit(t)
	work, remote := repoWithRemote(t)
	p := &Publisher{RemoteURL: remote}

	if err := p.push(context.Background(), work, "fix/CWE-89-abc"); err != nil {
		t.Fatalf("push: %v", err)
	}

	// The branch must actually exist in the remote, not just locally.
	out := run(t, remote, "rev-parse", "refs/heads/fix/CWE-89-abc")
	if len(out) < 7 {
		t.Fatalf("branch missing on remote: %q", out)
	}
}

func TestPushFailureIsReported(t *testing.T) {
	requireGit(t)
	work, _ := repoWithRemote(t)
	p := &Publisher{RemoteURL: filepath.Join(t.TempDir(), "does-not-exist.git")}

	if err := p.push(context.Background(), work, "fix/x"); err == nil {
		t.Fatal("pushing to a missing remote must fail")
	}
}

func TestPushWithoutRemoteIsRejected(t *testing.T) {
	p := &Publisher{}
	if err := p.push(context.Background(), t.TempDir(), "fix/x"); err == nil {
		t.Fatal("missing remote url must be rejected before spawning git")
	}
}

func TestCreateMRPostsTheExpectedForm(t *testing.T) {
	var gotPath, gotToken, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		gotToken = r.Header.Get("PRIVATE-TOKEN")
		data, _ := io.ReadAll(r.Body)
		gotBody = string(data)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"web_url":"https://gitlab.example.com/grp/proj/-/merge_requests/7"}`))
	}))
	defer srv.Close()

	p := &Publisher{BaseURL: srv.URL, Token: "secret", ProjectID: "grp/proj"}
	got, err := p.createMR(context.Background(), PublishRequest{
		Branch: "fix/CWE-89-abc", BaseBranch: "develop",
		Title: "fix(security): CWE-89", Description: "auto",
	})
	if err != nil {
		t.Fatalf("createMR: %v", err)
	}
	if got != "https://gitlab.example.com/grp/proj/-/merge_requests/7" {
		t.Errorf("mr url = %q", got)
	}
	if gotPath != "/api/v4/projects/grp%2Fproj/merge_requests" {
		t.Errorf("path = %q", gotPath)
	}
	if gotToken != "secret" {
		t.Errorf("token header missing")
	}
	for _, want := range []string{"source_branch=fix%2FCWE-89-abc", "target_branch=develop", "remove_source_branch=true"} {
		if !strings.Contains(gotBody, want) {
			t.Errorf("form missing %q: %s", want, gotBody)
		}
	}
}

func TestCreateMRDefaultsTargetBranch(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		_, _ = w.Write([]byte(`{"web_url":"u"}`))
	}))
	defer srv.Close()

	p := &Publisher{BaseURL: srv.URL, ProjectID: "1"}
	if _, err := p.createMR(context.Background(), PublishRequest{Branch: "fix/x", Title: "t"}); err != nil {
		t.Fatalf("createMR: %v", err)
	}
	if !strings.Contains(body, "target_branch=main") {
		t.Errorf("default target branch missing: %s", body)
	}
}

func TestCreateMRNon2xxIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
	}))
	defer srv.Close()

	p := &Publisher{BaseURL: srv.URL, ProjectID: "1"}
	_, err := p.createMR(context.Background(), PublishRequest{Branch: "fix/x"})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
}

func TestPublishRequiresBranch(t *testing.T) {
	p := &Publisher{RemoteURL: "x", BaseURL: "y", ProjectID: "z"}
	if _, err := p.Publish(context.Background(), PublishRequest{}); err == nil {
		t.Fatal("branch is required")
	}
}

func TestMissingProjectConfigIsRejected(t *testing.T) {
	p := &Publisher{}
	if _, err := p.createMR(context.Background(), PublishRequest{Branch: "fix/x"}); err == nil {
		t.Fatal("missing gitlab config must be rejected")
	}
}

func TestIsShallowDetectsBothKinds(t *testing.T) {
	src := t.TempDir()
	run(t, src, "init", "-q")
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, src, "add", ".")
	run(t, src, "commit", "-q", "-m", "one")

	full := filepath.Join(t.TempDir(), "full")
	run(t, src, "clone", "--quiet", src, full)
	if shallow, err := isShallow(context.Background(), "git", full); err != nil || shallow {
		t.Fatalf("full clone reported shallow=%v err=%v", shallow, err)
	}

	sh := filepath.Join(t.TempDir(), "shallow")
	run(t, src, "clone", "--quiet", "--depth", "1", "file://"+src, sh)
	if shallow, err := isShallow(context.Background(), "git", sh); err != nil || !shallow {
		t.Fatalf("shallow clone reported shallow=%v err=%v", shallow, err)
	}
}

func TestShallowRepositoryIsRejectedBeforePushing(t *testing.T) {
	requireGit(t)
	src := t.TempDir()
	run(t, src, "init", "-q")
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, src, "add", ".")
	run(t, src, "commit", "-q", "-m", "one")

	sh := filepath.Join(t.TempDir(), "shallow")
	run(t, src, "clone", "--quiet", "--depth", "1", "file://"+src, sh)

	remote := filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--bare", "-q", remote).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v %s", err, out)
	}

	p := &Publisher{BaseURL: "http://example.invalid", ProjectID: "g/p", RemoteURL: remote}
	_, err := p.Publish(context.Background(), PublishRequest{Dir: sh, Branch: "fix/x"})
	if err == nil || !strings.Contains(err.Error(), "shallow mirror") {
		t.Fatalf("err = %v", err)
	}
}
