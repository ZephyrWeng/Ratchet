package k8s

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"ratchet/internal/sandbox"
)

type call struct {
	args  []string
	stdin string
}

type fakeKubectl struct {
	calls []call
	fail  string
}

func (f *fakeKubectl) Run(_ context.Context, stdin io.Reader, args ...string) (string, error) {
	c := call{args: args}
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		c.stdin = string(b)
	}
	f.calls = append(f.calls, c)
	if f.fail != "" && len(args) > 0 && args[0] == f.fail {
		return "", io.ErrUnexpectedEOF
	}
	return "", nil
}

func (f *fakeKubectl) first(verb string) *call {
	for i := range f.calls {
		if len(f.calls[i].args) > 0 && f.calls[i].args[0] == verb {
			return &f.calls[i]
		}
	}
	return nil
}

func newSandbox(k Kubectl) *Sandbox {
	return &Sandbox{Kubectl: k, Namespace: "sec", Image: "img:1"}
}

func TestPrepareIssuesTheWholeSequence(t *testing.T) {
	k := &fakeKubectl{}
	s := newSandbox(k)

	sess, err := s.Prepare(context.Background(), sandbox.Spec{RepoDir: "/repo", SHA: "0123456789abcdef"})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if sess.Dir != "/workspace" {
		t.Errorf("workspace = %q", sess.Dir)
	}

	run := k.first("run")
	if run == nil {
		t.Fatal("pod was never created")
	}
	joined := strings.Join(run.args, " ")
	for _, want := range []string{"--restart=Never", "--namespace=sec", "--overrides=", "sleep", "7200"} {
		if !strings.Contains(joined, want) {
			t.Errorf("create pod missing %q: %s", want, joined)
		}
	}
	if k.first("wait") == nil {
		t.Error("did not wait for readiness")
	}
	if k.first("cp") == nil {
		t.Error("repo was not copied into the pod")
	}
	if k.first("apply") == nil {
		t.Error("network policy was not applied")
	}

	last := k.calls[len(k.calls)-1]
	if !containsSeq(last.args, "checkout", "--detach", "0123456789abcdef") {
		t.Errorf("sha not checked out: %v", last.args)
	}
}

func TestOverridesCarryLimitsAndSecurityContext(t *testing.T) {
	k := &fakeKubectl{}
	s := newSandbox(k)
	if _, err := s.Prepare(context.Background(), sandbox.Spec{RepoDir: "/repo", SHA: "abcdef1234"}); err != nil {
		t.Fatalf("prepare: %v", err)
	}

	run := k.first("run")
	var raw string
	for _, a := range run.args {
		if strings.HasPrefix(a, "--overrides=") {
			raw = strings.TrimPrefix(a, "--overrides=")
		}
	}
	if raw == "" {
		t.Fatal("no overrides emitted")
	}

	var obj struct {
		Spec struct {
			ActiveDeadlineSeconds int `json:"activeDeadlineSeconds"`
			Containers            []struct {
				Resources struct {
					Limits map[string]string `json:"limits"`
				} `json:"resources"`
				SecurityContext map[string]any `json:"securityContext"`
			} `json:"containers"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		t.Fatalf("overrides is not valid JSON: %v", err)
	}
	c := obj.Spec.Containers[0]
	if c.Resources.Limits["cpu"] != "2" || c.Resources.Limits["memory"] != "2Gi" {
		t.Errorf("resource limits missing: %+v", c.Resources.Limits)
	}
	if c.SecurityContext["runAsNonRoot"] != true || c.SecurityContext["allowPrivilegeEscalation"] != false {
		t.Errorf("security context missing: %+v", c.SecurityContext)
	}
	if obj.Spec.ActiveDeadlineSeconds != podTTLSeconds {
		t.Errorf("pod has no hard TTL: %d", obj.Spec.ActiveDeadlineSeconds)
	}
}

func TestEgressPolicyDeniesEverything(t *testing.T) {
	k := &fakeKubectl{}
	s := newSandbox(k)
	if _, err := s.Prepare(context.Background(), sandbox.Spec{RepoDir: "/repo", SHA: "abcdef1234"}); err != nil {
		t.Fatalf("prepare: %v", err)
	}

	apply := k.first("apply")
	if !strings.Contains(apply.stdin, "policyTypes:") || !strings.Contains(apply.stdin, "egress: []") {
		t.Errorf("policy does not deny egress:\n%s", apply.stdin)
	}
	if !strings.Contains(apply.stdin, "ratchet/session:") {
		t.Errorf("policy is not scoped to this session:\n%s", apply.stdin)
	}
}

func TestAllowEgressSkipsPolicy(t *testing.T) {
	k := &fakeKubectl{}
	s := newSandbox(k)
	s.AllowEgress = true
	if _, err := s.Prepare(context.Background(), sandbox.Spec{RepoDir: "/repo", SHA: "abcdef1234"}); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if k.first("apply") != nil {
		t.Error("policy applied despite AllowEgress")
	}
}

func TestExecPassesArgumentsWithoutInterpolation(t *testing.T) {
	k := &fakeKubectl{}
	s := newSandbox(k)

	res, err := s.Exec(context.Background(),
		sandbox.Session{ID: "pod1", Dir: "/workspace"},
		sandbox.Cmd{Kind: sandbox.CmdMavenOfflineTest})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if res.ExitCode != 0 {
		t.Errorf("exit = %d", res.ExitCode)
	}

	args := k.calls[0].args
	if !containsSeq(args, "sh", "-c") {
		t.Fatalf("command not wrapped: %v", args)
	}
	// Everything after the constant script is positional, so no user value is
	// ever spliced into a shell string.
	if !containsSeq(args, "sh", "mvn", "-o") {
		t.Errorf("argv not passed positionally: %v", args)
	}
}

func TestExecRejectsUnlistedCommand(t *testing.T) {
	k := &fakeKubectl{}
	s := newSandbox(k)

	if _, err := s.Exec(context.Background(), sandbox.Session{ID: "p"},
		sandbox.Cmd{Kind: sandbox.Command("rm -rf /")}); err == nil {
		t.Fatal("arbitrary command must be refused")
	}
	if len(k.calls) != 0 {
		t.Error("nothing should reach kubectl for a refused command")
	}
}

func TestDestroyRemovesPodAndPolicy(t *testing.T) {
	k := &fakeKubectl{}
	s := newSandbox(k)

	if err := s.Destroy(context.Background(), sandbox.Session{ID: "pod1"}); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	joined := ""
	for _, c := range k.calls {
		joined += strings.Join(c.args, " ") + "\n"
	}
	if !strings.Contains(joined, "delete pod pod1") {
		t.Errorf("pod not deleted:\n%s", joined)
	}
	if !strings.Contains(joined, "delete networkpolicy pod1") {
		t.Errorf("policy not deleted:\n%s", joined)
	}
}

func TestPrepareFailsWhenPodNeverStarts(t *testing.T) {
	k := &fakeKubectl{fail: "wait"}
	s := newSandbox(k)

	if _, err := s.Prepare(context.Background(), sandbox.Spec{RepoDir: "/repo", SHA: "abcdef1234"}); err == nil {
		t.Fatal("unready pod must fail the prepare")
	}
	// Cleanup must still run, otherwise a failed prepare leaks a pod forever.
	if k.first("delete") == nil {
		t.Error("failed prepare did not clean up")
	}
}

func TestPrepareRefusesMissingSHA(t *testing.T) {
	if _, err := newSandbox(&fakeKubectl{}).Prepare(context.Background(), sandbox.Spec{RepoDir: "/repo"}); err == nil {
		t.Fatal("sha is required")
	}
}

func containsSeq(args []string, seq ...string) bool {
	for i := 0; i+len(seq) <= len(args); i++ {
		match := true
		for j, s := range seq {
			if args[i+j] != s {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
