// Package k8s runs the fix sandbox as a pod: the repo is copied in, commands run
// inside the container, and egress is blocked by a NetworkPolicy applied for the
// lifetime of the session.
//
// All cluster interaction goes through Kubectl, an injectable command runner, so
// the full command sequence is unit-testable without a cluster. That is also the
// honest limit of this implementation: the commands are verified, a real cluster
// is not.
package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"ratchet/internal/sandbox"
)

const (
	defaultImage     = "eclipse-temurin:17-jdk"
	defaultWorkspace = "/workspace"
	podTTLSeconds    = 7200
)

// Kubectl abstracts the binary. Tests record calls instead of running them.
type Kubectl interface {
	Run(ctx context.Context, stdin io.Reader, args ...string) (string, error)
}

type ExecKubectl struct {
	Path string
}

func (k ExecKubectl) Run(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	path := k.Path
	if path == "" {
		path = "kubectl"
	}
	cmd := exec.CommandContext(ctx, path, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("kubectl %s: %v: %s", strings.Join(args, " "), err, string(out))
	}
	return string(out), nil
}

type Sandbox struct {
	Kubectl   Kubectl
	Namespace string
	Image     string
	CPULimit  string
	MemLimit  string
	Workspace string
	Timeout   time.Duration
	// DenyEgress is on by default; set to false only when the build genuinely
	// needs the network, and say why in the deployment config.
	AllowEgress bool
}

func (s *Sandbox) kubectl() Kubectl {
	if s.Kubectl != nil {
		return s.Kubectl
	}
	return ExecKubectl{}
}

func (s *Sandbox) namespace() string {
	if s.Namespace == "" {
		return "default"
	}
	return s.Namespace
}

func (s *Sandbox) image() string {
	if s.Image == "" {
		return defaultImage
	}
	return s.Image
}

func (s *Sandbox) workspace() string {
	if s.Workspace == "" {
		return defaultWorkspace
	}
	return s.Workspace
}

func (s *Sandbox) timeout() time.Duration {
	if s.Timeout <= 0 {
		return 3 * time.Minute
	}
	return s.Timeout
}

func (s *Sandbox) Prepare(ctx context.Context, spec sandbox.Spec) (sandbox.Session, error) {
	if spec.SHA == "" {
		return sandbox.Session{}, fmt.Errorf("k8s sandbox: sha is required")
	}
	k := s.kubectl()
	ns := s.namespace()
	name := "ratchet-" + strings.ToLower(spec.SHA[:min(8, len(spec.SHA))]) + "-" + randomSuffix()

	runCtx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()

	// The pod exists only to host commands; it never runs the workload itself.
	if _, err := k.Run(runCtx, nil,
		"run", name,
		"--image="+s.image(),
		"--restart=Never",
		"--namespace="+ns,
		"--labels=app=ratchet,ratchet/session="+name,
		"--overrides="+s.overrides(name),
		"--command", "--", "sleep", "7200",
	); err != nil {
		return sandbox.Session{}, fmt.Errorf("create pod: %w", err)
	}

	if _, err := k.Run(runCtx, nil,
		"wait", "--for=condition=Ready", "pod/"+name,
		"--namespace="+ns, "--timeout=120s",
	); err != nil {
		s.cleanup(ctx, name)
		return sandbox.Session{}, fmt.Errorf("wait for pod: %w", err)
	}

	if _, err := k.Run(runCtx, nil,
		"exec", "-n", ns, name, "--", "mkdir", "-p", s.workspace(),
	); err != nil {
		s.cleanup(ctx, name)
		return sandbox.Session{}, fmt.Errorf("prepare workspace: %w", err)
	}

	// Copy the tree with tar semantics: kubectl cp keeps permissions and follows
	// the same path rules as cp -a, which is what a build needs.
	if _, err := k.Run(runCtx, nil,
		"cp", strings.TrimSuffix(spec.RepoDir, "/")+"/.", ns+"/"+name+":"+s.workspace(),
	); err != nil {
		s.cleanup(ctx, name)
		return sandbox.Session{}, fmt.Errorf("copy repo: %w", err)
	}

	if !s.AllowEgress {
		if _, err := k.Run(runCtx, strings.NewReader(egressPolicy(ns, name)),
			"apply", "-n", ns, "-f", "-",
		); err != nil {
			s.cleanup(ctx, name)
			return sandbox.Session{}, fmt.Errorf("apply network policy: %w", err)
		}
	}

	session := sandbox.Session{ID: name, Dir: s.workspace(), Env: spec.Env}
	if _, err := s.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitCheckoutDetach, Args: []string{spec.SHA}}); err != nil {
		s.cleanup(ctx, name)
		return sandbox.Session{}, fmt.Errorf("checkout %s: %w", spec.SHA, err)
	}
	return session, nil
}

func (s *Sandbox) Exec(ctx context.Context, sess sandbox.Session, cmd sandbox.Cmd) (sandbox.Result, error) {
	argv, err := argvFor(cmd)
	if err != nil {
		return sandbox.Result{}, err
	}

	runCtx := ctx
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}

	// The shell fragment is a constant; arguments are passed positionally after
	// `sh`, so no value from a request is ever interpolated into a command line.
	wrapped := []string{
		"exec", "-n", s.namespace(), sess.ID, "--",
		"sh", "-c", "cd " + s.workspace() + " && exec \"$@\"", "sh",
	}
	wrapped = append(wrapped, argv...)

	var stdin io.Reader
	if cmd.Stdin != "" {
		stdin = strings.NewReader(cmd.Stdin)
	}

	out, err := s.kubectl().Run(runCtx, stdin, wrapped...)
	res := sandbox.Result{Output: out}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		return res, nil
	}
	if err != nil {
		res.ExitCode = 1
		return res, nil
	}
	return res, nil
}

func (s *Sandbox) Destroy(ctx context.Context, sess sandbox.Session) error {
	destroyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	s.cleanup(destroyCtx, sess.ID)
	return nil
}

func (s *Sandbox) cleanup(ctx context.Context, name string) {
	k := s.kubectl()
	ns := s.namespace()
	_, _ = k.Run(ctx, nil, "delete", "pod", name, "--namespace="+ns, "--ignore-not-found", "--wait=false")
	if !s.AllowEgress {
		_, _ = k.Run(ctx, nil, "delete", "networkpolicy", name, "--namespace="+ns, "--ignore-not-found")
	}
}

// argvFor keeps the enum the single source of truth for what may run. The k8s
// path reuses the local mapping rather than duplicating it.
func argvFor(cmd sandbox.Cmd) ([]string, error) {
	return sandbox.Argv(cmd)
}

func (s *Sandbox) overrides(name string) string {
	cpu, mem := s.CPULimit, s.MemLimit
	if cpu == "" {
		cpu = "2"
	}
	if mem == "" {
		mem = "2Gi"
	}
	obj := map[string]any{
		"apiVersion": "v1",
		"spec": map[string]any{
			"activeDeadlineSeconds": podTTLSeconds,
			"containers": []any{map[string]any{
				"name":  name,
				"image": s.image(),
				"resources": map[string]any{
					"limits":   map[string]string{"cpu": cpu, "memory": mem},
					"requests": map[string]string{"cpu": cpu, "memory": mem},
				},
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false,
					"runAsNonRoot":             true,
				},
			}},
		},
	}
	data, _ := json.Marshal(obj)
	return string(data)
}

// egressPolicy denies all egress for one session's pods. It is keyed on the
// per-session label, so sessions cannot see each other's policy.
func egressPolicy(namespace, name string) string {
	return fmt.Sprintf(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: %s
  namespace: %s
spec:
  podSelector:
    matchLabels:
      ratchet/session: %s
  policyTypes:
    - Egress
  egress: []
`, name, namespace, name)
}

func randomSuffix() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, 5)
	now := time.Now().UnixNano()
	for i := range out {
		out[i] = alphabet[int(now>>(i*5))%len(alphabet)]
	}
	return string(out)
}
