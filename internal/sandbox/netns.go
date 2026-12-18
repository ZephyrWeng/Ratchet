package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// Netns runs every sandbox command inside its own network namespace, so a
// build script or a dependency resolver cannot reach the network. Files are
// still shared with the host — this isolates the wire, not the disk.
//
// The workspace itself is prepared by the embedded sandbox: cloning and
// checking out a local mirror needs no network, and doing it outside the
// namespace keeps `git` away from uid-mapping surprises.
type Netns struct {
	Inner Sandbox
	// Unshare is the binary used to enter the namespace. Tests override it.
	Unshare string
	// Limits, when set, bound the whole process tree of every command.
	Limits *Limits
}

func (n Netns) inner() Sandbox {
	if n.Inner == nil {
		return Local{}
	}
	return n.Inner
}

func (n Netns) Prepare(ctx context.Context, spec Spec) (Session, error) {
	return n.inner().Prepare(ctx, spec)
}

func (n Netns) Destroy(ctx context.Context, s Session) error {
	return n.inner().Destroy(ctx, s)
}

func (n Netns) Exec(ctx context.Context, s Session, cmd Cmd) (Result, error) {
	if !Allowed(cmd.Kind) {
		return Result{}, fmt.Errorf("sandbox: command %q is not whitelisted", cmd.Kind)
	}
	argv, err := Argv(cmd)
	if err != nil {
		return Result{}, err
	}
	return runIsolated(ctx, s, cmd, n.command(argv), n.Limits)
}

// command builds the wrapper: unshare the network, then map the caller to root
// inside the namespace so the tools keep writing files as their own user.
func (n Netns) command(argv []string) []string {
	bin := n.Unshare
	if bin == "" {
		bin = "unshare"
	}
	// Loopback starts down in a fresh namespace. Bring it up so tests that bind
	// 127.0.0.1 still work: it is private to this namespace, so it exposes
	// nothing outside the sandbox.
	script := "ip link set lo up 2>/dev/null || true; exec \"$@\""
	return append([]string{bin, "--user", "--map-root-user", "--net", "--", "sh", "-c", script, "sh"}, argv...)
}

var errNoNetworkNamespace = errors.New(
	"sandbox: cannot create a network namespace; on Ubuntu 24.04 this needs an " +
		"AppArmor exception for the service binary (see deploy/apparmor/ratchet-userns)")

// Preflight reports whether the wrapper can actually create a namespace here.
// A sandbox that silently degrades to no isolation is worse than one that
// refuses to start.
func (n Netns) Preflight(ctx context.Context) error {
	bin := n.Unshare
	if bin == "" {
		bin = "unshare"
	}
	cmd := exec.CommandContext(ctx, bin, "--user", "--map-root-user", "--net", "--", "true")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %v: %s", errNoNetworkNamespace, err, out)
	}
	if err := n.Limits.Preflight(); err != nil {
		return err
	}
	return nil
}

func runIsolated(ctx context.Context, s Session, cmd Cmd, argv []string, limit *Limits) (Result, error) {
	timeout := cmd.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	streams, err := runLimited(runCtx, s.Dir, s.Env, []byte(cmd.Stdin), limit, argv[0], argv[1:]...)
	res := Result{Output: streams.stdout + streams.stderr, Stdout: streams.stdout, Stderr: streams.stderr}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		return res, nil
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}
