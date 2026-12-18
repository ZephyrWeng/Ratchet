// Package sandbox isolates code execution.
//
// The interface is small on purpose: prepare a workspace at an immutable SHA,
// run a whitelisted command, destroy it. Command is an enum rather than a
// string because the caller's input reaches this layer — a free-form command
// would turn the MCP tool into a remote shell.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Command string

const (
	CmdGitApplyCheck       Command = "git_apply_check"
	CmdGitApply            Command = "git_apply"
	CmdGitCheckoutBranch   Command = "git_checkout_branch"
	CmdGitCheckoutDetach   Command = "git_checkout_detach"
	CmdGitCommit           Command = "git_commit"
	CmdGitRevert           Command = "git_revert_worktree"
	CmdGitDiff             Command = "git_diff"
	CmdGitRevParse         Command = "git_rev_parse"
	CmdMavenOfflineTest    Command = "mvn_offline_test"
	CmdMavenOfflineCompile Command = "mvn_offline_compile"
	CmdGradleTest          Command = "gradle_test"
)

// Allowed is the single whitelist. Anything not listed is rejected before a
// process is created, including values the platform sends in verify_commands.
func Allowed(c Command) bool {
	switch c {
	case CmdGitApplyCheck, CmdGitApply, CmdGitCheckoutBranch, CmdGitCheckoutDetach, CmdGitCommit,
		CmdGitRevert, CmdGitDiff, CmdGitRevParse,
		CmdMavenOfflineTest, CmdMavenOfflineCompile, CmdGradleTest:
		return true
	}
	return false
}

type Spec struct {
	RepoDir string
	SHA     string
	BaseDir string
	Timeout time.Duration
	// Env is appended to every command in this sandbox. The service leaves it
	// empty; tests use it to supply a git identity.
	Env []string
}

type Session struct {
	ID  string
	Dir string
	Env []string
}

type Cmd struct {
	Kind    Command
	Args    []string
	Stdin   string
	Timeout time.Duration
}

type Result struct {
	ExitCode int
	// Output is stdout followed by stderr, kept for callers that only need the
	// combined text. Stdout and Stderr are the streams separately, both for
	// error messages and for the command audit trail.
	Output   string
	Stdout   string
	Stderr   string
	TimedOut bool
}

type Sandbox interface {
	Prepare(ctx context.Context, spec Spec) (Session, error)
	Exec(ctx context.Context, s Session, cmd Cmd) (Result, error)
	Destroy(ctx context.Context, s Session) error
}

// Local clones into a temporary directory and runs commands there. It is the
// development implementation: it isolates files, not the network or the CPU.
// The Kubernetes implementation owns those guarantees in production.
type Local struct{}

func (Local) Prepare(ctx context.Context, spec Spec) (Session, error) {
	if spec.SHA == "" {
		return Session{}, errors.New("sandbox: sha is required")
	}
	base := spec.BaseDir
	if base == "" {
		base = os.TempDir()
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return Session{}, err
	}
	dir, err := os.MkdirTemp(base, "ratchet-fix-")
	if err != nil {
		return Session{}, err
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if out, err := run(runCtx, "", spec.Env, nil, "git", "clone", "--quiet", "--no-hardlinks", "--no-checkout", spec.RepoDir, dir); err != nil {
		os.RemoveAll(dir)
		return Session{}, fmt.Errorf("sandbox clone: %v: %s", err, out)
	}
	if out, err := run(runCtx, dir, spec.Env, nil, "git", "checkout", "--quiet", "--detach", spec.SHA); err != nil {
		os.RemoveAll(dir)
		return Session{}, fmt.Errorf("sandbox checkout %s: %v: %s", spec.SHA, err, out)
	}
	return Session{ID: filepath.Base(dir), Dir: dir, Env: spec.Env}, nil
}

func (Local) Exec(ctx context.Context, s Session, cmd Cmd) (Result, error) {
	if !Allowed(cmd.Kind) {
		return Result{}, fmt.Errorf("sandbox: command %q is not whitelisted", cmd.Kind)
	}
	argv, err := Argv(cmd)
	if err != nil {
		return Result{}, err
	}

	timeout := cmd.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout, stderr, err := runSep(runCtx, s.Dir, s.Env, []byte(cmd.Stdin), argv[0], argv[1:]...)
	res := Result{Output: stdout + stderr, Stdout: stdout, Stderr: stderr}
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

func (Local) Destroy(_ context.Context, s Session) error {
	if s.Dir == "" {
		return nil
	}
	return os.RemoveAll(s.Dir)
}

// Argv maps an enum onto its argv after checking the whitelist. Exported so the
// Kubernetes sandbox reuses this single source of truth instead of duplicating
// the command table.
func Argv(cmd Cmd) ([]string, error) {
	if !Allowed(cmd.Kind) {
		return nil, fmt.Errorf("sandbox: command %q is not whitelisted", cmd.Kind)
	}
	return argvFor(cmd.Kind, cmd.Args)
}

// argvFor maps an enum onto an argv. No shell is involved, so nothing in Args
// can be re-interpreted as a command separator.
func argvFor(kind Command, args []string) ([]string, error) {
	switch kind {
	case CmdGitApplyCheck:
		return []string{"git", "apply", "--check", "-"}, nil
	case CmdGitApply:
		return []string{"git", "apply", "-"}, nil
	case CmdGitCheckoutBranch:
		if len(args) != 1 || !validBranch(args[0]) {
			return nil, fmt.Errorf("invalid branch name %q", args)
		}
		return []string{"git", "checkout", "-b", args[0]}, nil
	case CmdGitCheckoutDetach:
		if len(args) != 1 || !shaLike(args[0]) {
			return nil, fmt.Errorf("invalid commit sha %q", args)
		}
		return []string{"git", "checkout", "--detach", args[0]}, nil
	case CmdGitCommit:
		msg := "fix: automated remediation"
		if len(args) == 1 && args[0] != "" {
			msg = args[0]
		}
		return []string{"git", "commit", "--no-verify", "-a", "-m", msg}, nil
	case CmdGitRevert:
		return []string{"git", "checkout", "--", "."}, nil
	case CmdGitDiff:
		return []string{"git", "diff"}, nil
	case CmdGitRevParse:
		return []string{"git", "rev-parse", "HEAD"}, nil
	case CmdMavenOfflineTest:
		return []string{"mvn", "-o", "-B", "-q", "test"}, nil
	case CmdMavenOfflineCompile:
		return []string{"mvn", "-o", "-B", "-q", "-DskipTests", "compile"}, nil
	case CmdGradleTest:
		return []string{"gradle", "--offline", "-q", "test"}, nil
	}
	return nil, fmt.Errorf("unmapped command %q", kind)
}

// shaLike accepts only hex, so a ref name or an option can never reach the
// checkout call.
func shaLike(s string) bool {
	if len(s) < 7 || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func validBranch(name string) bool {
	if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\n\x00") {
		return false
	}
	return true
}

func run(ctx context.Context, dir string, env []string, stdin []byte, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	cmd.Env = append(cmd.Env, env...)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runSep is run() with the two streams captured separately. Output stays the
// concatenation so a caller that only needs the combined text is unaffected.
func runSep(ctx context.Context, dir string, env []string, stdin []byte, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	cmd.Env = append(cmd.Env, env...)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return out.String(), errBuf.String(), err
}
