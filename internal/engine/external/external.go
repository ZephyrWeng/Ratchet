// Package external runs a configured scanner and ingests the SARIF it produces.
//
// The argv comes from deployment configuration, never from a request, so a
// caller cannot choose what gets executed — the same boundary the sandbox
// enforces with its command enum. Placeholders {dir} and {out} are the only
// substitution allowed.
package external

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/sarif"
)

// Runner exists so the adapter can be tested without spawning processes.
type Runner interface {
	Run(ctx context.Context, dir string, argv []string, env []string, timeout time.Duration) (string, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, dir string, argv []string, env []string, timeout time.Duration) (string, error) {
	if len(argv) == 0 {
		return "", fmt.Errorf("empty argv")
	}
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()

	if runCtx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("timed out after %s", timeout)
	}
	return string(out), err
}

type Engine struct {
	NameStr  string
	KindHint engine.Kind
	Argv     []string
	OutName  string
	Timeout  time.Duration
	Env      []string
	// KeepReport leaves the generated SARIF in the repo for debugging.
	KeepReport bool
	Runner     Runner
}

func (e *Engine) Name() string {
	if e.NameStr == "" {
		return "external"
	}
	return e.NameStr
}

func (e *Engine) Kind() engine.Kind {
	if e.KindHint == "" {
		return engine.KindSAST
	}
	return e.KindHint
}

func (e *Engine) Version(context.Context) (string, error) {
	return "external:" + e.Name(), nil
}

func (e *Engine) Scan(ctx context.Context, req engine.Request) (engine.Artifact, error) {
	if len(e.Argv) == 0 {
		return engine.Artifact{}, fmt.Errorf("engine %s has no argv configured", e.Name())
	}

	outName := e.OutName
	if outName == "" {
		outName = "ratchet-report.sarif"
	}
	outPath := filepath.Join(req.RepoDir, outName)

	// A report left over from a previous run would make a failed engine look
	// successful, which is the worst possible failure mode here.
	_ = os.Remove(outPath)

	argv := expand(e.Argv, req.RepoDir, outPath)
	runner := e.Runner
	if runner == nil {
		runner = ExecRunner{}
	}

	output, err := runner.Run(ctx, req.RepoDir, argv, e.Env, e.Timeout)
	if err != nil {
		return engine.Artifact{}, fmt.Errorf("engine %s failed: %v: %s", e.Name(), err, tail(output, 800))
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		return engine.Artifact{}, fmt.Errorf("engine %s produced no report at %s: %s",
			e.Name(), outPath, tail(output, 400))
	}
	if !e.KeepReport {
		defer os.Remove(outPath)
	}

	return engine.Artifact{Ref: outPath, Data: data}, nil
}

func (e *Engine) Normalize(a engine.Artifact) ([]vuln.Raw, error) {
	log, err := sarif.Parse(bytes.NewReader(a.Data))
	if err != nil {
		return nil, fmt.Errorf("engine %s emitted invalid SARIF: %w", e.Name(), err)
	}
	return sarif.Normalize(log, e.Name(), a.Ref), nil
}

// expand substitutes only the two documented placeholders. Any other braces are
// left untouched so a stray "{x}" cannot silently become an empty argument.
//
// Paths are emitted with forward slashes because the placeholder is usually a
// docker bind mount: "D:////repo:/src" is unreliable on Windows, "D:/repo:/src" is not.
func expand(argv []string, dir, out string) []string {
	dir = filepath.ToSlash(dir)
	out = filepath.ToSlash(out)

	result := make([]string, len(argv))
	for i, a := range argv {
		a = strings.ReplaceAll(a, "{dir}", dir)
		a = strings.ReplaceAll(a, "{out}", out)
		result[i] = a
	}
	return result
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
