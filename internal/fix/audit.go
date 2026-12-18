package fix

import (
	"context"
	"fmt"
	"strings"
	"time"

	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

const (
	// maxCommandOutput caps how much of one stream is stored per command.
	// Enough for a full Maven error report; anything larger keeps its head and
	// tail so neither the cause nor the verdict is lost.
	maxCommandOutput = 64 << 10
	// maxCommandRecords bounds the table for a task stuck in long retries.
	maxCommandRecords = 200
)

// auditingSandbox decorates the sandbox so every command a fix runs lands in
// the task's audit table with both output streams, keeping the evidence that
// otherwise only lived in memory and vanished with the sandbox.
type auditingSandbox struct {
	inner sandbox.Sandbox
	t     *task.Task
	save  func(*task.Task) error
}

func (a *auditingSandbox) Prepare(ctx context.Context, spec sandbox.Spec) (sandbox.Session, error) {
	return a.inner.Prepare(ctx, spec)
}

func (a *auditingSandbox) Destroy(ctx context.Context, s sandbox.Session) error {
	return a.inner.Destroy(ctx, s)
}

func (a *auditingSandbox) Exec(ctx context.Context, s sandbox.Session, cmd sandbox.Cmd) (sandbox.Result, error) {
	argv, _ := sandbox.Argv(cmd)
	started := time.Now()
	res, err := a.inner.Exec(ctx, s, cmd)

	seq := 1
	if n := len(a.t.Commands); n > 0 {
		seq = a.t.Commands[n-1].Seq + 1
	}
	rec := task.CommandRecord{
		Seq:        seq,
		Stage:      string(a.t.State),
		Kind:       string(cmd.Kind),
		Argv:       argv,
		StdinBytes: len(cmd.Stdin),
		StartedAt:  started.UTC(),
		DurationMs: time.Since(started).Milliseconds(),
		ExitCode:   res.ExitCode,
		TimedOut:   res.TimedOut,
	}
	stdout, stderr := res.Stdout, res.Stderr
	if stdout == "" && stderr == "" {
		// A sandbox that only fills the combined stream (tests, older fakes)
		// must not lose its output from the audit.
		stdout = res.Output
	}
	if err != nil {
		if stderr != "" && !strings.HasSuffix(stderr, "\n") {
			stderr += "\n"
		}
		stderr += err.Error()
		if rec.ExitCode == 0 {
			rec.ExitCode = -1
		}
	}
	rec.TotalBytes = len(stdout) + len(stderr)
	var cutOut, cutErr bool
	rec.Stdout, cutOut = clipStream(stdout, maxCommandOutput)
	rec.Stderr, cutErr = clipStream(stderr, maxCommandOutput)
	rec.Truncated = cutOut || cutErr

	a.t.Commands = append(a.t.Commands, rec)
	if len(a.t.Commands) > maxCommandRecords {
		a.t.Commands = a.t.Commands[len(a.t.Commands)-maxCommandRecords:]
	}
	if a.save != nil {
		_ = a.save(a.t)
	}
	return res, err
}

// clipStream keeps the head and tail of an oversized stream with an explicit
// marker; dropping either end silently would hide the command or the failure.
func clipStream(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	head := max * 3 / 4
	tail := max - head
	return s[:head] + fmt.Sprintf("\n... [truncated %d bytes] ...\n", len(s)-max) + s[len(s)-tail:], true
}
