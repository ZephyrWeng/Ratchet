package fix

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

// scriptSandbox returns canned results, so the audit wrapper can be exercised
// without a real process.
type scriptSandbox struct {
	res   sandbox.Result
	err   error
	calls int
}

func (s *scriptSandbox) Prepare(context.Context, sandbox.Spec) (sandbox.Session, error) {
	return sandbox.Session{Dir: "unused"}, nil
}
func (s *scriptSandbox) Destroy(context.Context, sandbox.Session) error { return nil }
func (s *scriptSandbox) Exec(_ context.Context, _ sandbox.Session, _ sandbox.Cmd) (sandbox.Result, error) {
	s.calls++
	return s.res, s.err
}

func TestAuditRecordsBothStreamsAndMetadata(t *testing.T) {
	tk := &task.Task{State: task.StateVerifying}
	a := &auditingSandbox{inner: &scriptSandbox{res: sandbox.Result{Stdout: "ok\n", Stderr: "warn\n"}}, t: tk}
	saves := 0
	a.save = func(*task.Task) error { saves++; return nil }

	if _, err := a.Exec(context.Background(), sandbox.Session{}, sandbox.Cmd{Kind: sandbox.CmdGitDiff}); err != nil {
		t.Fatal(err)
	}
	if len(tk.Commands) != 1 || saves != 1 {
		t.Fatalf("commands=%d saves=%d", len(tk.Commands), saves)
	}
	rec := tk.Commands[0]
	if rec.Seq != 1 || rec.Stage != "verifying" || rec.Kind != string(sandbox.CmdGitDiff) {
		t.Errorf("metadata wrong: seq=%d stage=%q kind=%q", rec.Seq, rec.Stage, rec.Kind)
	}
	if len(rec.Argv) == 0 {
		t.Error("argv must be recorded")
	}
	if rec.Stdout != "ok\n" || rec.Stderr != "warn\n" {
		t.Errorf("streams not kept apart: stdout=%q stderr=%q", rec.Stdout, rec.Stderr)
	}
	if rec.ExitCode != 0 || rec.DurationMs < 0 || rec.StartedAt.IsZero() {
		t.Errorf("exit/duration/time wrong: %+v", rec)
	}
}

func TestAuditTruncatesOversizedStreamsButKeepsBothEnds(t *testing.T) {
	tk := &task.Task{State: task.StateVerifying}
	huge := "HEAD-" + strings.Repeat("x", 200<<10) + "-TAIL"
	a := &auditingSandbox{inner: &scriptSandbox{res: sandbox.Result{Stdout: huge, Stderr: "e"}}, t: tk}
	if _, err := a.Exec(context.Background(), sandbox.Session{}, sandbox.Cmd{Kind: sandbox.CmdGitDiff}); err != nil {
		t.Fatal(err)
	}
	rec := tk.Commands[0]
	if !rec.Truncated {
		t.Fatal("oversized output must be marked truncated")
	}
	if rec.TotalBytes != len(huge)+1 {
		t.Errorf("total bytes = %d, want %d", rec.TotalBytes, len(huge)+1)
	}
	if len(rec.Stdout) > maxCommandOutput+200 {
		t.Errorf("stored %d bytes, over the budget %d", len(rec.Stdout), maxCommandOutput)
	}
	if !strings.HasPrefix(rec.Stdout, "HEAD-") || !strings.HasSuffix(rec.Stdout, "-TAIL") {
		t.Error("both the head and the tail must survive")
	}
	if !strings.Contains(rec.Stdout, "truncated") {
		t.Error("the cut must be labelled")
	}
}

func TestAuditRecordsTheErrorAndExitCode(t *testing.T) {
	tk := &task.Task{State: task.StateVerifying}
	a := &auditingSandbox{inner: &scriptSandbox{
		res: sandbox.Result{Stderr: "fatal: not a git repository"},
		err: errors.New("exit status 128"),
	}, t: tk}
	if _, err := a.Exec(context.Background(), sandbox.Session{}, sandbox.Cmd{Kind: sandbox.CmdGitDiff}); err == nil {
		t.Fatal("the error must pass through")
	}
	rec := tk.Commands[0]
	if rec.ExitCode == 0 {
		t.Error("a command that returned an error must not look successful")
	}
	if !strings.Contains(rec.Stderr, "not a git repository") || !strings.Contains(rec.Stderr, "exit status 128") {
		t.Errorf("stderr lost evidence: %q", rec.Stderr)
	}
}

func TestAuditFallsBackToTheCombinedStream(t *testing.T) {
	tk := &task.Task{State: task.StateVerifying}
	a := &auditingSandbox{inner: &scriptSandbox{res: sandbox.Result{Output: "combined only", ExitCode: 1}}, t: tk}
	if _, err := a.Exec(context.Background(), sandbox.Session{}, sandbox.Cmd{Kind: sandbox.CmdGitDiff}); err != nil {
		t.Fatal(err)
	}
	if tk.Commands[0].Stdout != "combined only" {
		t.Errorf("output = %q", tk.Commands[0].Stdout)
	}
}

func TestAuditTableIsBounded(t *testing.T) {
	tk := &task.Task{State: task.StateVerifying}
	a := &auditingSandbox{inner: &scriptSandbox{res: sandbox.Result{Output: "."}}, t: tk}
	for i := 0; i < maxCommandRecords+5; i++ {
		if _, err := a.Exec(context.Background(), sandbox.Session{}, sandbox.Cmd{Kind: sandbox.CmdGitDiff}); err != nil {
			t.Fatal(err)
		}
	}
	if len(tk.Commands) != maxCommandRecords {
		t.Fatalf("kept %d records, want the last %d", len(tk.Commands), maxCommandRecords)
	}
	last := tk.Commands[len(tk.Commands)-1]
	if last.Seq != maxCommandRecords+5 {
		t.Errorf("seq of the newest record = %d", last.Seq)
	}
}
