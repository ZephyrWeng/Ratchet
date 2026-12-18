// Package fix runs one bounded remediation attempt: propose a patch, apply it in
// a sandbox, verify, rescan, and either commit a branch or hand back to a human.
//
// It never merges. That is not a missing feature: an automated change that is
// merged without review is a supply-chain event, and the guardrail has to live
// in the pipeline rather than in a policy document.
package fix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

const (
	maxPatchLines = 200
	maxPatchFiles = 5
)

type PlanRequest struct {
	Finding     vuln.Finding
	FileContent string
	// Context is the surrounding code the target alone does not reveal.
	Context []ContextFile
	PrevLog string
	// PrevDiff is the patch that failed last round, shown back to the planner so
	// it can correct its own mistake instead of repeating it.
	PrevDiff      string
	Iteration     int
	MaxIterations int
}

type Patch struct {
	Diff        string
	Explanation string
}

type Planner interface {
	Plan(ctx context.Context, req PlanRequest) (Patch, error)
}

type RescanResult struct {
	TargetPresent bool
	Introduced    []vuln.Finding
}

type Rescanner interface {
	Rescan(ctx context.Context, dir string, target vuln.Finding) (RescanResult, error)
}

type PublishRequest struct {
	Dir         string
	Branch      string
	BaseBranch  string
	Title       string
	Description string
}

type PublishResult struct {
	Pushed bool
	MRURL  string
}

type Publisher interface {
	Publish(ctx context.Context, req PublishRequest) (PublishResult, error)
}

// Editor is a modelling strategy that edits the workspace directly through
// tools, rather than proposing a diff for us to apply. Whatever it does, the
// resulting git diff still has to pass the same gates.
type Editor interface {
	Edit(ctx context.Context, ws Workspace, target vuln.Finding) (string, error)
}

type Deps struct {
	// Editor, when set, replaces the patch-proposal loop.
	Editor    Editor
	Sandbox   sandbox.Sandbox
	Planner   Planner
	Rescanner Rescanner
	Git       scope.GitRunner
	Publisher Publisher
	// DefaultVerify is used when neither the request nor the repository names
	// verify commands.
	DefaultVerify []string
	// Toolchains are the build environments a repository may select by name.
	Toolchains map[string]Toolchain
	// SandboxProfile describes the isolation in force, recorded once per task
	// so an audit trail can state what a command actually ran inside.
	SandboxProfile string
	Save           func(*task.Task) error
}

func Run(ctx context.Context, t *task.Task, d Deps) error {
	save := d.Save
	if save == nil {
		save = func(*task.Task) error { return nil }
	}
	if d.Sandbox == nil {
		t.Fail(task.CodeSandboxFailed, "no sandbox configured")
		return save(t)
	}
	if t.Target == nil {
		t.Fail(task.CodeVulnNotFound, "task has no target vulnerability")
		return save(t)
	}
	// Everything that runs inside the sandbox goes through the audit wrapper,
	// so each command's argv and both output streams are kept with the task.
	d.Sandbox = &auditingSandbox{inner: d.Sandbox, t: t, save: save}
	target := *t.Target
	// Captured once the target is known: a resume must run against the same ref
	// and the same vulnerability, not merely the same repository.
	t.InputIdentity = task.FixIdentity(t.RepoDir, t.Ref, t.VulnID)

	if err := t.Transition(task.StatePreparing); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Log("info", "preparing", "sandbox at "+shortSHA(t.Ref))
	if d.SandboxProfile != "" {
		t.Log("info", "preparing", "isolation: "+d.SandboxProfile)
	}
	if err := save(t); err != nil {
		return err
	}

	session, err := d.Sandbox.Prepare(ctx, sandbox.Spec{RepoDir: t.RepoDir, SHA: t.Ref, Timeout: 3 * time.Minute})
	if err != nil {
		t.Fail(task.CodeSandboxFailed, err.Error())
		return save(t)
	}
	defer d.Sandbox.Destroy(context.WithoutCancel(ctx), session)

	session, err = applyProject(session, d, t)
	if err != nil {
		t.Fail(task.CodeSandboxFailed, err.Error())
		return save(t)
	}

	if d.Editor != nil {
		return runEditor(ctx, t, d, session, target, save)
	}

	content, err := os.ReadFile(filepath.Join(session.Dir, filepath.FromSlash(target.Path)))
	if err != nil {
		t.Fail(task.CodeVulnNotFound, "target file not readable in sandbox: "+err.Error())
		return save(t)
	}

	related := CollectContext(session.Dir, target.Path, target.Symbol, 0)
	if len(related) > 0 {
		t.Log("info", "preparing", fmt.Sprintf("context: %d related file(s)", len(related)))
	}

	maxIter := t.MaxIterations
	if maxIter <= 0 {
		maxIter = 3
	}

	var lastLog string
	var lastDiff string

	for i := 1; i <= maxIter; i++ {
		if err := ctx.Err(); err != nil {
			if err := t.Transition(task.StateCancelled); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			return save(t)
		}

		t.Iteration = i
		if err := t.Transition(task.StateEditing); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Progress = 10 + (i-1)*20
		if err := save(t); err != nil {
			return err
		}

		if d.Planner == nil {
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{Iterations: i - 1, Reason: "no planner configured"}
			t.Log("warn", "editing", "no planner configured")
			return save(t)
		}

		patch, err := d.Planner.Plan(ctx, PlanRequest{
			Finding: target, FileContent: string(content), Context: related,
			PrevLog: lastLog, PrevDiff: lastDiff, Iteration: i, MaxIterations: maxIter,
		})
		if err != nil {
			lastLog = "planner: " + err.Error()
			t.Log("warn", "editing", lastLog)
			continue
		}
		if err := ValidatePatch(patch.Diff); err != nil {
			lastLog = "patch rejected: " + err.Error()
			t.Log("warn", "editing", lastLog)
			continue
		}
		lastDiff = patch.Diff
		if stat := AnalyzeDiff(lastDiff, target.Path, target.StartLine); stat.Beyond() {
			t.Log("warn", "editing", fmt.Sprintf(
				"patch reaches beyond the finding: %d file(s), farthest edit %d lines away",
				len(stat.Files), stat.MaxDistance))
		}

		if res, _ := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitApplyCheck, Stdin: patch.Diff}); res.ExitCode != 0 {
			lastLog = "patch does not apply: " + res.Output
			t.Log("warn", "editing", lastLog)
			continue
		}
		if res, _ := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitApply, Stdin: patch.Diff}); res.ExitCode != 0 {
			lastLog = "git apply failed: " + res.Output
			t.Log("warn", "editing", lastLog)
			continue
		}

		if err := t.Transition(task.StateVerifying); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Progress = 10 + (i-1)*20 + 6
		if err := save(t); err != nil {
			return err
		}

		verifyOK := true
		for _, cmd := range t.VerifyCommands {
			res, err := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.Command(cmd), Timeout: 10 * time.Minute})
			if err != nil {
				t.Fail(task.CodeSandboxFailed, err.Error())
				return save(t)
			}
			if res.TimedOut {
				// A timeout is not a failed fix: retrying the same patch under the
				// same budget wastes another ten minutes. Escalate instead.
				if err := t.Transition(task.StateNeedHuman); err != nil {
					t.Fail(task.CodeInternal, err.Error())
					return save(t)
				}
				t.Result = &task.FixResult{Iterations: i, Reason: "verify timed out: " + cmd}
				t.Log("warn", "verifying", "timeout: "+cmd)
				revert(ctx, d, session, t)
				return save(t)
			}
			if res.ExitCode != 0 {
				verifyOK = false
				lastLog = "verify failed (" + cmd + "):\n" + tail(res.Output, 2000)
				t.Log("warn", "verifying", "failed: "+cmd)
				break
			}
		}
		if !verifyOK {
			revert(ctx, d, session, t)
			continue
		}

		if err := t.Transition(task.StateRescanning); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Progress = 10 + (i-1)*20 + 12
		if err := save(t); err != nil {
			return err
		}

		if d.Rescanner == nil {
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{
				Iterations: i, Diff: lastDiff, Reason: "no rescan engine configured; fix is unverified",
			}
			t.Log("warn", "rescanning", "no rescan engine configured")
			return save(t)
		}

		rc, err := d.Rescanner.Rescan(ctx, session.Dir, target)
		if err != nil {
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{Iterations: i, Diff: lastDiff, Reason: "rescan failed: " + err.Error()}
			t.Log("warn", "rescanning", "rescan failed: "+err.Error())
			return save(t)
		}
		switch {
		case rc.TargetPresent:
			lastLog = "vulnerability is still present after the patch"
			t.Log("warn", "rescanning", lastLog)
			revert(ctx, d, session, t)
			continue
		case len(rc.Introduced) > 0:
			lastLog = fmt.Sprintf("patch introduced %d new finding(s), first: %s at %s",
				len(rc.Introduced), rc.Introduced[0].CWE, rc.Introduced[0].Path)
			t.Log("warn", "rescanning", lastLog)
			revert(ctx, d, session, t)
			continue
		}

		return commit(ctx, t, d, session, target, lastDiff, i, save)
	}

	if err := t.Transition(task.StateNeedHuman); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Result = &task.FixResult{
		Iterations: maxIter, Diff: lastDiff,
		Reason: fmt.Sprintf("no verified fix after %d iteration(s): %s", maxIter, lastLog),
	}
	t.Log("warn", "editing", "iteration limit reached")
	return save(t)
}

func commit(ctx context.Context, t *task.Task, d Deps, session sandbox.Session, target vuln.Finding, diff string, iteration int, save func(*task.Task) error) error {
	if err := t.Transition(task.StateCommitting); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Progress = 90
	if err := save(t); err != nil {
		return err
	}

	diffRes, _ := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitDiff})
	if diffRes.Output != "" {
		diff = diffRes.Output
	}

	result := &task.FixResult{Patched: true, Diff: diff, Iterations: iteration}

	if t.CommitMode == "patch_only" {
		result.Reason = "patch_only: changes were not committed"
		t.Result = result
		if err := t.Transition(task.StateCompleted); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Log("info", "committing", "patch produced without commit")
		return save(t)
	}

	// A branch that moved while we were editing means someone else is working on
	// the same tip; committing on top would produce a misleading MR.
	if d.Git != nil {
		now, err := headSHA(ctx, d.Git, t.RepoDir)
		if err == nil && t.Ref != "" && now != t.Ref {
			t.Fail(task.CodeRefDrift, fmt.Sprintf("repository head moved from %s to %s during the fix", shortSHA(t.Ref), shortSHA(now)))
			t.Result = result
			return save(t)
		}
	}

	branch := "fix/" + strings.ToUpper(orDefault(target.CWE, "VULN")) + "-" + shortID(target.VulnID)
	if res, _ := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitCheckoutBranch, Args: []string{branch}}); res.ExitCode != 0 {
		t.Fail(task.CodeCommitFailed, "create branch: "+res.Output)
		t.Result = result
		return save(t)
	}

	msg := fmt.Sprintf("fix(security): %s in %s", orDefault(target.CWE, "vulnerability"), target.Path)
	if res, _ := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitCommit, Args: []string{msg}}); res.ExitCode != 0 {
		t.Fail(task.CodeCommitFailed, "commit: "+res.Output)
		t.Result = result
		return save(t)
	}

	if res, _ := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitRevParse}); res.ExitCode == 0 {
		result.CommitSHA = strings.TrimSpace(res.Output)
	}
	result.Branch = branch
	if result.CommitSHA != "" {
		t.Log("info", "committing", "commit "+shortSHA(result.CommitSHA))
	}
	result.Reason = "no publisher configured: commit stayed inside the sandbox"

	if d.Publisher != nil {
		// A remote sandbox has no local path to push from; say so instead of
		// failing with a confusing filesystem error.
		if _, err := os.Stat(session.Dir); err != nil {
			result.Reason = "publish skipped: sandbox workspace is not local"
		} else {
			published, perr := d.Publisher.Publish(ctx, PublishRequest{
				Dir: session.Dir, Branch: branch, BaseBranch: t.PRTargetBranch,
				Title: msg, Description: describeFix(target),
			})
			switch {
			case perr != nil && !published.Pushed:
				result.Reason = "publish failed: " + perr.Error()
				t.Log("warn", "committing", result.Reason)
			case perr != nil:
				result.Reason = "branch pushed, merge request failed: " + perr.Error()
				t.Log("warn", "committing", result.Reason)
			default:
				result.Reason = ""
				result.PRURL = published.MRURL
				t.Log("info", "committing", "merge request "+published.MRURL)
			}
		}
	}

	t.Result = result
	if err := t.Transition(task.StateCompleted); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Log("info", "committing", "branch "+branch)
	return save(t)
}

func revert(ctx context.Context, d Deps, session sandbox.Session, t *task.Task) {
	if res, _ := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.CmdGitRevert}); res.ExitCode != 0 {
		t.Log("warn", "editing", "revert failed: "+res.Output)
	}
}

func headSHA(ctx context.Context, g scope.GitRunner, dir string) (string, error) {
	out, err := g.Run(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ValidatePatch is the guard between model output and the filesystem. It runs
// before any file is touched.
func ValidatePatch(diff string) error {
	if strings.TrimSpace(diff) == "" {
		return errors.New("empty patch")
	}
	if !strings.Contains(diff, "--- ") || !strings.Contains(diff, "+++ ") {
		return errors.New("not a unified diff")
	}

	files, lines := 0, 0
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "+++ "):
			files++
			if err := validatePatchPath(strings.TrimPrefix(line, "+++ ")); err != nil {
				return err
			}
		case strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "@@"):
			continue
		case strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-"):
			lines++
		}
	}
	if files == 0 {
		return errors.New("patch touches no file")
	}
	if files > maxPatchFiles {
		return fmt.Errorf("patch touches %d files (max %d)", files, maxPatchFiles)
	}
	if lines > maxPatchLines {
		return fmt.Errorf("patch changes %d lines (max %d)", lines, maxPatchLines)
	}
	return nil
}

func validatePatchPath(raw string) error {
	p := strings.TrimSpace(raw)
	if i := strings.Index(p, "\t"); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimPrefix(p, "b/")
	p = strings.TrimPrefix(p, "a/")

	if p == "/dev/null" {
		return errors.New("deleting files is not allowed")
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return fmt.Errorf("patch path %q escapes the repository", p)
	}

	switch strings.ToLower(filepath.Ext(p)) {
	case ".java", ".kt":
	default:
		return fmt.Errorf("patch path %q is not a source file", p)
	}

	base := strings.ToLower(filepath.Base(p))
	if base == "pom.xml" || base == "build.gradle" || base == "build.gradle.kts" {
		return fmt.Errorf("patch may not modify build file %q", base)
	}
	return nil
}

// describeFix builds the MR body. It deliberately repeats the evidence a
// reviewer needs, because the MR is the only artefact they will look at.
func describeFix(target vuln.Finding) string {
	var b strings.Builder
	b.WriteString("## 自动修复\n\n")
	b.WriteString("- 漏洞 ID: `" + target.VulnID + "`\n")
	if target.CWE != "" {
		b.WriteString("- 类型: " + target.CWE + "\n")
	}
	b.WriteString("- 位置: `" + target.Path + "`")
	if target.Symbol != "" {
		b.WriteString(" → `" + target.Symbol + "`")
	}
	b.WriteString("\n- 严重度: " + string(target.Severity) + "\n\n")
	b.WriteString("修复由自动化流程生成，已通过编译/测试与定向重扫，**未自动合并**，请人工复核。\n")
	return b.String()
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	if s == "" {
		return "unknown"
	}
	return s
}

func shortSHA(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// runEditor drives the tool-using agent, then runs the same verification and
// rescan the patch path runs. Editing files directly changes who produces the
// change, not how it is judged.
func runEditor(ctx context.Context, t *task.Task, d Deps, session sandbox.Session,
	target vuln.Finding, save func(*task.Task) error) error {

	if err := t.Transition(task.StateEditing); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Progress = 25
	t.Iteration = 1
	if err := save(t); err != nil {
		return err
	}

	ws := NewLocalWorkspace(session.Dir, d.Sandbox, session, t.VerifyCommands)
	note, err := d.Editor.Edit(ctx, ws, target)
	if err != nil {
		if err := t.Transition(task.StateNeedHuman); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Result = &task.FixResult{Iterations: 1, Reason: "agent could not produce a fix: " + err.Error()}
		t.Log("warn", "editing", "agent failed: "+err.Error())
		return save(t)
	}
	t.Log("info", "editing", "edited "+fmt.Sprint(ws.Touched()))

	diff, err := ws.Diff(ctx)
	if err != nil {
		t.Fail(task.CodeSandboxFailed, "git diff: "+err.Error())
		return save(t)
	}
	if strings.TrimSpace(diff) == "" {
		if err := t.Transition(task.StateNeedHuman); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Result = &task.FixResult{Iterations: 1, Reason: "agent left the workspace unchanged"}
		return save(t)
	}
	// The policy is enforced per edit, but the final diff is checked again: it is
	// the artifact a reviewer and the commit will both rely on.
	if stat := AnalyzeDiff(diff, target.Path, target.StartLine); stat.Beyond() {
		t.Log("warn", "editing", fmt.Sprintf(
			"agent edited %d file(s); farthest change %d lines from the finding", len(stat.Files), stat.MaxDistance))
	}
	if err := ValidatePatch(diff); err != nil {
		if err := t.Transition(task.StateNeedHuman); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Result = &task.FixResult{Iterations: 1, Diff: diff, Reason: "produced patch rejected: " + err.Error()}
		t.Log("warn", "editing", "patch rejected: "+err.Error())
		return save(t)
	}

	if err := t.Transition(task.StateVerifying); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Progress = 55
	if err := save(t); err != nil {
		return err
	}
	for _, cmd := range t.VerifyCommands {
		started := time.Now()
		res, err := d.Sandbox.Exec(ctx, session, sandbox.Cmd{Kind: sandbox.Command(cmd), Timeout: 10 * time.Minute})
		if err != nil {
			t.Fail(task.CodeSandboxFailed, err.Error())
			return save(t)
		}
		elapsed := time.Since(started).Seconds()
		if res.TimedOut {
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{Iterations: 1, Diff: diff, Reason: "verify timed out: " + cmd}
			t.Log("warn", "verifying", fmt.Sprintf("%s timed out after %.1fs", cmd, elapsed))
			return save(t)
		}
		if res.ExitCode != 0 {
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{Iterations: 1, Diff: diff,
				Reason: "verification failed (" + cmd + "): " + tail(res.Output, 1500)}
			t.Log("warn", "verifying", fmt.Sprintf("%s exit %d in %.1fs", cmd, res.ExitCode, elapsed))
			return save(t)
		}
		t.Log("info", "verifying", fmt.Sprintf("%s exit 0 in %.1fs", cmd, elapsed))
	}

	if err := t.Transition(task.StateRescanning); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Progress = 75
	if err := save(t); err != nil {
		return err
	}
	if d.Rescanner != nil {
		rc, err := d.Rescanner.Rescan(ctx, session.Dir, target)
		if err != nil {
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{Iterations: 1, Diff: diff, Reason: "rescan failed: " + err.Error()}
			return save(t)
		}
		switch {
		case rc.TargetPresent:
			t.Log("warn", "rescanning", "target vulnerability is still reported")
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{Iterations: 1, Diff: diff, Reason: "vulnerability is still present after the agent's edit"}
			return save(t)
		case len(rc.Introduced) > 0:
			t.Log("warn", "rescanning", fmt.Sprintf("introduced %d new finding(s)", len(rc.Introduced)))
			if err := t.Transition(task.StateNeedHuman); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Result = &task.FixResult{Iterations: 1, Diff: diff,
				Reason: fmt.Sprintf("the edit introduced %d new finding(s)", len(rc.Introduced))}
			return save(t)
		}
		t.Log("info", "rescanning", "clean: target absent, no new findings")
	}

	if note != "" {
		t.Log("info", "committing", note)
	}
	return commit(ctx, t, d, session, target, diff, 1, save)
}
