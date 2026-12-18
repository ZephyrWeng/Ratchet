package task

import (
	"fmt"
	"time"

	"ratchet/internal/core/coverage"
	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
)

// Type separates the two kinds of work that share one lifecycle table.
type Type string

const (
	TypeScan Type = "scan"
	TypeFix  Type = "fix"
)

// State is the task state machine. Terminal states are immutable once written:
// audit depends on a run not being able to change its own verdict afterwards.
type State string

const (
	StateQueued      State = "queued"
	StateScoping     State = "scoping"
	StateScanning    State = "scanning"
	StateAggregating State = "aggregating"

	StatePreparing  State = "preparing"
	StateEditing    State = "editing"
	StateVerifying  State = "verifying"
	StateRescanning State = "rescanning"
	StateCommitting State = "committing"

	StateCompleted State = "completed"
	StatePartial   State = "partial"
	StateFailed    State = "failed"
	StateSkipped   State = "skipped"
	StateNeedHuman State = "need_human"
	StateCancelled State = "cancelled"
)

// allowedTransitions is the state machine. Anything not listed is a programming
// error, not a runtime condition: it means a handler skipped a step or wrote a
// terminal state twice. Borrowed from open-code-review's ManifestBuilder, which
// validates every move instead of trusting callers to assign state directly.
var allowedTransitions = map[State][]State{
	StateQueued: {StateScoping, StatePreparing, StateFailed, StateCancelled},

	StateScoping:     {StateScanning, StateSkipped, StateFailed, StateCancelled},
	StateScanning:    {StateAggregating, StateFailed, StateCancelled},
	StateAggregating: {StateCompleted, StatePartial, StateFailed, StateCancelled},

	StatePreparing:  {StateEditing, StateNeedHuman, StateFailed, StateCancelled},
	StateEditing:    {StateVerifying, StateNeedHuman, StateFailed, StateCancelled},
	StateVerifying:  {StateRescanning, StateEditing, StateNeedHuman, StateFailed, StateCancelled},
	StateRescanning: {StateCommitting, StateEditing, StateNeedHuman, StateFailed, StateCancelled},
	StateCommitting: {StateCompleted, StateFailed, StateCancelled},
}

// Transition moves the task to a new state, rejecting anything the machine does
// not allow. Re-entering the current state is a no-op so a retry does not have
// to special-case it.
func (t *Task) Transition(to State) error {
	// A task that has never been persisted has no state yet; treat it as queued
	// so ad-hoc construction (CLI, tests) behaves like the manager's path.
	if t.State == "" {
		t.State = StateQueued
	}
	if t.State == to {
		return nil
	}
	if t.State.Terminal() {
		return fmt.Errorf("task %s is already terminal (%s); cannot move to %s", t.ID, t.State, to)
	}
	for _, allowed := range allowedTransitions[t.State] {
		if allowed == to {
			t.State = to
			return nil
		}
	}
	return fmt.Errorf("task %s cannot move from %s to %s", t.ID, t.State, to)
}

func (s State) Terminal() bool {
	switch s {
	case StateCompleted, StatePartial, StateFailed, StateSkipped, StateNeedHuman, StateCancelled:
		return true
	}
	return false
}

// ErrorCode is the only thing a caller should branch on. It is deliberately
// finer than "failed": the platform must be able to decide retry / escalate /
// alert without parsing prose.
type ErrorCode string

const (
	CodeRepoNotFound   ErrorCode = "REPO_NOT_FOUND"
	CodeRefNotFound    ErrorCode = "REF_NOT_FOUND"
	CodePermission     ErrorCode = "PERMISSION_DENIED"
	CodeEngineUnavail  ErrorCode = "ENGINE_UNAVAILABLE"
	CodeSandboxFailed  ErrorCode = "SANDBOX_FAILED"
	CodeSandboxTimeout ErrorCode = "SANDBOX_TIMEOUT"
	CodeVerifyFailed   ErrorCode = "VERIFY_FAILED"
	CodeVerifyTimeout  ErrorCode = "VERIFY_TIMEOUT"
	CodeIterationLimit ErrorCode = "ITERATION_EXCEEDED"
	CodeCommitFailed   ErrorCode = "COMMIT_FAILED"
	CodeVulnNotFound   ErrorCode = "VULN_NOT_FOUND"
	CodeTaskNotFound   ErrorCode = "TASK_NOT_FOUND"
	CodeResumeMismatch ErrorCode = "RESUME_IDENTITY_MISMATCH"
	CodeRefDrift       ErrorCode = "REF_DRIFT"
	CodeBaselineStale  ErrorCode = "BASELINE_STALE"
	CodeInternal       ErrorCode = "INTERNAL"
)

type LogEntry struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"`
	Stage   string    `json:"stage,omitempty"`
	Message string    `json:"message"`
}

type FixResult struct {
	Patched      bool   `json:"patched"`
	Branch       string `json:"branch,omitempty"`
	CommitSHA    string `json:"commit_sha,omitempty"`
	PRURL        string `json:"pr_url,omitempty"`
	Diff         string `json:"diff,omitempty"`
	VerifyOutput string `json:"verify_output,omitempty"`
	Iterations   int    `json:"iterations"`
	Reason       string `json:"reason,omitempty"`
}

// Task is one unit of asynchronous work, persisted between every state change.
type Task struct {
	ID         string     `json:"id"`
	Type       Type       `json:"type"`
	State      State      `json:"state"`
	RepoURL    string     `json:"repo_url"`
	RepoDir    string     `json:"repo_dir"`
	BaseRef    string     `json:"base_ref,omitempty"`
	HeadRef    string     `json:"head_ref,omitempty"`
	Mode       scope.Mode `json:"mode,omitempty"`
	Engines    []string   `json:"engines,omitempty"`
	Extensions []string   `json:"extensions,omitempty"`
	// InputIdentity fingerprints what this task examines, captured once the
	// endpoints are frozen. Resume refuses to continue when it no longer matches.
	InputIdentity string `json:"input_identity,omitempty"`
	CreatedBy     string `json:"created_by,omitempty"`

	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`

	ErrorCode ErrorCode  `json:"error_code,omitempty"`
	ErrorMsg  string     `json:"error_msg,omitempty"`
	Progress  int        `json:"progress"`
	Logs      []LogEntry `json:"logs,omitempty"`
	// Commands is the per-command audit table: every sandbox command with its
	// argv, exit code and the stdout/stderr it printed.
	Commands []CommandRecord `json:"commands,omitempty"`

	Resolution *scope.Resolution  `json:"resolution,omitempty"`
	Findings   []vuln.Finding     `json:"findings,omitempty"`
	Coverage   *coverage.Coverage `json:"coverage,omitempty"`

	VulnID         string        `json:"vuln_id,omitempty"`
	SourceTaskID   string        `json:"source_task_id,omitempty"`
	Target         *vuln.Finding `json:"target,omitempty"`
	Ref            string        `json:"ref,omitempty"`
	VerifyCommands []string      `json:"verify_commands,omitempty"`
	CommitMode     string        `json:"commit_mode,omitempty"`
	PRTargetBranch string        `json:"pr_target_branch,omitempty"`
	Iteration      int           `json:"iteration,omitempty"`
	MaxIterations  int           `json:"max_iterations,omitempty"`
	Result         *FixResult    `json:"result,omitempty"`
}

// Log appends to the task's audit trail. Callers must persist afterwards.
func (t *Task) Log(level, stage, msg string) {
	t.Logs = append(t.Logs, LogEntry{
		At:      time.Now().UTC(),
		Level:   level,
		Stage:   stage,
		Message: msg,
	})
	// Keep the trail bounded: a 300-repo deployment cannot keep unbounded logs
	// in the task record.
	if len(t.Logs) > 200 {
		t.Logs = t.Logs[len(t.Logs)-200:]
	}
}

// Fail writes a terminal failure. It is idempotent so a deferred cleanup cannot
// overwrite the real cause with a secondary error. Every non-terminal state
// allows "failed", so the transition can only be rejected when the task is
// already terminal — which the guard above covers.
func (t *Task) Fail(code ErrorCode, msg string) {
	if t.State.Terminal() {
		return
	}
	_ = t.Transition(StateFailed)
	t.ErrorCode = code
	t.ErrorMsg = msg
	now := time.Now().UTC()
	t.FinishedAt = &now
	t.Log("error", string(t.State), msg)
}
