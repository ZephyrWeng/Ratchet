// Package api holds the payloads exchanged over MCP.
//
// Every response carries success plus an optional error body. That shape is
// deliberate: a business failure ("this vulnerability does not exist") is a
// normal answer the caller must branch on, not a transport error that looks
// like the server broke.
package api

import (
	"ratchet/internal/core/coverage"
	"ratchet/internal/core/vuln"
	"ratchet/internal/task"
)

type Body struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type ScanInput struct {
	RepoURL  string   `json:"repo_url" jsonschema:"repository URL, or an absolute server-side path"`
	BaseRef  string   `json:"base_ref,omitempty" jsonschema:"base ref; omit for a full scan"`
	HeadRef  string   `json:"head_ref" jsonschema:"head ref; resolved to an immutable SHA before scanning"`
	Engines  []string `json:"engines,omitempty" jsonschema:"engine names to run; defaults to all registered"`
	ScanMode string   `json:"scan_mode,omitempty" jsonschema:"incremental or full; inferred when empty"`
}

type ScanOutput struct {
	Success bool   `json:"success"`
	TaskID  string `json:"task_id,omitempty"`
	State   string `json:"state"`
	Error   *Body  `json:"error,omitempty"`
}

type ReportInput struct {
	TaskID   string   `json:"task_id"`
	Severity []string `json:"severity,omitempty" jsonschema:"filter by severity: critical, high, medium, low, info"`
	Status   []string `json:"status,omitempty" jsonschema:"filter by status: new, existing, reopened, fixed"`
	Offset   int      `json:"offset,omitempty"`
	Limit    int      `json:"limit,omitempty" jsonschema:"page size, default 50, max 500"`
}

type ReportOutput struct {
	Success  bool               `json:"success"`
	TaskID   string             `json:"task_id"`
	State    string             `json:"state"`
	Total    int                `json:"total"`
	Offset   int                `json:"offset"`
	Limit    int                `json:"limit"`
	Summary  Summary            `json:"summary"`
	Coverage *coverage.Coverage `json:"coverage,omitempty"`
	Items    []vuln.Finding     `json:"items"`
	Error    *Body              `json:"error,omitempty"`
}

type Summary struct {
	Total    int `json:"total"`
	New      int `json:"new"`
	Existing int `json:"existing"`
	Reopened int `json:"reopened"`
	Fixed    int `json:"fixed"`
	Changed  int `json:"changed"`
}

type DetailInput struct {
	TaskID string `json:"task_id,omitempty" jsonschema:"limit the lookup to one scan; omit to search the latest"`
	VulnID string `json:"vuln_id"`
}

type DetailOutput struct {
	Success bool          `json:"success"`
	Finding *vuln.Finding `json:"finding,omitempty"`
	Snippet string        `json:"snippet,omitempty"`
	Error   *Body         `json:"error,omitempty"`
}

type FixInput struct {
	VulnID         string   `json:"vuln_id"`
	RepoURL        string   `json:"repo_url"`
	Ref            string   `json:"ref" jsonschema:"commit SHA to fix against; a moving branch is rejected"`
	MaxIterations  int      `json:"max_iterations,omitempty" jsonschema:"default 3"`
	VerifyCommands []string `json:"verify_commands,omitempty" jsonschema:"whitelisted verify commands, e.g. mvn_offline_test"`
	CommitMode     string   `json:"commit_mode,omitempty" jsonschema:"branch or patch_only"`
	PRTargetBranch string   `json:"pr_target_branch,omitempty"`
}

type FixOutput struct {
	Success bool   `json:"success"`
	TaskID  string `json:"task_id,omitempty"`
	State   string `json:"state"`
	Error   *Body  `json:"error,omitempty"`
}

type StatusInput struct {
	TaskID string `json:"task_id"`
}

type StatusOutput struct {
	Success       bool            `json:"success"`
	TaskID        string          `json:"task_id"`
	Type          string          `json:"type"`
	State         string          `json:"state"`
	Progress      int             `json:"progress"`
	Iteration     int             `json:"iteration,omitempty"`
	MaxIterations int             `json:"max_iterations,omitempty"`
	ErrorCode     string          `json:"error_code,omitempty"`
	ErrorMsg      string          `json:"error_msg,omitempty"`
	Logs          []task.LogEntry `json:"logs"`
	Result        *task.FixResult `json:"result,omitempty"`
	FindingsTotal int             `json:"findings_total,omitempty"`
	Error         *Body           `json:"error,omitempty"`
}
