// Package mcpserver exposes the five tools over MCP. It contains no business
// logic: it validates input, creates a task, and maps failures onto the fixed
// error vocabulary. Everything else belongs to the pipeline behind the manager.
package mcpserver

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"ratchet/internal/api"
	"ratchet/internal/core/scope"
	"ratchet/internal/engine"
	"ratchet/internal/task"
)

type Config struct {
	Manager  *task.Manager
	Registry *engine.Registry
	Store    task.Store
	RepoRoot string
	// VerifyCommands overrides the compile-only default for fix tasks.
	VerifyCommands []string
	Extensions     []string
	Version        string
}

type handlers struct {
	cfg Config
}

func New(cfg Config) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "ratchet",
		Version: cfg.Version,
	}, &mcp.ServerOptions{
		Instructions: "Code vulnerability governance: incremental scanning, multi-engine aggregation, and sandboxed fix attempts.",
	})

	h := &handlers{cfg: cfg}

	mcp.AddTool(server, &mcp.Tool{
		Name: "scan_incremental",
		Description: "Start an incremental (or full) scan of a repository. Returns a task id immediately; " +
			"poll get_task_status or call get_scan_report once the task reaches a terminal state.",
	}, h.scanIncremental)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_scan_report",
		Description: "Read the unified vulnerability list for a scan task, paginated and filterable by severity and status.",
	}, h.getScanReport)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_vulnerability_detail",
		Description: "Read one finding in full, including every engine assertion that contributed to it.",
	}, h.getVulnerabilityDetail)

	mcp.AddTool(server, &mcp.Tool{
		Name: "fix_vulnerability",
		Description: "Start a sandboxed fix attempt for one vulnerability. Returns a task id; " +
			"the attempt iterates at most max_iterations times and never merges by itself.",
	}, h.fixVulnerability)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_task_status",
		Description: "Poll a task's state, progress, iteration count, audit log and result.",
	}, h.getTaskStatus)

	return server
}

// resolveRepo accepts an existing server-side directory. URL cloning is
// intentionally absent: it needs credentials and egress rules that belong to
// deployment, not to a request handler. Failing loudly beats cloning silently
// into the wrong place.
func (h *handlers) resolveRepo(repoURL string) (string, error) {
	if repoURL == "" {
		return "", fmt.Errorf("repo_url is required")
	}
	if fi, err := os.Stat(repoURL); err == nil && fi.IsDir() {
		return filepath.Abs(repoURL)
	}
	if h.cfg.RepoRoot != "" {
		candidate := filepath.Join(h.cfg.RepoRoot, repoURL)
		if fi, err := os.Stat(candidate); err == nil && fi.IsDir() {
			return filepath.Abs(candidate)
		}
	}
	return "", fmt.Errorf("repository %q not found on the server", repoURL)
}

func (h *handlers) scanIncremental(ctx context.Context, _ *mcp.CallToolRequest, in api.ScanInput) (*mcp.CallToolResult, api.ScanOutput, error) {
	dir, err := h.resolveRepo(in.RepoURL)
	if err != nil {
		return nil, api.ScanOutput{Success: false, State: string(task.StateFailed), Error: &api.Body{
			Code: string(task.CodeRepoNotFound), Message: err.Error(),
		}}, nil
	}

	if in.HeadRef == "" {
		in.HeadRef = "HEAD"
	}
	if err := validateRefInput(in.BaseRef, in.HeadRef); err != nil {
		return nil, api.ScanOutput{Success: false, State: string(task.StateFailed), Error: &api.Body{
			Code: string(task.CodeRefNotFound), Message: err.Error(),
		}}, nil
	}

	engines := in.Engines
	if len(engines) == 0 {
		engines = h.cfg.Registry.Names()
	}
	if len(engines) == 0 {
		return nil, api.ScanOutput{Success: false, State: string(task.StateFailed), Error: &api.Body{
			Code: string(task.CodeEngineUnavail), Message: "no engine configured",
		}}, nil
	}

	mode := parseMode(in.ScanMode, in.BaseRef)

	t := &task.Task{
		Type:       task.TypeScan,
		RepoURL:    in.RepoURL,
		RepoDir:    dir,
		BaseRef:    in.BaseRef,
		HeadRef:    in.HeadRef,
		Mode:       mode,
		Engines:    engines,
		Extensions: append([]string(nil), h.cfg.Extensions...),
	}
	if err := h.cfg.Manager.Submit(t); err != nil {
		return nil, api.ScanOutput{Success: false, State: string(task.StateFailed), Error: &api.Body{
			Code: string(task.CodeInternal), Message: err.Error(),
		}}, nil
	}

	return nil, api.ScanOutput{Success: true, TaskID: t.ID, State: string(t.State)}, nil
}

func (h *handlers) getTaskStatus(ctx context.Context, _ *mcp.CallToolRequest, in api.StatusInput) (*mcp.CallToolResult, api.StatusOutput, error) {
	t, err := h.cfg.Manager.Get(in.TaskID)
	if err != nil {
		return nil, api.StatusOutput{Success: false, TaskID: in.TaskID, Error: &api.Body{
			Code: string(task.CodeTaskNotFound), Message: err.Error(),
		}}, nil
	}

	out := api.StatusOutput{
		Success:       true,
		TaskID:        t.ID,
		Type:          string(t.Type),
		State:         string(t.State),
		Progress:      t.Progress,
		Iteration:     t.Iteration,
		MaxIterations: t.MaxIterations,
		ErrorCode:     string(t.ErrorCode),
		ErrorMsg:      t.ErrorMsg,
		Logs:          append([]task.LogEntry{}, t.Logs...),
		Result:        t.Result,
		FindingsTotal: len(t.Findings),
	}
	return nil, out, nil
}

func parseMode(raw, baseRef string) scope.Mode {
	switch strings.ToLower(raw) {
	case "full":
		return scope.ModeFull
	case "incremental":
		return scope.ModeIncremental
	}
	if baseRef == "" {
		return scope.ModeFull
	}
	return scope.ModeIncremental
}

func validateRefInput(base, head string) error {
	for _, ref := range []string{base, head} {
		if ref == "" {
			continue
		}
		if err := scope.ValidateRef(ref); err != nil {
			return err
		}
	}
	return nil
}

// engineNames returns a stable list for diagnostics.
func (h *handlers) engineNames() []string {
	names := h.cfg.Registry.Names()
	sort.Strings(names)
	return names
}
