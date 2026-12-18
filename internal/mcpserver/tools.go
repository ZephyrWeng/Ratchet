package mcpserver

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"ratchet/internal/api"
	"ratchet/internal/core/vuln"
	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

const (
	defaultPageSize = 50
	maxPageSize     = 500
)

var shaPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

func (h *handlers) getScanReport(_ context.Context, _ *mcp.CallToolRequest, in api.ReportInput) (*mcp.CallToolResult, api.ReportOutput, error) {
	t, err := h.cfg.Manager.Get(in.TaskID)
	if err != nil {
		return nil, api.ReportOutput{
			Success: false, TaskID: in.TaskID,
			Error: &api.Body{Code: string(task.CodeTaskNotFound), Message: err.Error()},
		}, nil
	}

	all := t.Findings
	items := filterFindings(all, in.Severity, in.Status)

	limit := in.Limit
	if limit <= 0 {
		limit = defaultPageSize
	}
	if limit > maxPageSize {
		limit = maxPageSize
	}
	offset := in.Offset
	if offset < 0 {
		offset = 0
	}
	if offset > len(items) {
		offset = len(items)
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}

	out := api.ReportOutput{
		Success:  true,
		TaskID:   t.ID,
		State:    string(t.State),
		Total:    len(items),
		Offset:   offset,
		Limit:    limit,
		Summary:  summarize(all),
		Coverage: t.Coverage,
		Items:    append([]vuln.Finding{}, items[offset:end]...),
	}
	return nil, out, nil
}

func (h *handlers) getVulnerabilityDetail(_ context.Context, _ *mcp.CallToolRequest, in api.DetailInput) (*mcp.CallToolResult, api.DetailOutput, error) {
	if in.VulnID == "" {
		return nil, api.DetailOutput{
			Success: false,
			Error:   &api.Body{Code: string(task.CodeVulnNotFound), Message: "vuln_id is required"},
		}, nil
	}

	_, finding, err := h.lookup(in.TaskID, in.VulnID)
	if err != nil {
		return nil, api.DetailOutput{
			Success: false,
			Error:   &api.Body{Code: string(task.CodeVulnNotFound), Message: err.Error()},
		}, nil
	}

	return nil, api.DetailOutput{Success: true, Finding: finding, Snippet: finding.Sink}, nil
}

func (h *handlers) fixVulnerability(_ context.Context, _ *mcp.CallToolRequest, in api.FixInput) (*mcp.CallToolResult, api.FixOutput, error) {
	if in.VulnID == "" {
		return nil, fixError(task.CodeVulnNotFound, "vuln_id is required"), nil
	}

	// The finding comes from our own store, never from the caller's description:
	// two descriptions of one vulnerability drift apart, one does not.
	sourceTaskID, finding, err := h.lookup("", in.VulnID)
	if err != nil {
		return nil, fixError(task.CodeVulnNotFound, err.Error()), nil
	}

	dir, err := h.resolveRepo(in.RepoURL)
	if err != nil {
		return nil, fixError(task.CodeRepoNotFound, err.Error()), nil
	}

	// A branch name would move under the fix; only a resolved SHA is accepted.
	if !shaPattern.MatchString(in.Ref) {
		return nil, fixError(task.CodeRefNotFound,
			fmt.Sprintf("ref %q must be a commit SHA, not a branch or tag", in.Ref)), nil
	}

	// An empty list is resolved later, after the repository's own declaration
	// and the deployment default have had their say (see fix.applyProject).
	verify := in.VerifyCommands
	for _, v := range verify {
		if !sandbox.Allowed(sandbox.Command(v)) {
			return nil, fixError(task.CodeVerifyFailed,
				fmt.Sprintf("verify command %q is not whitelisted", v)), nil
		}
	}

	maxIter := in.MaxIterations
	if maxIter <= 0 {
		maxIter = 3
	}
	if maxIter > 10 {
		maxIter = 10
	}

	mode := in.CommitMode
	if mode == "" {
		mode = "branch"
	}
	if mode != "branch" && mode != "patch_only" {
		return nil, fixError(task.CodeInternal, `commit_mode must be "branch" or "patch_only"`), nil
	}

	t := &task.Task{
		Type:           task.TypeFix,
		RepoURL:        in.RepoURL,
		RepoDir:        dir,
		Ref:            in.Ref,
		HeadRef:        in.Ref,
		VulnID:         in.VulnID,
		SourceTaskID:   sourceTaskID,
		Target:         finding,
		MaxIterations:  maxIter,
		VerifyCommands: verify,
		CommitMode:     mode,
		PRTargetBranch: in.PRTargetBranch,
	}
	if err := h.cfg.Manager.Submit(t); err != nil {
		return nil, fixError(task.CodeInternal, err.Error()), nil
	}
	return nil, api.FixOutput{Success: true, TaskID: t.ID, State: string(t.State)}, nil
}

func fixError(code task.ErrorCode, msg string) api.FixOutput {
	return api.FixOutput{
		Success: false,
		State:   string(task.StateFailed),
		Error:   &api.Body{Code: string(code), Message: msg},
	}
}

// lookup searches one task when named, otherwise the newest scans first. The
// bounded scan count keeps a request from walking an entire task history.
func (h *handlers) lookup(taskID, vulnID string) (string, *vuln.Finding, error) {
	if taskID != "" {
		t, err := h.cfg.Manager.Get(taskID)
		if err != nil {
			return "", nil, err
		}
		if f := indexByID(t, vulnID); f != nil {
			return t.ID, f, nil
		}
		return "", nil, fmt.Errorf("vulnerability %s not found in task %s", vulnID, taskID)
	}

	list, err := h.cfg.Manager.List()
	if err != nil {
		return "", nil, err
	}
	scanned := 0
	for _, t := range list {
		if t.Type != task.TypeScan {
			continue
		}
		scanned++
		if f := indexByID(t, vulnID); f != nil {
			return t.ID, f, nil
		}
		if scanned >= 20 {
			break
		}
	}
	return "", nil, fmt.Errorf("vulnerability %s not found in recent scans", vulnID)
}

func indexByID(t *task.Task, vulnID string) *vuln.Finding {
	for i := range t.Findings {
		if t.Findings[i].VulnID == vulnID {
			f := t.Findings[i]
			return &f
		}
	}
	return nil
}

func filterFindings(fs []vuln.Finding, severity, status []string) []vuln.Finding {
	sevSet := toSet(severity)
	statSet := toSet(status)

	out := make([]vuln.Finding, 0, len(fs))
	for _, f := range fs {
		if len(sevSet) > 0 && !sevSet[string(f.Severity)] {
			continue
		}
		if len(statSet) > 0 && !statSet[string(f.Status)] {
			continue
		}
		out = append(out, f)
	}
	return out
}

func toSet(values []string) map[string]bool {
	if len(values) == 0 {
		return nil
	}
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[strings.ToLower(strings.TrimSpace(v))] = true
	}
	return m
}

func summarize(fs []vuln.Finding) api.Summary {
	s := api.Summary{Total: len(fs)}
	for _, f := range fs {
		switch f.Status {
		case vuln.StatusNew:
			s.New++
		case vuln.StatusExisting:
			s.Existing++
		case vuln.StatusReopened:
			s.Reopened++
		case vuln.StatusFixed:
			s.Fixed++
		}
		if f.Changed {
			s.Changed++
		}
	}
	return s
}
