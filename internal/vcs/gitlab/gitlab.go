// Package gitlab publishes a verified fix: push the branch, then open a merge
// request. It never merges — that decision belongs to a human reviewer.
package gitlab

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"ratchet/internal/fix"
)

type Publisher struct {
	BaseURL   string // https://gitlab.example.com
	Token     string
	ProjectID string // numeric id or "group/project"
	RemoteURL string // git remote to push to (without credentials)
	HTTP      *http.Client
	GitBin    string
}

type PublishRequest struct {
	Dir         string
	Branch      string
	BaseBranch  string
	Title       string
	Description string
}

type Result struct {
	Pushed bool
	MRURL  string
}

func (p *Publisher) Publish(ctx context.Context, req PublishRequest) (Result, error) {
	if req.Branch == "" {
		return Result{}, fmt.Errorf("publish: branch is required")
	}
	if err := p.push(ctx, req.Dir, req.Branch); err != nil {
		return Result{}, err
	}
	mrURL, err := p.createMR(ctx, req)
	if err != nil {
		return Result{Pushed: true}, err
	}
	return Result{Pushed: true, MRURL: mrURL}, nil
}

// push keeps the token out of argv: git reads it from the environment through
// its config-from-env mechanism, so it never appears in `ps` output.
func (p *Publisher) push(ctx context.Context, dir, branch string) error {
	if p.RemoteURL == "" {
		return fmt.Errorf("publish: remote url is not configured")
	}
	bin := p.GitBin
	if bin == "" {
		bin = "git"
	}

	// Pushing from a shallow clone is refused by the receiving end unless it opts
	// in, and git offers no client flag to force it. A mirror created with
	// --depth 1 therefore cannot deliver fixes at all; say so plainly instead of
	// failing with "shallow update not allowed" three layers down.
	if shallow, err := isShallow(ctx, bin, dir); err == nil && shallow {
		return fmt.Errorf("publish: the repository is a shallow mirror (--depth 1); " +
			"mirror it without --depth so fix branches can be pushed")
	}

	cmd := exec.CommandContext(ctx, bin, "-C", dir, "push", p.RemoteURL, branch)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	if p.Token != "" {
		auth := base64.StdEncoding.EncodeToString([]byte("oauth2:" + p.Token))
		cmd.Env = append(cmd.Env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+auth,
		)
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git push %s: %v: %s", branch, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *Publisher) createMR(ctx context.Context, req PublishRequest) (string, error) {
	if p.BaseURL == "" || p.ProjectID == "" {
		return "", fmt.Errorf("publish: gitlab base url and project id are required")
	}
	base := req.BaseBranch
	if base == "" {
		base = "main"
	}

	form := url.Values{}
	form.Set("source_branch", req.Branch)
	form.Set("target_branch", base)
	form.Set("title", req.Title)
	if req.Description != "" {
		form.Set("description", req.Description)
	}
	form.Set("remove_source_branch", "true")

	endpoint := fmt.Sprintf("%s/api/v4/projects/%s/merge_requests",
		strings.TrimRight(p.BaseURL, "/"), url.PathEscape(p.ProjectID))

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(form.Encode()))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p.Token != "" {
		httpReq.Header.Set("PRIVATE-TOKEN", p.Token)
	}

	client := p.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("create merge request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		return "", fmt.Errorf("create merge request: HTTP %d: %s", resp.StatusCode, truncate(body.String(), 400))
	}

	var parsed struct {
		WebURL string `json:"web_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("decode merge request response: %w", err)
	}
	return parsed.WebURL, nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// FixPublisher adapts Publisher to the interface the fix loop depends on, so
// the wiring exists once rather than in every caller.
type FixPublisher struct{ P *Publisher }

func (a FixPublisher) Publish(ctx context.Context, req fix.PublishRequest) (fix.PublishResult, error) {
	res, err := a.P.Publish(ctx, PublishRequest{
		Dir: req.Dir, Branch: req.Branch, BaseBranch: req.BaseBranch,
		Title: req.Title, Description: req.Description,
	})
	return fix.PublishResult{Pushed: res.Pushed, MRURL: res.MRURL}, err
}

func isShallow(ctx context.Context, bin, dir string) (bool, error) {
	out, err := exec.CommandContext(ctx, bin, "-C", dir, "rev-parse", "--is-shallow-repository").Output()
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "true", nil
}
