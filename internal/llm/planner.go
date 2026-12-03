// Package llm is the planner behind the fix loop: it asks an OpenAI-compatible
// endpoint (the internal Qwen3 deployment) for a patch.
//
// Nothing here decides whether a patch is safe. That is fix.ValidatePatch's job,
// and it runs on every response regardless of which model produced it.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"ratchet/internal/fix"
)

type Planner struct {
	BaseURL string
	APIKey  string
	Model   string
	HTTP    *http.Client
}

func NewPlanner(baseURL, apiKey, model string) *Planner {
	return &Planner{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		Model:   model,
		HTTP:    &http.Client{Timeout: 5 * time.Minute},
	}
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

const systemPrompt = `You are a security remediation assistant.
Return ONE JSON object and nothing else, with this shape:
{"diff": "<unified diff>", "explanation": "<one sentence>"}

Rules for the diff:
- unified diff format with --- a/path and +++ b/path headers
- only modify existing .java or .kt files
- never touch pom.xml, build.gradle or any dependency file
- change at most 5 files and 200 lines
- make the smallest change that removes the vulnerability
- change only the statement(s) that make the request unsafe: never touch logging,
  display strings, comments or formatting, and do not "clean up" while you are there
- keep the diff under 40 changed lines; a larger diff is not a fix
- do not rename public methods or change behaviour beyond the fix
- the diff may touch other existing .java or .kt files when the fix genuinely
  requires it (a changed signature must keep its call sites compiling), but
  never add new files`

func (p *Planner) Plan(ctx context.Context, req fix.PlanRequest) (fix.Patch, error) {
	if p.BaseURL == "" || p.Model == "" {
		return fix.Patch{}, fmt.Errorf("llm planner is not configured")
	}

	user := buildUserPrompt(req)

	body, err := json.Marshal(chatRequest{
		Model:       p.Model,
		Temperature: 0,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: user},
		},
	})
	if err != nil {
		return fix.Patch{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return fix.Patch{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if p.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+p.APIKey)
	}

	resp, err := p.HTTP.Do(httpReq)
	if err != nil {
		return fix.Patch{}, fmt.Errorf("llm request: %w", err)
	}
	defer resp.Body.Close()

	var parsed chatResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return fix.Patch{}, fmt.Errorf("llm response decode: %w", err)
	}
	if parsed.Error != nil {
		return fix.Patch{}, fmt.Errorf("llm error: %s", parsed.Error.Message)
	}
	if resp.StatusCode != http.StatusOK {
		return fix.Patch{}, fmt.Errorf("llm returned HTTP %d", resp.StatusCode)
	}
	if len(parsed.Choices) == 0 {
		return fix.Patch{}, fmt.Errorf("llm returned no choices")
	}

	return parsePatch(parsed.Choices[0].Message.Content)
}

func buildUserPrompt(req fix.PlanRequest) string {
	var b strings.Builder
	b.WriteString("Vulnerability\n")
	b.WriteString("  id: " + req.Finding.VulnID + "\n")
	b.WriteString("  cwe: " + req.Finding.CWE + "\n")
	b.WriteString("  severity: " + string(req.Finding.Severity) + "\n")
	b.WriteString("  file: " + req.Finding.Path + "\n")
	if req.Finding.Symbol != "" {
		b.WriteString("  symbol: " + req.Finding.Symbol + "\n")
	}
	b.WriteString("  sink: " + req.Finding.Sink + "\n\n")

	b.WriteString("File content\n" + req.FileContent + "\n\n")

	if len(req.Context) > 0 {
		b.WriteString("Related files\n")
		for _, c := range req.Context {
			b.WriteString(fmt.Sprintf("--- %s (%s)\n%s\n\n", c.Path, c.Reason, c.Content))
		}
	}

	if req.PrevDiff != "" {
		b.WriteString("Your previous patch, which did not work\n" + req.PrevDiff + "\n\n")
	}

	if req.PrevLog != "" {
		b.WriteString("Previous attempt failed with\n" + req.PrevLog + "\n\n")
		b.WriteString("Do not repeat that mistake.\n")
	}
	b.WriteString(fmt.Sprintf("This is iteration %d of %d.", req.Iteration, req.MaxIterations))
	return b.String()
}

// parsePatch tolerates a model that wraps JSON in a fence or adds a sentence:
// the contract is enforced by ValidatePatch afterwards, not by brittle parsing.
func parsePatch(content string) (fix.Patch, error) {
	content = strings.TrimSpace(content)
	content = strings.TrimPrefix(content, "```json")
	content = strings.TrimPrefix(content, "```")
	content = strings.TrimSuffix(content, "```")

	start := strings.Index(content, "{")
	end := strings.LastIndex(content, "}")
	if start < 0 || end <= start {
		return fix.Patch{}, fmt.Errorf("llm returned no JSON object")
	}

	var out struct {
		Diff        string `json:"diff"`
		Explanation string `json:"explanation"`
	}
	if err := json.Unmarshal([]byte(content[start:end+1]), &out); err != nil {
		return fix.Patch{}, fmt.Errorf("decode patch json: %w", err)
	}
	if strings.TrimSpace(out.Diff) == "" {
		return fix.Patch{}, fmt.Errorf("llm returned an empty diff")
	}
	return fix.Patch{Diff: out.Diff, Explanation: out.Explanation}, nil
}
