// Package codingagent drives a model that edits files through tools instead of
// emitting a unified diff.
//
// The difference matters in practice: models reproduce code reliably and line
// offsets poorly, so every failure observed with the diff protocol was a
// formatting error, never a wrong fix. Here the model reads, greps and edits;
// git produces the patch afterwards, so the artifact under review is unchanged.
package codingagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ratchet/internal/core/vuln"
	"ratchet/internal/fix"
)

// Agent implements fix.Editor.
type Agent struct {
	BaseURL string
	APIKey  string
	Model   string
	HTTP    *http.Client
	// MaxSteps bounds the tool loop. A model that cannot finish in this many
	// round trips is looping, not thinking.
	MaxSteps int
}

func New(baseURL, apiKey, model string) *Agent {
	return &Agent{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		APIKey:   apiKey,
		Model:    model,
		HTTP:     &http.Client{Timeout: 5 * time.Minute},
		MaxSteps: 20,
	}
}

const systemPrompt = `You are a security remediation agent working inside a sandbox copy of a repository.

Use the tools to inspect and edit code. Rules:
- Change ONLY the statement(s) that make the request unsafe. Nothing else.
- Do not touch logging, messages, display strings, comments, formatting or imports
  unless the fix is impossible without it.
- Do not "clean up", rename, reorder or reformat while you are here. If a line is
  not required to remove the vulnerability, leave it byte-for-byte as it is.
- Keep the whole diff under 40 changed lines; a larger diff means you are doing
  something other than fixing this finding.
- Only existing .java or .kt files may be edited. Never touch pom.xml, build.gradle or other build files.
- At most 5 files and 200 changed lines in total.
- Prefer the project's own idioms: if the file already contains a safe pattern for this kind of call, follow it.
- Call run_verify after editing to check that the code still builds or tests pass.
- When the fix is complete and verified, call finish with a one-sentence summary. Do not return a diff; git produces it.`

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content,omitempty"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

type chatRequest struct {
	Model       string    `json:"model"`
	Messages    []message `json:"messages"`
	Tools       []tool    `json:"tools,omitempty"`
	Temperature float64   `json:"temperature"`
}

type tool struct {
	Type     string      `json:"type"`
	Function toolDefSpec `json:"function"`
}

type toolDefSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type chatResponse struct {
	Choices []struct {
		Message      message `json:"message"`
		FinishReason string  `json:"finish_reason"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func tools() []tool {
	str := map[string]any{"type": "string"}
	return []tool{
		{Type: "function", Function: toolDefSpec{
			Name:        "read_file",
			Description: "Read a file (or list a directory) from the repository.",
			Parameters: map[string]any{"type": "object",
				"properties": map[string]any{"path": str}, "required": []string{"path"}},
		}},
		{Type: "function", Function: toolDefSpec{
			Name:        "grep",
			Description: "Find lines containing a substring across the repository.",
			Parameters: map[string]any{"type": "object",
				"properties": map[string]any{"pattern": str}, "required": []string{"pattern"}},
		}},
		{Type: "function", Function: toolDefSpec{
			Name: "edit_file",
			Description: "Replace one exact occurrence of old_string with new_string. " +
				"old_string must match the file verbatim, including indentation.",
			Parameters: map[string]any{"type": "object",
				"properties": map[string]any{"path": str, "old_string": str, "new_string": str},
				"required":   []string{"path", "old_string", "new_string"}},
		}},
		{Type: "function", Function: toolDefSpec{
			Name:        "run_verify",
			Description: "Run the configured verification command and return its output.",
			Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		}},
		{Type: "function", Function: toolDefSpec{
			Name: "finish",
			Description: "Declare the fix complete. Call this once the vulnerability is addressed" +
				" and verification passes; do not keep exploring.",
			Parameters: map[string]any{"type": "object",
				"properties": map[string]any{"summary": str}, "required": []string{"summary"}},
		}},
	}
}

// Edit runs the tool loop until the model stops calling tools or the budget runs
// out, then reports what it did.
func (a *Agent) Edit(ctx context.Context, ws fix.Workspace, target vuln.Finding) (string, error) {
	if a.BaseURL == "" || a.Model == "" {
		return "", fmt.Errorf("agent is not configured")
	}
	steps := a.MaxSteps
	if steps <= 0 {
		steps = 12
	}

	body, err := ws.Read(target.Path)
	if err != nil {
		return "", fmt.Errorf("read target: %w", err)
	}

	msgs := []message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: userPrompt(target, body)},
	}

	repeats := map[string]int{}
	var lastTools []string
	for step := 1; step <= steps; step++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		resp, err := a.complete(ctx, msgs)
		if err != nil {
			return "", err
		}
		if len(resp.Choices) == 0 {
			return "", fmt.Errorf("model returned no choices")
		}
		m := resp.Choices[0].Message
		if len(m.ToolCalls) == 0 {
			note := strings.TrimSpace(m.Content)
			if len(ws.Touched()) == 0 {
				return "", fmt.Errorf("agent finished without editing anything: %s", note)
			}
			return note, nil
		}

		msgs = append(msgs, message{Role: "assistant", Content: m.Content, ToolCalls: m.ToolCalls})
		for _, call := range m.ToolCalls {
			if call.Function.Name == "finish" {
				if len(ws.Touched()) == 0 {
					return "", fmt.Errorf("agent called finish without editing anything")
				}
				return summaryOf(call), nil
			}
			// A model that repeats an identical action is stuck, and spending the
			// rest of the budget on it wastes a full round trip each time.
			sig := call.Function.Name + call.Function.Arguments
			repeats[sig]++
			result := a.exec(ctx, ws, call)
			if repeats[sig] >= 3 {
				result = "error: you have repeated this exact action three times. " +
					"Take a different approach, or call finish if the fix is complete."
				repeats[sig] = 0
			}
			msgs = append(msgs, message{Role: "tool", ToolCallID: call.ID, Content: result})
			lastTools = append(lastTools, call.Function.Name)
			if len(lastTools) > 6 {
				lastTools = lastTools[1:]
			}
		}
	}
	return "", fmt.Errorf("agent used its %d step budget without finishing (last tools: %s)", steps, strings.Join(lastTools, ", "))
}

func (a *Agent) exec(ctx context.Context, ws fix.Workspace, call toolCall) string {
	var args struct {
		Path      string `json:"path"`
		Pattern   string `json:"pattern"`
		OldString string `json:"old_string"`
		NewString string `json:"new_string"`
	}
	// A malformed argument payload is the model's problem to fix; return it as
	// the tool result rather than aborting the whole attempt.
	if err := json.Unmarshal([]byte(call.Function.Arguments), &args); err != nil {
		return "error: arguments are not valid JSON: " + err.Error()
	}

	switch call.Function.Name {
	case "read_file":
		body, err := ws.Read(args.Path)
		if err != nil {
			return "error: " + err.Error()
		}
		return body
	case "grep":
		hits, err := ws.Grep(args.Pattern)
		if err != nil {
			return "error: " + err.Error()
		}
		if len(hits) == 0 {
			return "no matches"
		}
		return strings.Join(hits, "\n")
	case "edit_file":
		if err := ws.Edit(args.Path, args.OldString, args.NewString); err != nil {
			return "error: " + err.Error()
		}
		return "edited " + args.Path
	case "run_verify":
		res, err := ws.Verify(ctx)
		if err != nil {
			return "error: " + err.Error()
		}
		out := strings.TrimSpace(res.Output)
		if len(out) > 3000 {
			out = out[len(out)-3000:]
		}
		if res.ExitCode != 0 {
			return fmt.Sprintf("verification failed (exit %d)\n%s", res.ExitCode, out)
		}
		return "verification passed\n" + out
	}
	return fmt.Sprintf("error: unknown tool %q", call.Function.Name)
}

func summaryOf(call toolCall) string {
	var args struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal([]byte(call.Function.Arguments), &args)
	if strings.TrimSpace(args.Summary) == "" {
		return "fix complete"
	}
	return args.Summary
}

func (a *Agent) complete(ctx context.Context, msgs []message) (chatResponse, error) {
	payload, err := json.Marshal(chatRequest{Model: a.Model, Messages: msgs, Tools: tools(), Temperature: 0})
	if err != nil {
		return chatResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.BaseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return chatResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+a.APIKey)
	}

	resp, err := a.HTTP.Do(req)
	if err != nil {
		return chatResponse{}, fmt.Errorf("agent request: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	var parsed chatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return chatResponse{}, fmt.Errorf("agent response decode: %w (body: %.200s)", err, raw)
	}
	if parsed.Error != nil {
		return chatResponse{}, fmt.Errorf("agent error: %s", parsed.Error.Message)
	}
	if resp.StatusCode != http.StatusOK {
		return chatResponse{}, fmt.Errorf("agent returned HTTP %d: %.200s", resp.StatusCode, raw)
	}
	return parsed, nil
}

func userPrompt(target vuln.Finding, content string) string {
	var b strings.Builder
	b.WriteString("Vulnerability\n")
	b.WriteString("  cwe: " + target.CWE + "\n")
	b.WriteString("  severity: " + string(target.Severity) + "\n")
	b.WriteString("  file: " + target.Path + "\n")
	if target.Symbol != "" {
		b.WriteString("  symbol: " + target.Symbol + "\n")
	}
	b.WriteString("  sink: " + target.Sink + "\n\n")
	b.WriteString("Current content of " + target.Path + "\n" + content + "\n\n")
	b.WriteString("Fix it. Use grep to find call sites if you change a signature.")
	return b.String()
}
