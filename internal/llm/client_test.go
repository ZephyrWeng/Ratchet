package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ratchet/internal/core/vuln"
	"ratchet/internal/fix"
)

func planRequest() fix.PlanRequest {
	return fix.PlanRequest{
		Finding: vuln.Finding{
			VulnID: "v1", CWE: "CWE-89", Severity: vuln.SeverityHigh,
			Path: "src/A.java", Symbol: "A#f()", Sink: `execute("q"+n)`,
		},
		FileContent:   "class A {}",
		Iteration:     1,
		MaxIterations: 3,
	}
}

func chatServer(t *testing.T, content string) (*httptest.Server, *capturedRequest) {
	t.Helper()
	cap := &capturedRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.path = r.URL.Path
		cap.auth = r.Header.Get("Authorization")
		data, _ := io.ReadAll(r.Body)
		cap.body = data
		resp := map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{"role": "assistant", "content": content},
			}},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	return srv, cap
}

type capturedRequest struct {
	path string
	auth string
	body []byte
}

func TestPlanParsesModelOutput(t *testing.T) {
	payload, _ := json.Marshal(map[string]string{
		"diff":        "--- a/src/A.java\n+++ b/src/A.java\n@@ -1 +1 @@\n-a\n+b\n",
		"explanation": "use a bind parameter",
	})
	srv, cap := chatServer(t, string(payload))
	defer srv.Close()

	p := NewPlanner(srv.URL, "tok", "qwen3")
	patch, err := p.Plan(context.Background(), planRequest())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !strings.Contains(patch.Diff, "--- a/src/A.java") {
		t.Errorf("diff not parsed: %q", patch.Diff)
	}
	if patch.Explanation != "use a bind parameter" {
		t.Errorf("explanation = %q", patch.Explanation)
	}

	if cap.path != "/chat/completions" {
		t.Errorf("path = %q", cap.path)
	}
	if cap.auth != "Bearer tok" {
		t.Errorf("auth header = %q", cap.auth)
	}

	var sent struct {
		Model       string  `json:"model"`
		Temperature float64 `json:"temperature"`
		Messages    []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(cap.body, &sent); err != nil {
		t.Fatalf("request body is not JSON: %v", err)
	}
	if sent.Model != "qwen3" || sent.Temperature != 0 {
		t.Errorf("model/temperature wrong: %+v", sent)
	}
	if len(sent.Messages) != 2 || sent.Messages[0].Role != "system" {
		t.Fatalf("unexpected messages: %+v", sent.Messages)
	}
	// The prompt must carry the evidence the model needs, not just the id.
	for _, want := range []string{"CWE-89", "A#f()", "class A {}"} {
		if !strings.Contains(sent.Messages[1].Content, want) {
			t.Errorf("user prompt missing %q", want)
		}
	}
}

func TestPlanSurfacesHTTPFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"model overloaded"}}`))
	}))
	defer srv.Close()

	p := NewPlanner(srv.URL, "", "qwen3")
	_, err := p.Plan(context.Background(), planRequest())
	if err == nil || !strings.Contains(err.Error(), "model overloaded") {
		t.Fatalf("expected the provider error to surface, got %v", err)
	}
}

func TestPlanRejectsEmptyChoiceList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()

	p := NewPlanner(srv.URL, "", "qwen3")
	if _, err := p.Plan(context.Background(), planRequest()); err == nil {
		t.Fatal("empty choices must be an error")
	}
}

func TestPlanRejectsNonJSONReply(t *testing.T) {
	srv, _ := chatServer(t, "I cannot help with that.")
	defer srv.Close()

	p := NewPlanner(srv.URL, "", "qwen3")
	if _, err := p.Plan(context.Background(), planRequest()); err == nil {
		t.Fatal("a reply without JSON must be rejected")
	}
}

func TestPlanWithoutConfigurationFails(t *testing.T) {
	p := NewPlanner("", "", "")
	if _, err := p.Plan(context.Background(), planRequest()); err == nil {
		t.Fatal("unconfigured planner must fail rather than guess")
	}
}

func TestPromptIncludesPreviousFailure(t *testing.T) {
	req := planRequest()
	req.PrevLog = "verify failed: cannot find symbol"
	got := buildUserPrompt(req)
	if !strings.Contains(got, "cannot find symbol") {
		t.Error("previous failure must be fed back, otherwise the model repeats it")
	}
	if !strings.Contains(got, "iteration 1 of 3") {
		t.Error("iteration budget must be visible to the model")
	}
}
