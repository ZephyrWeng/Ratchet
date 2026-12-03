package codingagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"ratchet/internal/core/vuln"
	"ratchet/internal/fix"
	"ratchet/internal/sandbox"
)

type scripted struct {
	replies []string
	calls   int32
}

func (s *scripted) serve(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.calls, 1)
		idx := int(atomic.LoadInt32(&s.calls)) - 1
		if idx >= len(s.replies) {
			idx = len(s.replies) - 1
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.replies[idx]))
	}))
}

func toolCallReply(name, args string) string {
	body := map[string]any{"choices": []any{map[string]any{
		"message": map[string]any{
			"role": "assistant",
			"tool_calls": []any{map[string]any{
				"id": "c1", "type": "function",
				"function": map[string]any{"name": name, "arguments": args},
			}},
		},
		"finish_reason": "tool_calls",
	}}}
	raw, _ := json.Marshal(body)
	return string(raw)
}

func finalReply(text string) string {
	body := map[string]any{"choices": []any{map[string]any{
		"message":       map[string]any{"role": "assistant", "content": text},
		"finish_reason": "stop",
	}}}
	raw, _ := json.Marshal(body)
	return string(raw)
}

func newWorkspace(t *testing.T, files map[string]string) *fix.LocalWorkspace {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		abs := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return fix.NewLocalWorkspace(dir, nil, sandbox.Session{Dir: dir}, nil)
}

var testTarget = vuln.Finding{VulnID: "v1", CWE: "CWE-89", Path: "a/A.java", Sink: "execute(q)"}

func TestAgentEditsThroughTools(t *testing.T) {
	ws := newWorkspace(t, map[string]string{"a/A.java": "class A {\n  void f() { q(\"x\" + n); }\n}\n"})
	s := &scripted{replies: []string{
		toolCallReply("grep", `{"pattern":"q("}`),
		toolCallReply("edit_file", `{"path":"a/A.java","old_string":"q(\"x\" + n)","new_string":"q(\"x ?\", n)"}`),
		finalReply("parameterised the query"),
	}}
	srv := s.serve(t)
	defer srv.Close()

	a := New(srv.URL, "", "test-model")
	note, err := a.Edit(context.Background(), ws, testTarget)
	if err != nil {
		t.Fatalf("edit: %v", err)
	}
	if !strings.Contains(note, "parameterised") {
		t.Errorf("note = %q", note)
	}
	body, _ := ws.Read("a/A.java")
	if !strings.Contains(body, `q("x ?", n)`) {
		t.Fatalf("file was not edited: %s", body)
	}
}

func TestAgentReportsPolicyViolationsBackToTheModel(t *testing.T) {
	ws := newWorkspace(t, map[string]string{
		"a/A.java": "class A {}\n",
		"pom.xml":  "<project/>\n",
	})
	var sawPolicyErr int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, m := range req.Messages {
			if m.Role == "tool" && strings.Contains(m.Content, "build file") {
				atomic.StoreInt32(&sawPolicyErr, 1)
			}
		}
		count := len(req.Messages)
		w.Header().Set("Content-Type", "application/json")
		if count < 3 {
			_, _ = w.Write([]byte(toolCallReply("edit_file", `{"path":"pom.xml","old_string":"<project/>","new_string":"<project>x"}`)))
			return
		}
		_, _ = w.Write([]byte(toolCallReply("edit_file", `{"path":"a/A.java","old_string":"class A {}","new_string":"class A { int x; }"}`)))
	}))
	defer srv.Close()

	a := New(srv.URL, "", "test-model")
	if _, err := a.Edit(context.Background(), ws, testTarget); err != nil {
		// The scripted server never says "done"; running out of steps is a valid
		// outcome here, all we assert is that the refusal reached the model.
		t.Logf("edit ended with: %v", err)
	}
	if atomic.LoadInt32(&sawPolicyErr) != 1 {
		t.Fatal("the model was never told that pom.xml is off limits")
	}
	pom, _ := ws.Read("pom.xml")
	if pom != "<project/>\n" {
		t.Fatalf("pom.xml was modified: %q", pom)
	}
}

func TestAgentStopsAtTheStepBudget(t *testing.T) {
	ws := newWorkspace(t, map[string]string{"a/A.java": "class A {}\n"})
	s := &scripted{replies: []string{toolCallReply("read_file", `{"path":"a/A.java"}`)}}
	srv := s.serve(t)
	defer srv.Close()

	a := New(srv.URL, "", "test-model")
	a.MaxSteps = 3
	_, err := a.Edit(context.Background(), ws, testTarget)
	if err == nil || !strings.Contains(err.Error(), "step budget") {
		t.Fatalf("err = %v", err)
	}
	if atomic.LoadInt32(&s.calls) != 3 {
		t.Fatalf("made %d calls, want 3", s.calls)
	}
}

func TestAgentWithoutEditsIsNotAFix(t *testing.T) {
	ws := newWorkspace(t, map[string]string{"a/A.java": "class A {}\n"})
	s := &scripted{replies: []string{finalReply("nothing to do")}}
	srv := s.serve(t)
	defer srv.Close()

	a := New(srv.URL, "", "test-model")
	if _, err := a.Edit(context.Background(), ws, testTarget); err == nil {
		t.Fatal("an agent that edited nothing must not report success")
	}
}
