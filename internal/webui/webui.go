// Package webui serves a read-only audit view over the task store: what a
// sandbox actually did for each fix, step by step, with the evidence each step
// left behind (timings, exit codes, diffs, rescan verdicts).
//
// It never writes to the store and exposes no control endpoints: the page is
// for looking, not for operating the service.
package webui

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"ratchet/internal/task"
)

//go:embed static
var assets embed.FS

// Options configures the UI server.
type Options struct {
	// Password, when non-empty, enables HTTP basic auth (any username, this
	// password) — the page shows repository diffs and must not be open on a
	// public address.
	Password string
}

// Handler returns the read-only HTTP handler backed by store.
func Handler(store task.Store, opt Options) http.Handler {
	mux := http.NewServeMux()

	static, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}

	mux.HandleFunc("/api/tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		list, err := store.List()
		if err != nil {
			http.Error(w, "read tasks: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"tasks": summaries(list)})
	})

	mux.HandleFunc("/api/tasks/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
		if id == "" || strings.Contains(id, "/") {
			http.NotFound(w, r)
			return
		}
		t, err := store.Get(id)
		if err != nil {
			http.Error(w, "no such task", http.StatusNotFound)
			return
		}
		writeJSON(w, t)
	})

	fileServer := http.FileServer(http.FS(static))
	mux.Handle("/", fileServer)

	var h http.Handler = mux
	if opt.Password != "" {
		h = basicAuth(h, opt.Password)
	}
	return securityHeaders(h)
}

type summary struct {
	ID            string     `json:"id"`
	Type          string     `json:"type"`
	State         string     `json:"state"`
	Repo          string     `json:"repo"`
	Ref           string     `json:"ref,omitempty"`
	CWE           string     `json:"cwe,omitempty"`
	Path          string     `json:"path,omitempty"`
	Line          int        `json:"line,omitempty"`
	Severity      string     `json:"severity,omitempty"`
	Iteration     int        `json:"iteration,omitempty"`
	MaxIterations int        `json:"max_iterations,omitempty"`
	Findings      int        `json:"findings,omitempty"`
	Patched       bool       `json:"patched,omitempty"`
	Branch        string     `json:"branch,omitempty"`
	Commit        string     `json:"commit,omitempty"`
	PRURL         string     `json:"pr_url,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	ErrorCode     string     `json:"error_code,omitempty"`
	ErrorMsg      string     `json:"error_msg,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

func summaries(in []*task.Task) []summary {
	out := make([]summary, 0, len(in))
	for _, t := range in {
		s := summary{
			ID: t.ID, Type: string(t.Type), State: string(t.State), Ref: t.Ref,
			Iteration: t.Iteration, MaxIterations: t.MaxIterations,
			Findings: len(t.Findings), CreatedAt: t.CreatedAt,
			StartedAt: t.StartedAt, FinishedAt: t.FinishedAt,
			ErrorCode: string(t.ErrorCode), ErrorMsg: t.ErrorMsg,
		}
		s.Repo = repoName(t)
		if t.Target != nil {
			s.CWE = t.Target.CWE
			s.Path = t.Target.Path
			s.Line = t.Target.StartLine
			s.Severity = string(t.Target.Severity)
		}
		if t.Result != nil {
			s.Patched = t.Result.Patched
			s.Branch = t.Result.Branch
			s.Commit = t.Result.CommitSHA
			s.PRURL = t.Result.PRURL
			s.Reason = t.Result.Reason
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func repoName(t *task.Task) string {
	src := t.RepoURL
	if src == "" {
		src = t.RepoDir
	}
	src = strings.TrimRight(src, "/\\")
	if src == "" {
		return ""
	}
	return path.Base(strings.ReplaceAll(src, "\\", "/"))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func basicAuth(next http.Handler, password string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pw, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(pw), []byte(password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Ratchet audit", charset="UTF-8"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
