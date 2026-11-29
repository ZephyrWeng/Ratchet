package remote

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ratchet/internal/engine"
)

const sarifBody = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep","rules":[
{"id":"r.sql","properties":{"tags":["CWE-89: SQL Injection"]},"defaultConfiguration":{"level":"error"}}]}},
"results":[{"ruleId":"r.sql","level":"error","message":{"text":"sql"},
"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/A.java"},"region":{"startLine":12,"snippet":{"text":"execute(q)"}}}}]}]}]}`

var lastRequest scanRequest

func stubGateway(t *testing.T, status string, engineErr string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok", "version": "0.1.1",
			"engines": map[string]string{"semgrep": "1.187.0"},
		})
	})
	mux.HandleFunc("POST /v1/scans", func(w http.ResponseWriter, r *http.Request) {
		var req scanRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		lastRequest = req
		if req.Source.Kind != "path" || req.Source.Path == "" {
			t.Errorf("unexpected source: %+v", req.Source)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"job1","status":"queued"}`))
	})
	mux.HandleFunc("GET /v1/scans/job1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(job{
			ID: "job1", Status: status, Error: "boom",
			Results: []struct {
				Engine   string `json:"engine"`
				Findings int    `json:"findings"`
				Error    string `json:"error,omitempty"`
			}{{Engine: "semgrep", Findings: 1, Error: engineErr}},
		})
	})
	mux.HandleFunc("GET /v1/scans/job1/sarif/semgrep", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sarifBody))
	})
	return httptest.NewServer(mux)
}

func newTestEngine(t *testing.T, srv *httptest.Server) *Engine {
	t.Helper()
	e := New(srv.URL, "tok", "semgrep", engine.KindSAST)
	e.Poll = time.Millisecond
	return e
}

func TestScanReturnsSARIFArtifact(t *testing.T) {
	srv := stubGateway(t, "succeeded", "")
	defer srv.Close()
	e := newTestEngine(t, srv)

	a, err := e.Scan(context.Background(), engine.Request{RepoDir: "/srv/repos/demo"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if string(a.Data) != sarifBody {
		t.Errorf("artifact data was not the report body")
	}
	if !strings.Contains(a.Ref, "job1") {
		t.Errorf("ref = %q", a.Ref)
	}
}

func TestScanSendsBearerToken(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"job1","status":"queued"}`))
			return
		}
		// Answer the poll, otherwise the adapter keeps asking a queued job.
		_, _ = w.Write([]byte(`{"id":"job1","status":"succeeded","results":[{"engine":"semgrep"}]}`))
	}))
	defer srv.Close()

	e := New(srv.URL, "secret", "semgrep", engine.KindSAST)
	_, _ = e.Scan(context.Background(), engine.Request{RepoDir: "/tmp"})

	if got != "Bearer secret" {
		t.Fatalf("auth header = %q", got)
	}
}

func TestEngineErrorPropagates(t *testing.T) {
	srv := stubGateway(t, "succeeded", "semgrep crashed")
	defer srv.Close()
	e := newTestEngine(t, srv)

	_, err := e.Scan(context.Background(), engine.Request{RepoDir: "/tmp"})
	if err == nil || !strings.Contains(err.Error(), "crashed") {
		t.Fatalf("err = %v", err)
	}
}

func TestFailedJobIsAnError(t *testing.T) {
	srv := stubGateway(t, "failed", "")
	defer srv.Close()
	e := newTestEngine(t, srv)

	_, err := e.Scan(context.Background(), engine.Request{RepoDir: "/tmp"})
	if err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("err = %v", err)
	}
}

func TestChangedFilesAreForwarded(t *testing.T) {
	srv := stubGateway(t, "succeeded", "")
	defer srv.Close()
	e := newTestEngine(t, srv)

	if _, err := e.Scan(context.Background(), engine.Request{
		RepoDir: "/srv/repos/demo",
		Files:   []string{"src/A.java"},
	}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(lastRequest.Files) != 1 || lastRequest.Files[0] != "src/A.java" {
		t.Fatalf("files not forwarded: %+v", lastRequest.Files)
	}
}

func TestMissingRepoDirIsRejected(t *testing.T) {
	srv := stubGateway(t, "succeeded", "")
	defer srv.Close()
	e := newTestEngine(t, srv)

	if _, err := e.Scan(context.Background(), engine.Request{}); err == nil {
		t.Fatal("expected an error for an empty repo dir")
	}
}

func TestQueueFullIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"code":"QUEUE_FULL"}}`))
	}))
	defer srv.Close()

	e := New(srv.URL, "", "semgrep", engine.KindSAST)
	_, err := e.Scan(context.Background(), engine.Request{RepoDir: "/tmp"})
	if err == nil || !strings.Contains(err.Error(), "queue is full") {
		t.Fatalf("err = %v", err)
	}
}

func TestVersionReadsEngineVersion(t *testing.T) {
	srv := stubGateway(t, "succeeded", "")
	defer srv.Close()
	e := newTestEngine(t, srv)

	v, err := e.Version(context.Background())
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.Contains(v, "1.187.0") {
		t.Errorf("version = %q", v)
	}
}

func TestNormalizeParsesRemoteReport(t *testing.T) {
	e := New("http://unused", "", "semgrep", engine.KindSAST)
	raws, err := e.Normalize(engine.Artifact{Ref: "remote://x/job1/semgrep", Data: []byte(sarifBody)})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(raws) != 1 {
		t.Fatalf("raws = %+v", raws)
	}
	if raws[0].CWE != "CWE-89" {
		t.Errorf("cwe = %q", raws[0].CWE)
	}
	if raws[0].Engine != "semgrep" {
		t.Errorf("engine = %q", raws[0].Engine)
	}
}

func TestNormalizeRejectsEmptyArtifact(t *testing.T) {
	e := New("http://unused", "", "semgrep", engine.KindSAST)
	if _, err := e.Normalize(engine.Artifact{}); err == nil {
		t.Fatal("expected an error")
	}
}
