package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T, token string, r Runner) (*httptest.Server, *Manager, string) {
	t.Helper()
	dir := t.TempDir()
	m := NewManager(Config{WorkDir: dir, AllowRoots: []string{dir}}, r)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	m.Start(ctx)

	srv := httptest.NewServer((&Server{Manager: m, Token: token, Version: "test"}).Handler())
	t.Cleanup(srv.Close)
	return srv, m, dir
}

func do(t *testing.T, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	// httptest.NewRequest builds a server-side request, which carries RequestURI;
	// the client refuses to send that, so drop it here.
	req.RequestURI = ""
	req.Header.Del("RequestURI")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func TestHealthNeedsNoToken(t *testing.T) {
	srv, _, _ := newTestServer(t, "secret", &fakeRunner{})
	resp, body := do(t, httptest.NewRequest(http.MethodGet, srv.URL+"/healthz", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
}

func TestMissingTokenIs401(t *testing.T) {
	srv, _, _ := newTestServer(t, "secret", &fakeRunner{})
	resp, _ := do(t, httptest.NewRequest(http.MethodGet, srv.URL+"/v1/scans", nil))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestWrongTokenIs401(t *testing.T) {
	srv, _, _ := newTestServer(t, "secret", &fakeRunner{})
	req := httptest.NewRequest(http.MethodGet, srv.URL+"/v1/scans", nil)
	req.Header.Set("Authorization", "Bearer secred")
	if resp, _ := do(t, req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestCreateScanThenFetchResult(t *testing.T) {
	srv, _, dir := newTestServer(t, "secret", &fakeRunner{findings: map[string]int{"semgrep": 2, "trivy": 1}})

	// Marshal rather than concatenate: a Windows temp path contains backslashes,
	// which silently produce invalid JSON and a 400 that looks like a bug.
	payload, _ := json.Marshal(Request{Source: Source{Kind: "path", Path: dir}, Engines: []string{"semgrep", "trivy"}})
	req := httptest.NewRequest(http.MethodPost, srv.URL+"/v1/scans", bytes.NewBuffer(payload))
	req.Header.Set("Authorization", "Bearer secret")
	resp, raw := do(t, req)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, body %s", resp.StatusCode, raw)
	}
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/v1/scans/") {
		t.Errorf("Location = %q", loc)
	}

	var job Job
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatalf("decode: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req := httptest.NewRequest(http.MethodGet, srv.URL+"/v1/scans/"+job.ID, nil)
		req.Header.Set("Authorization", "Bearer secret")
		_, raw := do(t, req)
		if err := json.Unmarshal(raw, &job); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if job.Status == StatusSucceeded || job.Status == StatusFailed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if job.Status != StatusSucceeded {
		t.Fatalf("status = %s (%s)", job.Status, job.Error)
	}
	if len(job.Results) != 2 || job.Results[0].Findings != 2 {
		t.Fatalf("results = %+v", job.Results)
	}
}

func TestSARIFDownload(t *testing.T) {
	srv, _, dir := newTestServer(t, "secret", &fakeRunner{findings: map[string]int{"semgrep": 1}})

	payload, _ := json.Marshal(Request{Source: Source{Kind: "path", Path: dir}, Engines: []string{"semgrep"}})
	req := httptest.NewRequest(http.MethodPost, srv.URL+"/v1/scans", bytes.NewBuffer(payload))
	req.Header.Set("Authorization", "Bearer secret")
	_, raw := do(t, req)
	var job Job
	_ = json.Unmarshal(raw, &job)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req := httptest.NewRequest(http.MethodGet, srv.URL+"/v1/scans/"+job.ID, nil)
		req.Header.Set("Authorization", "Bearer secret")
		_, raw := do(t, req)
		_ = json.Unmarshal(raw, &job)
		if job.Status == StatusSucceeded {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	req = httptest.NewRequest(http.MethodGet, srv.URL+"/v1/scans/"+job.ID+"/sarif/semgrep", nil)
	req.Header.Set("Authorization", "Bearer secret")
	resp, report := do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if !strings.Contains(string(report), `"runs"`) {
		t.Errorf("report looks wrong: %s", report)
	}
}

func TestUnknownJobIs404(t *testing.T) {
	srv, _, _ := newTestServer(t, "secret", &fakeRunner{})
	req := httptest.NewRequest(http.MethodGet, srv.URL+"/v1/scans/nope", nil)
	req.Header.Set("Authorization", "Bearer secret")
	if resp, _ := do(t, req); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestBadBodyIs400(t *testing.T) {
	srv, _, _ := newTestServer(t, "secret", &fakeRunner{})
	req := httptest.NewRequest(http.MethodPost, srv.URL+"/v1/scans", bytes.NewBufferString(`{"source":{"kind":"ftp"}}`))
	req.Header.Set("Authorization", "Bearer secret")
	if resp, _ := do(t, req); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}
