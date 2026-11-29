// Package remote adapts the shared scan gateway into an engine.
//
// The engines and the vulnerability database live on one box; every developer
// points at it instead of installing semgrep and a 1.8 GB trivy DB locally.
// From core's point of view nothing changes: Scan returns SARIF bytes and
// Normalize parses them, exactly like the local adapter does.
package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/sarif"
)

type Engine struct {
	// NameStr labels the adapter in findings, e.g. "semgrep". Defaults to the
	// remote engine name so a remote finding looks the same as a local one.
	NameStr string

	Endpoint string
	Token    string

	// ScanEngine is which engine to ask for: semgrep or trivy.
	ScanEngine string

	KindHint engine.Kind

	HTTP *http.Client
	Poll time.Duration
}

func New(endpoint, token, scanEngine string, kind engine.Kind) *Engine {
	return &Engine{
		NameStr:    scanEngine,
		Endpoint:   strings.TrimRight(endpoint, "/"),
		Token:      token,
		ScanEngine: scanEngine,
		KindHint:   kind,
		HTTP:       &http.Client{Timeout: 30 * time.Second},
		Poll:       2 * time.Second,
	}
}

func (e *Engine) Name() string {
	if e.NameStr != "" {
		return e.NameStr
	}
	return e.ScanEngine
}

func (e *Engine) Kind() engine.Kind {
	if e.KindHint == "" {
		return engine.KindSAST
	}
	return e.KindHint
}

// Version reports what the gateway says it is running. It matters for baseline
// comparability: a rules upgrade on the server invalidates an incremental diff
// just as a local upgrade would.
func (e *Engine) Version(ctx context.Context) (string, error) {
	var doc struct {
		Version string            `json:"version"`
		Engines map[string]string `json:"engines"`
	}
	if err := e.doJSON(ctx, http.MethodGet, "/healthz", nil, &doc); err != nil {
		return "", err
	}
	if v := doc.Engines[e.ScanEngine]; v != "" {
		return fmt.Sprintf("%s (gateway %s)", v, doc.Version), nil
	}
	return "gateway " + doc.Version, nil
}

func (e *Engine) Scan(ctx context.Context, req engine.Request) (engine.Artifact, error) {
	if req.RepoDir == "" {
		return engine.Artifact{}, errors.New("remote scan needs a repo directory")
	}

	body := scanRequest{
		Source:  source{Kind: "path", Path: req.RepoDir},
		Engines: []string{e.ScanEngine},
		Files:   req.Files,
	}
	var created job
	if err := e.doJSON(ctx, http.MethodPost, "/v1/scans", body, &created); err != nil {
		return engine.Artifact{}, fmt.Errorf("submit scan: %w", err)
	}
	if created.ID == "" {
		return engine.Artifact{}, errors.New("gateway returned no job id")
	}

	done, err := e.wait(ctx, created.ID)
	if err != nil {
		return engine.Artifact{}, err
	}

	for _, r := range done.Results {
		if r.Engine != e.ScanEngine {
			continue
		}
		if r.Error != "" {
			return engine.Artifact{}, fmt.Errorf("%s failed remotely: %s", e.ScanEngine, r.Error)
		}
	}

	data, err := e.report(ctx, done.ID, e.ScanEngine)
	if err != nil {
		return engine.Artifact{}, err
	}
	return engine.Artifact{
		Ref:  fmt.Sprintf("remote://%s/%s/%s", hostOf(e.Endpoint), done.ID, e.ScanEngine),
		Data: data,
	}, nil
}

func (e *Engine) Normalize(a engine.Artifact) ([]vuln.Raw, error) {
	if len(a.Data) == 0 {
		return nil, errors.New("empty artifact")
	}
	log, err := sarif.Parse(bytes.NewReader(a.Data))
	if err != nil {
		return nil, fmt.Errorf("parse sarif: %w", err)
	}
	return sarif.Normalize(log, e.Name(), a.Ref), nil
}

func (e *Engine) wait(ctx context.Context, id string) (job, error) {
	poll := e.Poll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		var j job
		if err := e.doJSON(ctx, http.MethodGet, "/v1/scans/"+id, nil, &j); err != nil {
			return job{}, fmt.Errorf("poll %s: %w", id, err)
		}
		switch j.Status {
		case "succeeded":
			return j, nil
		case "failed":
			return job{}, fmt.Errorf("scan %s failed: %s", id, j.Error)
		case "canceled":
			return job{}, fmt.Errorf("scan %s was canceled", id)
		}

		select {
		case <-ctx.Done():
			return job{}, fmt.Errorf("waiting for scan %s: %w", id, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (e *Engine) report(ctx context.Context, id, eng string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.Endpoint+"/v1/scans/"+id+"/sarif/"+eng, nil)
	if err != nil {
		return nil, err
	}
	e.authorize(req)

	resp, err := e.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch report: %s: %s", resp.Status, snippet(body))
	}
	return body, nil
}

func (e *Engine) doJSON(ctx context.Context, method, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.Endpoint+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	e.authorize(req)

	resp, err := e.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusTooManyRequests {
		return errors.New("gateway queue is full, try again later")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, snippet(raw))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func (e *Engine) authorize(r *http.Request) {
	if e.Token != "" {
		r.Header.Set("Authorization", "Bearer "+e.Token)
	}
}

func (e *Engine) client() *http.Client {
	if e.HTTP != nil {
		return e.HTTP
	}
	return http.DefaultClient
}

func hostOf(endpoint string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(endpoint, "https://"), "http://")
	if i := strings.IndexAny(s, "/:"); i > 0 {
		return s[:i]
	}
	return s
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

type source struct {
	Kind string `json:"kind"`
	Path string `json:"path,omitempty"`
	URL  string `json:"url,omitempty"`
	Ref  string `json:"ref,omitempty"`
}

type scanRequest struct {
	Source     source   `json:"source"`
	Engines    []string `json:"engines,omitempty"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`
	// Files is the changed set Ratchet already computed; the gateway decides
	// per engine whether it can honour it.
	Files []string `json:"files,omitempty"`
}

type job struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Error   string `json:"error,omitempty"`
	Results []struct {
		Engine   string `json:"engine"`
		Findings int    `json:"findings"`
		Error    string `json:"error,omitempty"`
	} `json:"results,omitempty"`
}
