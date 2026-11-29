package remote

import (
	"context"
	"os"
	"testing"
	"time"

	"ratchet/internal/engine"
)

// TestLiveGateway talks to a running scangateway. It is skipped unless the
// endpoint is set, so `go test ./...` stays offline by default.
//
//	RATCHET_SCAN_ENDPOINT=http://host:28089 \
//	RATCHET_SCAN_TOKEN=... \
//	RATCHET_SCAN_REPO=/opt/demo-java \
//	go test ./internal/engine/remote -run Live -v
func TestLiveGateway(t *testing.T) {
	endpoint := os.Getenv("RATCHET_SCAN_ENDPOINT")
	if endpoint == "" {
		t.Skip("set RATCHET_SCAN_ENDPOINT to exercise a real gateway")
	}
	repo := os.Getenv("RATCHET_SCAN_REPO")
	if repo == "" {
		t.Fatal("RATCHET_SCAN_REPO is required with RATCHET_SCAN_ENDPOINT")
	}

	e := New(endpoint, os.Getenv("RATCHET_SCAN_TOKEN"), "semgrep", engine.KindSAST)
	e.Poll = time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	ver, err := e.Version(ctx)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	t.Logf("gateway reports %s", ver)

	artifact, err := e.Scan(ctx, engine.Request{RepoDir: repo})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	raws, err := e.Normalize(artifact)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(raws) == 0 {
		t.Fatalf("expected findings in %s, got none", repo)
	}
	for _, r := range raws {
		t.Logf("%s %s:%d %s", r.Engine, r.Path, r.Line, r.CWE)
	}
}
