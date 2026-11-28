// Package sarifdir ingests pre-generated SARIF reports from a directory.
//
// This is the bridge to the workflow already agreed on: run Semgrep/Trivy in a
// container, drop the .sarif files into <repo>/.ratchet/reports, and the pipeline
// picks them up. No engine binary, no network, no license — which is exactly
// what makes the first end-to-end run possible.
package sarifdir

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/sarif"
)

type Engine struct {
	NameStr  string
	Dir      string
	KindHint engine.Kind
}

func New(name, dir string) *Engine {
	return &Engine{NameStr: name, Dir: dir}
}

func (e *Engine) Name() string {
	if e.NameStr == "" {
		return "sarif"
	}
	return e.NameStr
}

func (e *Engine) Kind() engine.Kind {
	if e.KindHint == "" {
		return engine.KindSAST
	}
	return e.KindHint
}

func (e *Engine) Version(context.Context) (string, error) { return "sarif-2.1.0", nil }

func (e *Engine) Scan(ctx context.Context, req engine.Request) (engine.Artifact, error) {
	dir := e.Dir
	if dir == "" {
		dir = filepath.Join(".ratchet", "reports")
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(req.RepoDir, dir)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return engine.Artifact{}, fmt.Errorf("read sarif dir %s: %w", dir, err)
	}

	bundle := map[string][]byte{}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".sarif") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			return engine.Artifact{}, fmt.Errorf("read %s: %w", ent.Name(), err)
		}
		bundle[ent.Name()] = data
	}
	if len(bundle) == 0 {
		return engine.Artifact{}, fmt.Errorf("no .sarif files in %s", dir)
	}

	// The artifact carries the bytes so Normalize stays pure and replayable.
	data, err := json.Marshal(bundle)
	if err != nil {
		return engine.Artifact{}, err
	}
	return engine.Artifact{Ref: dir, Data: data}, nil
}

func (e *Engine) Normalize(a engine.Artifact) ([]vuln.Raw, error) {
	var bundle map[string][]byte
	if err := json.Unmarshal(a.Data, &bundle); err != nil {
		return nil, fmt.Errorf("decode sarif bundle: %w", err)
	}

	names := make([]string, 0, len(bundle))
	for n := range bundle {
		names = append(names, n)
	}
	sort.Strings(names)

	var out []vuln.Raw
	for _, n := range names {
		log, err := sarif.Parse(bytes.NewReader(bundle[n]))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out = append(out, sarif.Normalize(log, e.Name(), a.Ref+"/"+n)...)
	}
	return out, nil
}
