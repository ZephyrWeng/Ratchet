// Package rescan re-runs an engine inside a patched workspace and answers the
// only two questions the fix loop needs: is the target gone, and did the patch
// make anything worse.
package rescan

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"ratchet/internal/core/dedup"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/fix"
)

type Scanner struct {
	// Adapters is keyed by the name of the engine that produced the target.
	// Rescanning an SCA finding with a SAST engine would find nothing and be
	// read as "fixed", so the choice may not fall back silently.
	Adapters map[string]engine.Adapter

	// Adapter is the fallback when the producing engine is not in Adapters.
	Adapter engine.Adapter
	// Baseline is the finding set from the scan that produced the target.
	// Anything not in it and at least high severity counts as a regression.
	Baseline []vuln.Finding
}

func (s *Scanner) Rescan(ctx context.Context, dir string, target vuln.Finding) (fix.RescanResult, error) {
	adapter, err := s.adapterFor(target)
	if err != nil {
		return fix.RescanResult{}, err
	}

	artifact, err := adapter.Scan(ctx, engine.Request{RepoDir: dir, Files: []string{target.Path}})
	if err != nil {
		return fix.RescanResult{}, err
	}
	raws, err := adapter.Normalize(artifact)
	if err != nil {
		return fix.RescanResult{}, err
	}

	// Engines that were handed an absolute target report absolute URIs, and the
	// identity key includes the path: without this the whole baseline would look
	// newly introduced and every patch would be reverted.
	normalizePaths(dir, raws)

	known := make(map[string]bool, len(s.Baseline))
	for _, f := range s.Baseline {
		known[f.VulnID] = true
	}

	var result fix.RescanResult
	for _, f := range dedup.Build(raws) {
		if f.VulnID == target.VulnID {
			result.TargetPresent = true
			continue
		}
		if known[f.VulnID] {
			continue
		}
		if dedup.Rank(f.Severity) >= dedup.Rank(vuln.SeverityHigh) {
			result.Introduced = append(result.Introduced, f)
		}
	}
	return result, nil
}

// adapterFor prefers the engine that reported the target. Falling back to a
// different engine would let a SAST rescan "clear" an SCA finding it cannot
// see, which is the one outcome this loop must never produce.
func (s *Scanner) adapterFor(target vuln.Finding) (engine.Adapter, error) {
	for _, src := range target.Sources {
		if a, ok := s.Adapters[src.Engine]; ok && a != nil {
			return a, nil
		}
	}
	if len(s.Adapters) > 0 && s.Adapter == nil {
		names := make([]string, 0, len(target.Sources))
		for _, src := range target.Sources {
			names = append(names, src.Engine)
		}
		return nil, fmt.Errorf("no rescan adapter for engine(s) %v; configure rescan_engines", names)
	}
	if s.Adapter == nil {
		return nil, fmt.Errorf("no rescan adapter configured")
	}
	return s.Adapter, nil
}

// normalizePaths rewrites URIs that still carry the workspace prefix back to
// repository-relative form. Both "/tmp/sbx-x/src/A.java" and the leading-slash
// stripped "tmp/sbx-x/src/A.java" occur, depending on the engine and its SARIF
// exporter, so the match is anchored on the workspace's base name.
func normalizePaths(dir string, raws []vuln.Raw) {
	base := filepath.Base(filepath.Clean(dir))
	if base == "." || base == string(filepath.Separator) {
		return
	}
	marker := base + "/"
	for i := range raws {
		p := filepath.ToSlash(raws[i].Path)
		if idx := strings.Index(p, marker); idx >= 0 {
			raws[i].Path = p[idx+len(marker):]
			continue
		}
		raws[i].Path = p
	}
}
