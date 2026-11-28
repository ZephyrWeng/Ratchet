// Package rescan re-runs an engine inside a patched workspace and answers the
// only two questions the fix loop needs: is the target gone, and did the patch
// make anything worse.
package rescan

import (
	"context"
	"fmt"

	"ratchet/internal/core/dedup"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/fix"
)

type Scanner struct {
	Adapter engine.Adapter
	// Baseline is the finding set from the scan that produced the target.
	// Anything not in it and at least high severity counts as a regression.
	Baseline []vuln.Finding
}

func (s *Scanner) Rescan(ctx context.Context, dir string, target vuln.Finding) (fix.RescanResult, error) {
	if s.Adapter == nil {
		return fix.RescanResult{}, fmt.Errorf("no rescan adapter configured")
	}

	artifact, err := s.Adapter.Scan(ctx, engine.Request{RepoDir: dir, Files: []string{target.Path}})
	if err != nil {
		return fix.RescanResult{}, err
	}
	raws, err := s.Adapter.Normalize(artifact)
	if err != nil {
		return fix.RescanResult{}, err
	}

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
