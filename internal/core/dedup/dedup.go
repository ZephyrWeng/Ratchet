// Package dedup collapses engine assertions into findings.
//
// The rule that makes this safe: two assertions merge only when they agree on
// the stable identity (rule family + path + symbol). Engine names never enter
// the key — otherwise Fortify and Semgrep would report the same defect twice,
// and the platform would see duplicate work items forever.
package dedup

import (
	"sort"

	"ratchet/internal/core/vuln"
)

// Build turns raw assertions into findings. It is pure and order-stable.
func Build(raws []vuln.Raw) []vuln.Finding {
	byID := map[string]*vuln.Finding{}
	var order []string

	for _, r := range raws {
		id, fp, quality := vuln.BuildIdentity(r)

		f, ok := byID[id]
		if !ok {
			f = &vuln.Finding{
				VulnID:          id,
				ContentFP:       fp,
				CWE:             r.CWE,
				RuleFamily:      RuleFamily(r),
				Severity:        r.Severity,
				Path:            vuln.NormalizePath(r.Path),
				Symbol:          r.Symbol,
				StartLine:       r.Line,
				Sink:            vuln.NormalizeSink(r.Sink),
				IdentityQuality: quality,
			}
			byID[id] = f
			order = append(order, id)
		} else {
			if Rank(r.Severity) > Rank(f.Severity) {
				f.Severity = r.Severity
			}
			if f.Symbol == "" && r.Symbol != "" {
				f.Symbol = r.Symbol
			}
			if r.Line > 0 && (f.StartLine == 0 || r.Line < f.StartLine) {
				f.StartLine = r.Line
			}
		}

		f.Sources = append(f.Sources, vuln.Source{
			Engine:         r.Engine,
			EngineRuleID:   r.RuleID,
			EngineSeverity: string(r.Severity),
			Line:           r.Line,
			RawRef:         r.RawRef,
			ProducerFP:     r.ProducerFP,
		})
	}

	out := make([]vuln.Finding, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	Sort(out)
	return out
}

// RuleFamily prefers the CWE because it is the only vocabulary two vendors
// agree on. Without it, cross-engine dedup silently stops working — a failure
// worth surfacing rather than hiding.
func RuleFamily(r vuln.Raw) string {
	if r.CWE != "" {
		return r.CWE
	}
	return r.RuleID
}

func Sort(fs []vuln.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if Rank(fs[i].Severity) != Rank(fs[j].Severity) {
			return Rank(fs[i].Severity) > Rank(fs[j].Severity)
		}
		if fs[i].Path != fs[j].Path {
			return fs[i].Path < fs[j].Path
		}
		return fs[i].StartLine < fs[j].StartLine
	})
}

func Rank(s vuln.Severity) int {
	switch s {
	case vuln.SeverityCritical:
		return 5
	case vuln.SeverityHigh:
		return 4
	case vuln.SeverityMedium:
		return 3
	case vuln.SeverityLow:
		return 2
	default:
		return 1
	}
}
