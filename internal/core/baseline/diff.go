// Package baseline answers the only question an incremental scan has to answer:
// which vulnerabilities did this change introduce, and which are old news.
package baseline

import "ratchet/internal/core/vuln"

// Result buckets the comparison. Counts are derived from these slices rather
// than tracked separately, so they cannot disagree with the findings.
type Result struct {
	New      []vuln.Finding
	Existing []vuln.Finding
	Reopened []vuln.Finding
	Fixed    []vuln.Finding
	Changed  []vuln.Finding
}

// Apply compares the current scan against the previous one and stamps each
// finding's status.
//
// prev is expected to contain the previous run's live findings plus the ones
// that run marked fixed: without the fixed history, a vulnerability that is
// removed and later reintroduced cannot be told apart from a brand-new one.
func Apply(prev, cur []vuln.Finding) (Result, []vuln.Finding) {
	var res Result

	prevByID := make(map[string]vuln.Finding, len(prev))
	prevByFP := make(map[string]string, len(prev))
	for _, p := range prev {
		prevByID[p.VulnID] = p
		// The engine's own fingerprint is only an alias: it can recognise a
		// finding our identity no longer matches (a weak identity that shifted
		// after an edit), but it never overrides an exact identity match.
		for _, src := range p.Sources {
			if src.ProducerFP != "" {
				prevByFP[src.ProducerFP] = p.VulnID
			}
		}
	}

	seen := make(map[string]bool, len(cur))
	for i := range cur {
		c := cur[i]
		seen[c.VulnID] = true

		p, ok := prevByID[c.VulnID]
		matchedBy := ""
		if !ok {
			if fp := producerFP(c); fp != "" {
				if id, hit := prevByFP[fp]; hit {
					if prevFinding, found := prevByID[id]; found {
						p, ok, matchedBy = prevFinding, true, "producer_fingerprint"
					}
				}
			}
		}

		switch {
		case !ok:
			c.Status = vuln.StatusNew
			res.New = append(res.New, c)
		case p.Status == vuln.StatusFixed:
			c.Status = vuln.StatusReopened
			res.Reopened = append(res.Reopened, c)
		default:
			c.Status = vuln.StatusExisting
			res.Existing = append(res.Existing, c)
		}

		if matchedBy != "" {
			c.MatchedBy = matchedBy
		}

		// Same finding, different code: report it, but do not call it new.
		if ok && p.ContentFP != "" && p.ContentFP != c.ContentFP {
			c.Changed = true
			res.Changed = append(res.Changed, c)
		}
		cur[i] = c
	}

	for _, p := range prev {
		if seen[p.VulnID] || p.Status == vuln.StatusFixed {
			continue
		}
		p.Status = vuln.StatusFixed
		res.Fixed = append(res.Fixed, p)
	}

	return res, cur
}

func producerFP(f vuln.Finding) string {
	for _, s := range f.Sources {
		if s.ProducerFP != "" {
			return s.ProducerFP
		}
	}
	return ""
}

// Merge produces the next baseline: every current finding, plus the previously
// fixed ones that are still absent. Dropping the fixed history here is the
// subtle bug that makes "reopened" never fire.
func Merge(cur, res []vuln.Finding) []vuln.Finding {
	out := make([]vuln.Finding, 0, len(cur)+len(res))
	out = append(out, cur...)
	out = append(out, res...)
	return out
}
