package sarif

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"ratchet/internal/core/vuln"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var cwePattern = regexp.MustCompile(`(?i)cwe[-_/ ]?0*([0-9]+)`)

// ParseFile reads one SARIF file. Reports are frequently tens of megabytes, so
// callers may hand in any reader; this function never slurps twice.
func ParseFile(path string) (*Log, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open sarif %s: %w", path, err)
	}
	defer f.Close()
	return Parse(f)
}

func Parse(r io.Reader) (*Log, error) {
	dec := json.NewDecoder(r)
	var log Log
	if err := dec.Decode(&log); err != nil {
		return nil, fmt.Errorf("decode sarif: %w", err)
	}
	if len(log.Runs) == 0 {
		return nil, fmt.Errorf("sarif has no runs")
	}
	return &log, nil
}

// Normalize converts every run in the log into raw assertions. engineName comes
// from the caller when the report is post-processed (e.g. exported from SSC);
// otherwise the driver name is used.
func Normalize(log *Log, engineName, rawRef string) []vuln.Raw {
	var out []vuln.Raw
	for _, run := range log.Runs {
		name := engineName
		if name == "" {
			name = run.Tool.Driver.Name
		}
		for _, res := range run.Results {
			out = append(out, normalizeResult(run, res, name, rawRef))
		}
	}
	return out
}

func normalizeResult(run Run, res Result, engineName, rawRef string) vuln.Raw {
	rule := resolveRule(run, res)

	raw := vuln.Raw{
		Engine:   engineName,
		RuleID:   rule.ID,
		RuleName: rule.Name,
		CWE:      extractCWE(rule.Properties, res.Properties),
		// security-severity usually sits on the rule, not the result, so both
		// scopes have to be consulted or the numeric score is silently lost.
		Severity:   severityOf(res.Level, rule.DefaultConfiguration.Level, mergeProps(rule.Properties, res.Properties)),
		RawRef:     rawRef,
		ProducerFP: canonicalFingerprint(res.PartialFingerprints),
	}
	if raw.RuleID == "" {
		raw.RuleID = res.RuleID
	}

	loc := primaryLocation(res)
	if loc == nil {
		return raw
	}
	if loc.PhysicalLocation != nil {
		raw.Path = vuln.NormalizePath(loc.PhysicalLocation.ArtifactLocation.URI)
		raw.Line = loc.PhysicalLocation.Region.StartLine
		if s := loc.PhysicalLocation.Region.Snippet; s != nil {
			raw.Sink = s.Text
		}
	}
	raw.Symbol = symbolOf(loc)
	raw.Message = res.Message.Text
	if raw.Sink == "" {
		raw.Sink = res.Message.Text
	}
	return raw
}

func resolveRule(run Run, res Result) Rule {
	if res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(run.Tool.Driver.Rules) {
		return run.Tool.Driver.Rules[*res.RuleIndex]
	}
	for _, r := range run.Tool.Driver.Rules {
		if r.ID == res.RuleID {
			return r
		}
	}
	return Rule{ID: res.RuleID}
}

// primaryLocation prefers the first result location. Code flows are consulted
// only as a fallback because the sink is what the platform renders, while the
// flow is what proves reachability.
func primaryLocation(res Result) *Location {
	if len(res.Locations) > 0 {
		return &res.Locations[0]
	}
	for _, cf := range res.CodeFlows {
		for _, tf := range cf.ThreadFlows {
			for _, l := range tf.Locations {
				loc := l.Location
				return &loc
			}
		}
	}
	return nil
}

// symbolOf takes the enclosing function when the producer supplies one. An empty
// symbol is not an error: identity falls back to content and is marked weak.
func symbolOf(loc *Location) string {
	for _, ll := range loc.LogicalLocations {
		if ll.FullyQualifiedName != "" {
			return ll.FullyQualifiedName
		}
		if ll.Name != "" {
			return ll.Name
		}
	}
	return ""
}

// extractCWE looks in rule properties first (where CodeQL and Semgrep put tags)
// and falls back to result properties. A missing CWE is tolerated: identity then
// keys on the rule id, which blocks cross-engine dedup for that rule but still
// gives stable single-engine behaviour.
func extractCWE(ruleProps, resProps map[string]any) string {
	if v := cweFromProps(ruleProps); v != "" {
		return v
	}
	return cweFromProps(resProps)
}

func cweFromProps(props map[string]any) string {
	if props == nil {
		return ""
	}
	for _, key := range []string{"tags", "cwe", "CWEs"} {
		v, ok := props[key]
		if !ok {
			continue
		}
		if s := cweFromAny(v); s != "" {
			return s
		}
	}
	return ""
}

func cweFromAny(v any) string {
	switch t := v.(type) {
	case string:
		return parseCWE(t)
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok {
				if c := parseCWE(s); c != "" {
					return c
				}
			}
		}
	case float64:
		return formatCWE(int(t))
	}
	return ""
}

func parseCWE(s string) string {
	m := cwePattern.FindStringSubmatch(s)
	if len(m) != 2 {
		return ""
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return ""
	}
	return formatCWE(n)
}

func formatCWE(n int) string {
	if n <= 0 {
		return ""
	}
	return "CWE-" + strconv.Itoa(n)
}

// severityOf prefers the numeric security-severity GitHub/CodeQL producers emit,
// because SARIF's own level has only three values and cannot express critical.
//
// ruleLevel is consulted last: semgrep omits result.level entirely and declares
// the severity once per rule, so ignoring it turns every finding into "info".
func severityOf(level, ruleLevel string, props map[string]any) vuln.Severity {
	if props != nil {
		if v, ok := props["security-severity"]; ok {
			if score, ok := toFloat(v); ok {
				return fromScore(score)
			}
		}
	}
	for _, l := range []string{level, ruleLevel} {
		switch strings.ToLower(strings.TrimSpace(l)) {
		case "error":
			return vuln.SeverityHigh
		case "warning":
			return vuln.SeverityMedium
		case "note":
			return vuln.SeverityLow
		}
	}
	return vuln.SeverityInfo
}

// canonicalFingerprint picks one entry from the producer's partialFingerprints.
// The key is kept so a fingerprint can never be compared across namespaces: two
// engines that both emit "v1" are still different values.
func canonicalFingerprint(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys[0] + "=" + m[keys[0]]
}

// mergeProps layers result properties over rule properties, because SARIF
// producers are inconsistent about which scope carries security-severity.
func mergeProps(rule, res map[string]any) map[string]any {
	if len(rule) == 0 && len(res) == 0 {
		return nil
	}
	out := make(map[string]any, len(rule)+len(res))
	for k, v := range rule {
		out[k] = v
	}
	for k, v := range res {
		out[k] = v
	}
	return out
}

func toFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	case int:
		return float64(t), true
	}
	return 0, false
}

func fromScore(score float64) vuln.Severity {
	switch {
	case score >= 9:
		return vuln.SeverityCritical
	case score >= 7:
		return vuln.SeverityHigh
	case score >= 4:
		return vuln.SeverityMedium
	case score > 0:
		return vuln.SeverityLow
	}
	return vuln.SeverityInfo
}
