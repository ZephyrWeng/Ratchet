package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"regexp"
	"strings"
)

// The one identity rule this whole package exists to enforce:
//
//	identity excludes every dimension that moves when the code is fixed;
//	the fingerprint includes it.
//
// For SAST that dimension is the line number, so a finding keeps its identity
// when code above it shifts. For SCA it is the component version, so upgrading
// log4j 2.14 -> 2.17 keeps the identity and moves the fingerprint. Merging the
// two into one hash is what turns a harmless refactor into a flood of
// "new vulnerabilities" on the platform.

var (
	blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineComment  = regexp.MustCompile(`//[^\n]*`)
	whitespace   = regexp.MustCompile(`\s+`)
	cvePattern   = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// Identity quality, from most to least trustworthy. It is reported on every
// finding so a consumer can tell how much the id can be relied on across runs.
const (
	QualityStrong    = "strong"    // a symbol was available
	QualityMedium    = "medium"    // the engine's own fingerprint
	QualityComponent = "component" // SCA: CVE + manifest, version excluded
	QualityWeak      = "weak"      // content hash, the last resort
)

// NormalizePath makes engine-reported paths comparable: forward slashes, no
// leading "./", no leading "/", no "file://" scheme. Case is preserved because
// the target filesystems are case-sensitive.
func NormalizePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "file://")
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimPrefix(p, "/")
	return p
}

// NormalizeSink collapses the code snippet to a stable form: comments and
// formatting differences must not change a finding's fingerprint.
//
// This is a lexical approximation, not a parser: a "//" inside a string literal
// is stripped too. That is acceptable here because the snippet only feeds a
// fingerprint, never a verdict.
func NormalizeSink(s string) string {
	s = blockComment.ReplaceAllString(s, " ")
	s = lineComment.ReplaceAllString(s, " ")
	s = whitespace.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// ContentFP hashes the normalized sink snippet. It answers one question only:
// "is this still the same occurrence, or was it rewritten?"
func ContentFP(sink string) string {
	return shortHash(NormalizeSink(sink))
}

// VulnID is the stable identity, deliberately engine-agnostic so two engines
// reporting the same defect collapse into one finding. Engine attribution lives
// in Finding.Sources, not in the key.
func VulnID(ruleFamily, path, symbol string) string {
	return shortHash(ruleFamily + "|" + path + "|" + symbol)
}

// BuildIdentity derives the pair for one raw assertion, degrading in a fixed
// order and reporting which rung it landed on.
//
// The order matters more than it looks:
//
//  1. symbol      — the natural code identity (SAST with logical locations)
//  2. engine fp   — semgrep/CodeQL supply a stable match id; better than content
//  3. CVE + path  — SCA has no symbol, and its version must NOT be in the key,
//     or every dependency upgrade would read as a new vulnerability
//  4. content     — last resort; keeps same-file findings apart at the cost of
//     churn when the code is rewritten
func BuildIdentity(r Raw) (vulnID, contentFP, quality string) {
	contentFP = ContentFP(r.Sink)

	family := r.CWE
	if family == "" {
		family = r.RuleID
	}
	path := NormalizePath(r.Path)

	switch {
	case r.Symbol != "":
		return VulnID(family, path, r.Symbol), contentFP, QualityStrong
	case r.ProducerFP != "":
		return VulnID(family, path, "@"+r.ProducerFP), contentFP, QualityMedium
	case cvePattern.MatchString(r.RuleID):
		// The component is identified by CVE + manifest; the installed version
		// lives in the fingerprint, so 2.14.1 -> 2.15.0 is "changed", not "new".
		return VulnID(family, path, "#component"), contentFP, QualityComponent
	default:
		return VulnID(family, path, "~"+contentFP), contentFP, QualityWeak
	}
}

func shortHash(s string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, s)
	return hex.EncodeToString(h.Sum(nil))[:16]
}
