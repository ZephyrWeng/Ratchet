package task

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sort"
	"strings"
)

// ErrIdentityMismatch is returned when a resume would run on different input
// than the task it claims to continue. It is a sentinel so callers can map it
// onto a specific error code instead of matching message text.
var ErrIdentityMismatch = errors.New("task input identity changed")

// InputIdentity fingerprints everything that decides *what* a scan examines:
// the repository, the frozen endpoints, the engine set and the file scope.
//
// Resume compares it against the stored value, which is the only defence
// against a re-run silently pointing at different code than the run it
// continues. Provider or model changes are deliberately not included: they
// change how a scan reasons, not what it looks at.
func InputIdentity(repoDir, baseSHA, headSHA string, engines, exts []string) string {
	parts := []string{
		normalizeRepo(repoDir),
		baseSHA,
		headSHA,
		strings.Join(sortedCopy(engines), ","),
		strings.Join(sortedCopy(exts), ","),
	}
	return hashParts(parts)
}

// FixIdentity covers the fix path, where the pinned ref and the target
// vulnerability are what must not drift.
func FixIdentity(repoDir, ref, vulnID string) string {
	return hashParts([]string{normalizeRepo(repoDir), ref, vulnID})
}

func hashParts(parts []string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:16]
}

// normalizeRepo keeps two spellings of the same checkout from forking identity.
func normalizeRepo(p string) string {
	if p == "" {
		return ""
	}
	return filepath.ToSlash(filepath.Clean(p))
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
