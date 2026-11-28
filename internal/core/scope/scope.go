// Package scope answers one question deterministically: what exactly is this
// scan about? It freezes the commit endpoints and derives the change set.
//
// This mirrors open-code-review's diff.InputResolution deliberately: a ref is
// resolved to an immutable SHA once, and everything downstream (file reads,
// engine invocations, commit) is anchored to that SHA. Accepting a branch name
// downstream lets it move under the scan.
package scope

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type Mode string

const (
	ModeIncremental Mode = "incremental"
	ModeFull        Mode = "full"
)

type Change struct {
	Path    string
	OldPath string
	Status  string // A added, M modified, D deleted, R renamed, C copied
	Deleted bool
}

func (c Change) Ext() string {
	return strings.ToLower(filepath.Ext(c.Path))
}

// Resolution is the sealed input of one scan.
type Resolution struct {
	BaseSHA string
	HeadSHA string
	Range   string // base..head, empty for a full scan
	IsFull  bool
	Changes []Change
}

// GitRunner is the only I/O surface this package needs, so the whole resolver
// is testable against recorded git output without a repository.
type GitRunner interface {
	Run(ctx context.Context, dir string, args ...string) ([]byte, error)
}

type ExecGit struct{}

func (ExecGit) Run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	full := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return out, nil
}

// Resolve never accepts a ref it did not validate. A value starting with "-"
// would be parsed by git as an option, which is the classic ref-injection path.
func Resolve(ctx context.Context, g GitRunner, repoDir, baseRef, headRef string, mode Mode) (Resolution, error) {
	if headRef == "" {
		headRef = "HEAD"
	}
	if err := ValidateRef(headRef); err != nil {
		return Resolution{}, err
	}

	head, err := g.Run(ctx, repoDir, "rev-parse", "--verify", "--end-of-options", headRef+"^{commit}")
	if err != nil {
		return Resolution{}, fmt.Errorf("resolve %q: %w", headRef, err)
	}
	res := Resolution{HeadSHA: strings.TrimSpace(string(head))}

	if mode == ModeFull || baseRef == "" {
		res.IsFull = true
		changes, err := listTree(ctx, g, repoDir, res.HeadSHA)
		if err != nil {
			return Resolution{}, err
		}
		res.Changes = changes
		return res, nil
	}

	if err := ValidateRef(baseRef); err != nil {
		return Resolution{}, err
	}
	base, err := g.Run(ctx, repoDir, "merge-base", baseRef, res.HeadSHA)
	if err != nil {
		return Resolution{}, fmt.Errorf("merge-base %q: %w", baseRef, err)
	}
	res.BaseSHA = strings.TrimSpace(string(base))
	res.Range = res.BaseSHA + ".." + res.HeadSHA

	out, err := g.Run(ctx, repoDir, "diff", "--name-status", "-z", res.Range)
	if err != nil {
		return Resolution{}, fmt.Errorf("diff %s: %w", res.Range, err)
	}
	res.Changes = ParseNameStatus(out)
	return res, nil
}

// ValidateRef rejects option-like and control-character refs before they reach
// git. Both checks exist because the ref arrives from an external caller.
func ValidateRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("ref is empty")
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("ref %q is not valid: must not start with '-'", ref)
	}
	if strings.ContainsAny(ref, "\x00\n\r") {
		return fmt.Errorf("ref %q contains control characters", ref)
	}
	return nil
}

func listTree(ctx context.Context, g GitRunner, repoDir, sha string) ([]Change, error) {
	out, err := g.Run(ctx, repoDir, "ls-tree", "-r", "--name-only", "-z", sha)
	if err != nil {
		return nil, fmt.Errorf("ls-tree %s: %w", sha, err)
	}
	var changes []Change
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" {
			continue
		}
		changes = append(changes, Change{Path: p, Status: "M"})
	}
	return changes, nil
}

// ParseNameStatus reads `git diff --name-status -z` output. Records are
// NUL-separated; a rename or copy consumes two paths.
func ParseNameStatus(raw []byte) []Change {
	fields := strings.Split(string(raw), "\x00")
	var out []Change

	for i := 0; i < len(fields); {
		status := fields[i]
		if status == "" {
			i++
			continue
		}
		if i+1 >= len(fields) {
			break
		}
		path := fields[i+1]
		c := Change{Status: status[:1], Path: path, Deleted: status[0] == 'D'}
		i += 2

		if status[0] == 'R' || status[0] == 'C' {
			if i < len(fields) {
				c.OldPath = path
				c.Path = fields[i]
				i++
			}
		}
		out = append(out, c)
	}
	return out
}

// Filter keeps the change set an engine can actually consume. Deleted files are
// dropped because there is no content left to analyse; everything else is
// decided by the extension allowlist so a new engine does not silently widen the
// scan scope.
func Filter(changes []Change, allowedExts []string) (kept []Change, skipped map[string]string) {
	allowed := make(map[string]bool, len(allowedExts))
	for _, e := range allowedExts {
		e = strings.ToLower(e)
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		allowed[e] = true
	}

	skipped = make(map[string]string)
	for _, c := range changes {
		switch {
		case c.Deleted:
			skipped[c.Path] = "deleted"
		case !allowed[c.Ext()]:
			skipped[c.Path] = "extension not allowed"
		default:
			kept = append(kept, c)
		}
	}
	return kept, skipped
}

// Paths returns just the paths of a change set.
func Paths(changes []Change) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		out = append(out, c.Path)
	}
	return out
}
