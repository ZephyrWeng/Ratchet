package fix

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ratchet/internal/sandbox"
)

// Workspace is the only surface an editing agent may touch. Every method is
// confined to the sandbox directory and enforces the patch policy that used to
// live only in ValidatePatch — once a model can write files, checking after the
// fact is too late.
type Workspace interface {
	Root() string
	Read(path string) (string, error)
	Edit(path, oldText, newText string) error
	Grep(pattern string) ([]string, error)
	Verify(ctx context.Context) (sandbox.Result, error)
	Diff(ctx context.Context) (string, error)
	Touched() []string
}

const (
	// A vulnerability fix is a handful of lines. The previous 200-line ceiling
	// was generous enough to let an agent rewrite unrelated code and still pass.
	defaultMaxFiles   = 5
	defaultMaxLines   = 40
	maxEditableFiles  = 5
	maxChangedLines   = 200
	maxEditableBytes  = 256 << 10
	maxGrepResults    = 60
	maxReadableBytes  = 200 << 10
	buildFileNamesCSV = "pom.xml,build.gradle,build.gradle.kts,settings.gradle,settings.gradle.kts,gradle.properties"
)

// LocalWorkspace works on a sandbox whose directory is visible to this process.
// A remote sandbox would need an exec-based implementation of the same policy.
type LocalWorkspace struct {
	Dir        string
	Sandbox    sandbox.Sandbox
	Session    sandbox.Session
	VerifyCmds []string
	touched    map[string]int // path -> changed lines
	MaxFiles   int            // 0 means defaultMaxFiles
	MaxLines   int            // 0 means defaultMaxLines
}

func (w *LocalWorkspace) maxFiles() int {
	if w.MaxFiles > 0 {
		return w.MaxFiles
	}
	return defaultMaxFiles
}

func (w *LocalWorkspace) maxLines() int {
	if w.MaxLines > 0 {
		return w.MaxLines
	}
	return defaultMaxLines
}

func NewLocalWorkspace(dir string, sb sandbox.Sandbox, session sandbox.Session, verify []string) *LocalWorkspace {
	return &LocalWorkspace{Dir: dir, Sandbox: sb, Session: session, VerifyCmds: verify, touched: map[string]int{}}
}

func (w *LocalWorkspace) Root() string { return w.Dir }

// resolve maps a repository-relative path into the sandbox and refuses anything
// that escapes it. Symlinks are resolved before the prefix check so a planted
// link cannot be used to reach outside.
func (w *LocalWorkspace) resolve(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("empty path")
	}
	rel := filepath.Clean(filepath.FromSlash(p))
	if filepath.IsAbs(p) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is outside the workspace", p)
	}
	abs := filepath.Join(w.Dir, rel)
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("path %q: %w", p, err)
	}
	rootReal, err := filepath.EvalSymlinks(w.Dir)
	if err != nil {
		return "", err
	}
	if real != rootReal && !strings.HasPrefix(real, rootReal+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q resolves outside the workspace", p)
	}
	return abs, nil
}

func (w *LocalWorkspace) Read(p string) (string, error) {
	abs, err := w.resolve(p)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		entries, _ := os.ReadDir(abs)
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		return strings.Join(names, "\n"), nil
	}
	if info.Size() > maxReadableBytes {
		return "", fmt.Errorf("file is %d bytes, over the %d byte read limit", info.Size(), maxReadableBytes)
	}
	body, err := os.ReadFile(abs)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// Edit replaces one exact occurrence. Exact text rather than line numbers is the
// whole point: a model reproduces code reliably and line offsets unreliably.
func (w *LocalWorkspace) Edit(p, oldText, newText string) error {
	abs, err := w.resolve(p)
	if err != nil {
		return err
	}
	rel := filepath.ToSlash(strings.TrimPrefix(abs, w.Dir+string(filepath.Separator)))
	if err := w.checkPolicy(rel); err != nil {
		return err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return fmt.Errorf("edit target must already exist: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("%q is a directory", p)
	}
	if len(newText) > maxEditableBytes {
		return fmt.Errorf("replacement exceeds %d bytes", maxEditableBytes)
	}

	body, err := os.ReadFile(abs)
	if err != nil {
		return err
	}
	content := string(body)
	if strings.Count(content, oldText) != 1 {
		return fmt.Errorf("the text to replace must appear exactly once, found %d occurrences",
			strings.Count(content, oldText))
	}
	updated := strings.Replace(content, oldText, newText, 1)

	changed := countChangedLines(oldText, newText)
	if w.touched[rel] == 0 && len(w.touched) >= w.maxFiles() {
		return fmt.Errorf("this fix may touch at most %d files; %d are already edited", w.maxFiles(), len(w.touched))
	}
	total := 0
	for _, n := range w.touched {
		total += n
	}
	if total+changed > w.maxLines() {
		return fmt.Errorf("change would exceed %d edited lines; a vulnerability fix should not be larger than that", w.maxLines())
	}

	if err := os.WriteFile(abs, []byte(updated), info.Mode().Perm()); err != nil {
		return err
	}
	w.touched[rel] += changed
	return nil
}

func (w *LocalWorkspace) checkPolicy(rel string) error {
	base := filepath.Base(rel)
	for _, banned := range strings.Split(buildFileNamesCSV, ",") {
		if base == banned {
			return fmt.Errorf("%s is a build file; dependency changes are out of scope for this fix", base)
		}
	}
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".java", ".kt":
		return nil
	}
	return fmt.Errorf("only .java and .kt files may be edited, got %q", rel)
}

func (w *LocalWorkspace) Grep(pattern string) ([]string, error) {
	if len(pattern) < 3 {
		return nil, fmt.Errorf("pattern must be at least 3 characters")
	}
	var out []string
	_ = filepath.WalkDir(w.Dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || len(out) >= maxGrepResults {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "target", "build", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".java", ".kt":
		default:
			return nil
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(w.Dir, p)
		for i, line := range strings.Split(string(body), "\n") {
			if strings.Contains(line, pattern) {
				out = append(out, fmt.Sprintf("%s:%d: %s", filepath.ToSlash(rel), i+1, strings.TrimSpace(line)))
				if len(out) >= maxGrepResults {
					return nil
				}
			}
		}
		return nil
	})
	return out, nil
}

func (w *LocalWorkspace) Verify(ctx context.Context) (sandbox.Result, error) {
	if w.Sandbox == nil {
		return sandbox.Result{}, fmt.Errorf("no sandbox configured")
	}
	last := sandbox.Result{ExitCode: 0}
	for _, cmd := range w.VerifyCmds {
		res, err := w.Sandbox.Exec(ctx, w.Session, sandbox.Cmd{Kind: sandbox.Command(cmd)})
		if err != nil {
			return res, err
		}
		last = res
		if res.ExitCode != 0 {
			return res, nil
		}
	}
	return last, nil
}

func (w *LocalWorkspace) Diff(ctx context.Context) (string, error) {
	res, err := w.Sandbox.Exec(ctx, w.Session, sandbox.Cmd{Kind: sandbox.CmdGitDiff})
	if err != nil {
		return "", err
	}
	return res.Output, nil
}

func (w *LocalWorkspace) Touched() []string {
	out := make([]string, 0, len(w.touched))
	for p := range w.touched {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func countChangedLines(oldText, newText string) int {
	count := func(s string) int {
		if s == "" {
			return 0
		}
		return strings.Count(s, "\n") + 1
	}
	o, n := count(oldText), count(newText)
	if n > o {
		return n
	}
	return o
}
