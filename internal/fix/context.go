package fix

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ContextFile is one file the planner may need to see besides the target.
// Reason is shown to the model so it knows why the file is there.
type ContextFile struct {
	Path    string
	Content string
	Reason  string
}

const (
	defaultContextBudget = 80 << 10 // total bytes handed to the model
	maxContextFile       = 24 << 10 // one file may not crowd out the rest
	maxSiblings          = 8
	maxReferencing       = 3
	// A repository large enough to blow past this is scanned partially; the
	// target's own package is collected first and is unaffected.
	maxWalkFiles = 20000
)

var sourceExt = map[string]bool{".java": true, ".kt": true}

// CollectContext gathers what a patch usually needs and the target file alone
// cannot show: the rest of its package, and the files that mention its class.
// It is deterministic and read-only, so a planner cannot use it to probe the
// filesystem.
func CollectContext(root, targetPath, symbol string, budget int) []ContextFile {
	if budget <= 0 {
		budget = defaultContextBudget
	}
	targetPath = filepath.ToSlash(targetPath)
	root = filepath.Clean(root)
	targetAbs := filepath.Join(root, filepath.FromSlash(targetPath))

	var out []ContextFile
	used := 0
	add := func(path, reason string) bool {
		if used >= budget || len(out) >= maxSiblings+maxReferencing {
			return false
		}
		abs := filepath.Join(root, filepath.FromSlash(path))
		if abs == targetAbs {
			return true
		}
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() || info.Size() > maxContextFile {
			return true
		}
		body, err := os.ReadFile(abs)
		if err != nil {
			return true
		}
		if used+len(body) > budget {
			return true
		}
		used += len(body)
		out = append(out, ContextFile{Path: path, Content: string(body), Reason: reason})
		return true
	}

	dir := filepath.ToSlash(filepath.Dir(targetPath))
	if dir == "." {
		dir = ""
	}
	siblings := listSources(root, dir)
	sort.Strings(siblings)
	n := 0
	for _, name := range siblings {
		if n >= maxSiblings {
			break
		}
		p := name
		if dir != "" {
			p = dir + "/" + name
		}
		if add(p, "same package as the target") {
			n++
		}
	}

	// Files that mention the class are where call sites live: a signature change
	// has to stay compilable there, and the model cannot see that from the
	// target alone.
	class := className(targetPath, symbol)
	if class == "" {
		return out
	}
	seen := map[string]bool{}
	for _, c := range out {
		seen[c.Path] = true
	}
	found := 0
	walked := 0
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || found >= maxReferencing || walked >= maxWalkFiles {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "target", "build", "out", "node_modules", ".idea":
				return filepath.SkipDir
			}
			return nil
		}
		if !sourceExt[strings.ToLower(filepath.Ext(p))] {
			return nil
		}
		walked++
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if seen[rel] || rel == targetPath {
			return nil
		}
		body, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(body), class) {
			return nil
		}
		seen[rel] = true
		if add(rel, "references "+class) {
			found++
		}
		return nil
	})
	return out
}

func listSources(root, dir string) []string {
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if sourceExt[strings.ToLower(filepath.Ext(e.Name()))] {
			out = append(out, e.Name())
		}
	}
	return out
}

// className prefers the symbol the finding carries, falling back to the file
// name, which is the class name in every Java convention worth supporting.
func className(targetPath, symbol string) string {
	if i := strings.Index(symbol, "."); i > 0 {
		return symbol[:i]
	}
	if symbol != "" && !strings.Contains(symbol, "#") {
		return symbol
	}
	base := filepath.Base(filepath.ToSlash(targetPath))
	return strings.TrimSuffix(base, filepath.Ext(base))
}
