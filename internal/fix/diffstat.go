package fix

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// DiffStat summarises how far a patch reaches beyond the finding.
type DiffStat struct {
	Files       []string
	Changed     int
	MaxDistance int      // lines between the farthest edit and the finding
	OtherFiles  []string // files other than the one the finding lives in
}

var hunkHeader = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// collateralDistance is how far a change may sit from the finding before it is
// treated as unrelated. A fix to one statement is a few lines; sixty is already
// generous, and anything beyond it deserves a reviewer's attention.
const collateralDistance = 60

// AnalyzeDiff reads a unified diff far enough to answer one question: did this
// patch stay near the vulnerability, or did it roam? Deleting a stale doc
// comment is not a security fix, and without this the only signal is the line
// budget.
func AnalyzeDiff(diff, targetPath string, targetLine int) DiffStat {
	stat := DiffStat{}
	targetPath = strings.TrimPrefix(filepathToSlash(targetPath), "./")
	seen := map[string]bool{}
	file := ""
	newLine := 0

	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "+++ b/"):
			file = strings.TrimPrefix(line, "+++ b/")
			if !seen[file] {
				seen[file] = true
				stat.Files = append(stat.Files, file)
				if file != targetPath {
					stat.OtherFiles = append(stat.OtherFiles, file)
				}
			}
		case strings.HasPrefix(line, "@@"):
			if m := hunkHeader.FindStringSubmatch(line); m != nil {
				newLine, _ = strconv.Atoi(m[1])
			}
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			stat.Changed++
			if file == targetPath && targetLine > 0 {
				if d := abs(newLine - targetLine); d > stat.MaxDistance {
					stat.MaxDistance = d
				}
			}
			newLine++
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			stat.Changed++
			if file == targetPath && targetLine > 0 {
				if d := abs(newLine - targetLine); d > stat.MaxDistance {
					stat.MaxDistance = d
				}
			}
		case strings.HasPrefix(line, " "):
			newLine++
		}
	}
	sort.Strings(stat.Files)
	return stat
}

// Beyond reports whether the patch reached further than a focused fix should.
func (d DiffStat) Beyond() bool {
	return len(d.OtherFiles) > 0 || d.MaxDistance > collateralDistance
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func filepathToSlash(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}
