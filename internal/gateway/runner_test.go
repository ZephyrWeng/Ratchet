package gateway

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureRunner records the argv each engine would receive and writes a SARIF
// file where --output points, so the arg construction can be tested without a
// scanner installed.
func captureRunner(t *testing.T, findings int) (*CLIRunner, *[]string) {
	t.Helper()
	var got []string
	r := &CLIRunner{SemgrepBin: "semgrep", TrivyBin: "trivy", TrivyCacheDir: "/var/lib/trivy"}
	r.exec = func(ctx context.Context, dir, bin string, argv ...string) (int, string, error) {
		got = append([]string{bin}, argv...)
		if i := indexOf(argv, "--output"); i >= 0 && i+1 < len(argv) {
			results := strings.TrimSuffix(strings.Repeat("{},", findings), ",")
			body := `{"runs":[{"results":[` + results + `]}]}`
			if err := os.WriteFile(argv[i+1], []byte(body), 0o644); err != nil {
				return 0, "", err
			}
		}
		return 0, "", nil
	}
	return r, &got
}

func indexOf(argv []string, want string) int {
	for i, a := range argv {
		if a == want {
			return i
		}
	}
	return -1
}

func TestSemgrepScansOnlyTheChangedFiles(t *testing.T) {
	r, got := captureRunner(t, 2)
	out := filepath.Join(t.TempDir(), "s.sarif")

	res, err := r.Run(context.Background(), t.TempDir(), EngineSemgrep, out, []string{"src/A.java", "src/B.java"})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Findings != 2 {
		t.Errorf("findings = %d", res.Findings)
	}

	tail := (*got)[len(*got)-2:]
	if tail[0] != "src/A.java" || tail[1] != "src/B.java" {
		t.Fatalf("targets = %v, want the two changed files", *got)
	}
	for _, a := range *got {
		if a == "." {
			t.Fatalf("a filtered scan must not fall back to the whole tree: %v", *got)
		}
	}
}

func TestSemgrepWithoutFilesScansTheTree(t *testing.T) {
	r, got := captureRunner(t, 1)
	out := filepath.Join(t.TempDir(), "s.sarif")

	if _, err := r.Run(context.Background(), t.TempDir(), EngineSemgrep, out, nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	if last := (*got)[len(*got)-1]; last != "." {
		t.Fatalf("target = %q, want .", last)
	}
}

func TestSemgrepFindingsExitCodeIsNotAFailure(t *testing.T) {
	r := &CLIRunner{SemgrepBin: "semgrep"}
	out := filepath.Join(t.TempDir(), "s.sarif")
	r.exec = func(ctx context.Context, dir, bin string, argv ...string) (int, string, error) {
		if err := os.WriteFile(out, []byte(`{"runs":[{"results":[{}]}]}`), 0o644); err != nil {
			return 0, "", err
		}
		// semgrep exits 1 when it has findings.
		return 1, "", &exitStub{code: 1}
	}

	res, err := r.Run(context.Background(), t.TempDir(), EngineSemgrep, out, nil)
	if err != nil {
		t.Fatalf("exit 1 with findings must not be an error: %v", err)
	}
	if res.Findings != 1 {
		t.Errorf("findings = %d", res.Findings)
	}
}

func TestTrivySaysWhenItIgnoresTheFilter(t *testing.T) {
	r, _ := captureRunner(t, 3)
	out := filepath.Join(t.TempDir(), "t.sarif")

	res, err := r.Run(context.Background(), t.TempDir(), EngineTrivy, out, []string{"src/A.java"})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(res.Note, "not applied") {
		t.Fatalf("note = %q, want an explicit notice", res.Note)
	}
}

func TestTrivyWithoutFilesHasNoNote(t *testing.T) {
	r, _ := captureRunner(t, 0)
	out := filepath.Join(t.TempDir(), "t.sarif")

	res, err := r.Run(context.Background(), t.TempDir(), EngineTrivy, out, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Note != "" {
		t.Errorf("note = %q, want empty", res.Note)
	}
}

type exitStub struct{ code int }

func (e *exitStub) Error() string { return "exit status 1" }
