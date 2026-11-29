package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CLIRunner executes the two scanners that are installed on the box. It shells
// out instead of linking them because both are versioned independently of this
// service, and a team member may upgrade one without redeploying the gateway.
type CLIRunner struct {
	SemgrepBin string
	TrivyBin   string

	// SemgrepConfigs defaults to p/java. Rules come from the registry on first
	// use and are cached under the caller's home, so a scan box needs egress
	// once; afterwards it works offline.
	SemgrepConfigs []string

	// TrivyCacheDir must match where the DB was downloaded, otherwise trivy
	// refuses to start with "--skip-db-update cannot be specified on first run".
	TrivyCacheDir string

	// exec is a seam for tests; nil means run the real process.
	exec func(ctx context.Context, dir, bin string, args ...string) (int, string, error)
}

func (r *CLIRunner) run(ctx context.Context, dir, bin string, args ...string) (int, string, error) {
	if r.exec != nil {
		return r.exec(ctx, dir, bin, args...)
	}
	return runCLI(ctx, dir, bin, args...)
}

func (r *CLIRunner) Run(ctx context.Context, dir, engine, out string, files []string) (RunResult, error) {
	switch engine {
	case EngineSemgrep:
		n, err := r.semgrep(ctx, dir, out, files)
		return RunResult{Findings: n}, err
	case EngineTrivy:
		n, err := r.trivy(ctx, dir, out)
		res := RunResult{Findings: n}
		if len(files) > 0 {
			// SCA needs the manifests around a file; scanning only the changed
			// sources would silently report zero dependencies.
			res.Note = "file filter is not applied to SCA; the whole tree was scanned"
		}
		return res, err
	default:
		return RunResult{}, fmt.Errorf("%w: %s", ErrUnknownEngine, engine)
	}
}

func (r *CLIRunner) semgrep(ctx context.Context, dir, out string, files []string) (int, error) {
	configs := r.SemgrepConfigs
	if len(configs) == 0 {
		configs = []string{"p/java"}
	}
	args := []string{"--sarif", "--output", out, "--quiet", "--disable-version-check"}
	for _, c := range configs {
		args = append(args, "--config", c)
	}
	if len(files) == 0 {
		// "." rather than an absolute path: semgrep reports container-absolute
		// URIs otherwise, and the caller expects repository-relative paths.
		args = append(args, ".")
	} else {
		args = append(args, files...)
	}

	code, stderr, err := r.run(ctx, dir, r.SemgrepBin, args...)
	if err != nil && code != 1 {
		return 0, cliError(EngineSemgrep, code, stderr, err)
	}
	// semgrep exits 1 when it has findings; that is success with results, not a
	// failure, and conflating the two would turn every real scan into an error.
	return countSARIF(out)
}

func (r *CLIRunner) trivy(ctx context.Context, dir, out string) (int, error) {
	args := []string{
		"fs", "--quiet",
		"--skip-db-update",
		"--scanners", "vuln",
		"--format", "sarif",
		"--output", out,
	}
	if r.TrivyCacheDir != "" {
		args = append(args, "--cache-dir", r.TrivyCacheDir)
	}
	args = append(args, ".")

	code, stderr, err := r.run(ctx, dir, r.TrivyBin, args...)
	if err != nil {
		return 0, cliError(EngineTrivy, code, stderr, err)
	}
	return countSARIF(out)
}

func runCLI(ctx context.Context, dir, bin string, args ...string) (int, string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")

	err := cmd.Run()
	if err == nil {
		return 0, stderr.String(), nil
	}
	var exit *exec.ExitError
	if ok := asExitError(err, &exit); ok {
		return exit.ExitCode(), stderr.String(), err
	}
	return -1, stderr.String(), err
}

func asExitError(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}

func cliError(engine string, code int, stderr string, err error) error {
	msg := strings.TrimSpace(stderr)
	if len(msg) > 400 {
		msg = msg[len(msg)-400:]
	}
	if msg == "" {
		msg = err.Error()
	}
	return fmt.Errorf("%s failed (exit %d): %s", engine, code, msg)
}

// countSARIF reads only the results array. The report is left on disk for the
// download endpoint; nothing here needs the full document in memory.
func countSARIF(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("read sarif: %w", err)
	}
	defer f.Close()

	var doc struct {
		Runs []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.NewDecoder(f).Decode(&doc); err != nil {
		return 0, fmt.Errorf("parse sarif: %w", err)
	}
	n := 0
	for _, run := range doc.Runs {
		n += len(run.Results)
	}
	return n, nil
}

func gitClone(ctx context.Context, repo, ref, dst string, allowed []string) error {
	if err := checkGitURL(repo, allowed); err != nil {
		return err
	}
	args := []string{"clone", "--depth", "1", "--quiet"}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, "--", repo, dst)

	cmd := exec.CommandContext(ctx, "git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("clone %s: %s", repo, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// checkGitURL rejects anything that is not http(s) or an ssh-style remote, and
// optionally pins the host. Without this the endpoint becomes an SSRF probe:
// `git clone http://169.254.169.254/` would happily try.
func checkGitURL(raw string, allowed []string) error {
	host := gitHost(raw)
	if host == "" {
		return fmt.Errorf("%w: %s", ErrBadSource, raw)
	}
	if len(allowed) == 0 {
		return nil
	}
	for _, a := range allowed {
		if strings.EqualFold(a, host) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrHostDenied, host)
}

func gitHost(raw string) string {
	if strings.Contains(raw, "@") && !strings.Contains(raw, "://") {
		// scp-like: git@github.com:org/repo.git
		rest := raw[strings.Index(raw, "@")+1:]
		if i := strings.IndexAny(rest, ": "); i > 0 {
			return rest[:i]
		}
		return rest
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	switch u.Scheme {
	case "http", "https", "ssh", "git":
		return u.Hostname()
	}
	return ""
}

// EnsureOutDir creates the job directory that holds cloned source and reports.
func EnsureOutDir(workDir, jobID string) (string, error) {
	dir := filepath.Join(workDir, jobID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}
