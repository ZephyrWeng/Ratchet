package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Status is the lifecycle of one scan. The set is deliberately small: a caller
// only needs to know whether to keep polling, and if not, why it stopped.
type Status string

const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
	StatusCanceled  Status = "canceled"
)

// Engines are addressed by name so a caller can pick a subset. The CLI names are
// the only ones the runner knows; anything else is rejected at submit time
// rather than failing later inside a worker.
const (
	EngineSemgrep = "semgrep"
	EngineTrivy   = "trivy"
)

var knownEngines = []string{EngineSemgrep, EngineTrivy}

// Source says what to scan. Two kinds only: a path already on the server, or a
// git URL. Accepting an upload would mean a third storage path and a size limit
// for no real gain — callers can clone locally and push, or use a path.
type Source struct {
	Kind string `json:"kind"`
	URL  string `json:"url,omitempty"`
	Ref  string `json:"ref,omitempty"`
	Path string `json:"path,omitempty"`
}

type Request struct {
	Source     Source   `json:"source"`
	Engines    []string `json:"engines,omitempty"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`

	// Files narrows a SAST scan to the changed set, repository-relative.
	// Empty means the whole tree. SCA ignores it: dependency resolution needs
	// the manifests around the file, so a filtered trivy run proves nothing.
	Files []string `json:"files,omitempty"`
}

// EngineResult is what one engine produced. SARIF is kept on disk and fetched
// through its own endpoint: a report is often megabytes, and inlining it would
// make every poll expensive.
type EngineResult struct {
	Engine     string `json:"engine"`
	ExitCode   int    `json:"exit_code"`
	Findings   int    `json:"findings"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
	// Note explains a deliberate deviation, e.g. an engine that cannot honour
	// the file filter. Silence there would look like the filter was applied.
	Note string `json:"note,omitempty"`
}

type Job struct {
	ID         string         `json:"id"`
	Status     Status         `json:"status"`
	CreatedAt  time.Time      `json:"created_at"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	Request    Request        `json:"request"`
	Results    []EngineResult `json:"results,omitempty"`
	Error      string         `json:"error,omitempty"`
}

// RunResult is one engine's outcome. Note carries the reason an engine could
// not honour the request, which is more useful than a silent partial result.
type RunResult struct {
	Findings int
	Note     string
}

// Runner executes one engine over a directory and writes SARIF to out. files is
// the caller's change set, repository-relative and possibly empty.
type Runner interface {
	Run(ctx context.Context, dir, engine, out string, files []string) (RunResult, error)
}

type Config struct {
	WorkDir        string
	Workers        int
	MaxQueued      int
	AllowRoots     []string
	GitAllowHosts  []string
	DefaultTimeout time.Duration
}

type Manager struct {
	cfg    Config
	runner Runner

	mu   sync.RWMutex
	jobs map[string]*Job

	queue  chan string
	cancel map[string]context.CancelFunc
}

func NewManager(cfg Config, runner Runner) *Manager {
	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}
	if cfg.MaxQueued <= 0 {
		cfg.MaxQueued = 32
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = 15 * time.Minute
	}
	for i := range cfg.AllowRoots {
		if abs, err := filepath.Abs(cfg.AllowRoots[i]); err == nil {
			cfg.AllowRoots[i] = abs
		}
	}
	return &Manager{
		cfg:    cfg,
		runner: runner,
		jobs:   map[string]*Job{},
		queue:  make(chan string, cfg.MaxQueued),
		cancel: map[string]context.CancelFunc{},
	}
}

// Start launches the workers. The scan box has one core's worth of memory, so a
// second concurrent semgrep run is more likely to swap than to help.
func (m *Manager) Start(ctx context.Context) {
	for i := 0; i < m.cfg.Workers; i++ {
		go m.work(ctx)
	}
}

func (m *Manager) Submit(req Request) (*Job, error) {
	norm, err := m.validate(req)
	if err != nil {
		return nil, err
	}

	job := &Job{
		ID:        newID(),
		Status:    StatusQueued,
		CreatedAt: time.Now().UTC(),
		Request:   norm,
	}

	m.mu.Lock()
	m.jobs[job.ID] = job
	m.mu.Unlock()

	select {
	case m.queue <- job.ID:
		return job, nil
	default:
		m.mu.Lock()
		delete(m.jobs, job.ID)
		m.mu.Unlock()
		return nil, ErrQueueFull
	}
}

func (m *Manager) Get(id string) (*Job, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, false
	}
	cp := *j
	cp.Results = append([]EngineResult(nil), j.Results...)
	return &cp, true
}

func (m *Manager) List(limit int) []*Job {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		cp := *j
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].CreatedAt.After(out[k].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// SARIFPath returns where one engine's report lives. The caller serves the file;
// the manager never reads report bytes into memory.
func (m *Manager) SARIFPath(id, engine string) (string, bool) {
	j, ok := m.Get(id)
	if !ok {
		return "", false
	}
	for _, r := range j.Results {
		if r.Engine == engine && r.Error == "" {
			p := filepath.Join(m.cfg.WorkDir, id, engine+".sarif")
			if _, err := os.Stat(p); err == nil {
				return p, true
			}
		}
	}
	return "", false
}

func (m *Manager) Cancel(id string) bool {
	m.mu.Lock()
	j, ok := m.jobs[id]
	fn := m.cancel[id]
	m.mu.Unlock()
	if !ok {
		return false
	}
	if j.Status == StatusQueued {
		m.finish(id, StatusCanceled, "canceled before it started")
		return true
	}
	if fn != nil {
		fn()
		return true
	}
	return false
}

func (m *Manager) work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-m.queue:
			m.runOne(ctx, id)
		}
	}
}

func (m *Manager) runOne(parent context.Context, id string) {
	m.mu.Lock()
	j, ok := m.jobs[id]
	if !ok || j.Status != StatusQueued {
		m.mu.Unlock()
		return
	}
	now := time.Now().UTC()
	j.Status = StatusRunning
	j.StartedAt = &now
	timeout := m.cfg.DefaultTimeout
	if j.Request.TimeoutSec > 0 {
		timeout = time.Duration(j.Request.TimeoutSec) * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	m.cancel[id] = cancel
	m.mu.Unlock()

	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.cancel, id)
		m.mu.Unlock()
	}()

	dir := filepath.Join(m.cfg.WorkDir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		m.finish(id, StatusFailed, "create workspace: "+err.Error())
		return
	}

	// scanDir is where the engines will look: the caller's directory for a path
	// source, a fresh clone for a git source. Getting this wrong scans an empty
	// directory and reports a clean result, which is the worst failure mode here.
	scanDir, cleanup, err := m.prepare(ctx, id, filepath.Join(dir, "src"))
	if err != nil {
		m.finish(id, StatusFailed, err.Error())
		return
	}
	if cleanup != nil {
		defer cleanup()
	}

	var results []EngineResult
	for _, engine := range j.Request.Engines {
		select {
		case <-ctx.Done():
			m.finish(id, StatusCanceled, "canceled while running")
			return
		default:
		}
		out := filepath.Join(dir, engine+".sarif")
		start := time.Now()
		rr, err := m.runner.Run(ctx, scanDir, engine, out, j.Request.Files)
		res := EngineResult{
			Engine:     engine,
			Findings:   rr.Findings,
			Note:       rr.Note,
			DurationMS: time.Since(start).Milliseconds(),
		}
		if err != nil {
			res.Error = err.Error()
			res.ExitCode = 1
		}
		results = append(results, res)
	}

	m.mu.Lock()
	m.jobs[id].Results = results
	m.mu.Unlock()

	failed := 0
	for _, r := range results {
		if r.Error != "" {
			failed++
		}
	}
	switch {
	case failed == 0:
		m.finish(id, StatusSucceeded, "")
	case failed == len(results):
		m.finish(id, StatusFailed, "every engine failed")
	default:
		// Partial success is still useful; say so instead of hiding a broken
		// engine behind a green status.
		m.finish(id, StatusSucceeded, fmt.Sprintf("%d of %d engines failed", failed, len(results)))
	}
}

func (m *Manager) prepare(ctx context.Context, id, cloneDir string) (string, func(), error) {
	req := m.mustGet(id).Request

	if req.Source.Kind == "path" {
		// The directory already exists and is inside an allowed root; scanning it
		// in place avoids a copy that would also hide uncommitted work.
		return req.Source.Path, nil, nil
	}

	if err := os.MkdirAll(cloneDir, 0o755); err != nil {
		return "", nil, fmt.Errorf("create workspace: %w", err)
	}
	if err := gitClone(ctx, req.Source.URL, req.Source.Ref, cloneDir, m.cfg.GitAllowHosts); err != nil {
		return "", nil, err
	}
	return cloneDir, func() { _ = os.RemoveAll(cloneDir) }, nil
}

func (m *Manager) mustGet(id string) *Job {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.jobs[id]
}

func (m *Manager) finish(id string, st Status, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return
	}
	now := time.Now().UTC()
	j.Status = st
	j.FinishedAt = &now
	if msg != "" {
		j.Error = msg
	}
}

func (m *Manager) validate(req Request) (Request, error) {
	out := Request{Source: req.Source, TimeoutSec: req.TimeoutSec}

	files, err := normalizeFiles(req.Files)
	if err != nil {
		return Request{}, err
	}
	out.Files = files

	if len(req.Engines) == 0 {
		out.Engines = append([]string(nil), knownEngines...)
	} else {
		seen := map[string]bool{}
		for _, e := range req.Engines {
			e = strings.ToLower(strings.TrimSpace(e))
			if !isKnownEngine(e) {
				return Request{}, fmt.Errorf("%w: %q", ErrUnknownEngine, e)
			}
			if !seen[e] {
				seen[e] = true
				out.Engines = append(out.Engines, e)
			}
		}
	}

	switch out.Source.Kind {
	case "path":
		abs, err := m.resolvePath(out.Source.Path)
		if err != nil {
			return Request{}, err
		}
		if out.Source.Path != "" {
			out.Source.Path = abs
		}
	case "git":
		if out.Source.URL == "" {
			return Request{}, errors.New("source.url is required for kind=git")
		}
		if err := checkGitURL(out.Source.URL, m.cfg.GitAllowHosts); err != nil {
			return Request{}, err
		}
	default:
		return Request{}, fmt.Errorf("%w: %q", ErrBadSource, out.Source.Kind)
	}
	return out, nil
}

// resolvePath keeps a caller from pointing the scanner at /etc or a production
// checkout. Roots are absolute and compared after symlink resolution, so a link
// inside an allowed root cannot be used to escape it.
func (m *Manager) resolvePath(p string) (string, error) {
	if p == "" {
		return "", errors.New("source.path is required for kind=path")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	if len(m.cfg.AllowRoots) == 0 {
		return real, nil
	}
	for _, root := range m.cfg.AllowRoots {
		rel, err := filepath.Rel(root, real)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return real, nil
		}
	}
	return "", fmt.Errorf("%w: %s is outside the allowed roots", ErrPathDenied, p)
}

// maxFiles caps one request. Beyond a few thousand paths the argv itself gets
// unwieldy, and a change set that large is a full scan in disguise.
const maxFiles = 5000

// normalizeFiles keeps a caller from handing the scanner absolute paths or
// traversal sequences, both of which would let a filtered scan read outside the
// repository it was pointed at.
func normalizeFiles(files []string) ([]string, error) {
	if len(files) > maxFiles {
		return nil, fmt.Errorf("%w: %d files exceeds the limit of %d", ErrBadFile, len(files), maxFiles)
	}
	out := make([]string, 0, len(files))
	for _, f := range files {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		// filepath.IsAbs alone is not enough: on Windows "/etc/passwd" is rooted
		// but not absolute, so an absolute-looking path would slip through.
		if strings.HasPrefix(f, "-") || filepath.IsAbs(f) || strings.HasPrefix(f, "/") ||
			strings.HasPrefix(f, `\`) || filepath.VolumeName(f) != "" {
			return nil, fmt.Errorf("%w: %q", ErrBadFile, f)
		}
		clean := filepath.Clean(f)
		if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
			return nil, fmt.Errorf("%w: %q", ErrBadFile, f)
		}
		out = append(out, filepath.ToSlash(clean))
	}
	return out, nil
}

func isKnownEngine(e string) bool {
	for _, k := range knownEngines {
		if e == k {
			return true
		}
	}
	return false
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("job%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

var (
	ErrQueueFull     = errors.New("scan queue is full")
	ErrUnknownEngine = errors.New("unknown engine")
	ErrBadSource     = errors.New("unsupported source kind")
	ErrPathDenied    = errors.New("path is not allowed")
	ErrBadFile       = errors.New("invalid file entry")
	ErrHostDenied    = errors.New("git host is not allowed")
)
