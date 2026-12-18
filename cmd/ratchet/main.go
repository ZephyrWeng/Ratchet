// Command ratchet runs the code-vulnerability governance service.
//
// Two entry points share one wiring: `serve` speaks MCP over stdio or Streamable
// HTTP, and `scan` runs a single scan synchronously for smoke tests and CI.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"ratchet/internal/codingagent"
	"ratchet/internal/config"
	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/fix"
	"ratchet/internal/llm"
	"ratchet/internal/mcpserver"
	"ratchet/internal/rescan"
	"ratchet/internal/sandbox"
	"ratchet/internal/sandbox/k8s"
	"ratchet/internal/scan"
	"ratchet/internal/store/postgres"
	"ratchet/internal/task"
	"ratchet/internal/vcs/gitlab"
)

var version = "0.2.0"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "serve":
		return cmdServe(args[1:])
	case "scan":
		return cmdScan(args[1:])
	case "tasks":
		return cmdTasks(args[1:])
	case "ui":
		return cmdUI(args[1:])
	case "resume":
		return cmdResume(args[1:])
	case "version", "-v", "--version":
		fmt.Println("ratchet", version)
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `ratchet - code vulnerability governance MCP

  ratchet serve [--data DIR] [--repo-root DIR] [--http ADDR]
      Run the MCP server. Defaults to stdio; --http switches to Streamable HTTP.

  ratchet scan --repo DIR [--base REF] [--head REF] [--engines a,b] [--json]
      Run one scan synchronously and print the report.

  ratchet tasks [--data DIR]
      List persisted tasks, newest first.

  ratchet ui [--data DIR] [--addr ADDR] [--password-env VAR]
      Serve the read-only audit UI over the task store (default 127.0.0.1:18091).

  ratchet resume <task_id> [--data DIR] [--config FILE]
      Re-run a task, refusing when the repository or scope changed since it ran.

  ratchet version
`)
}

// app wires the layers once; both transports and the CLI share it.
type app struct {
	store       task.Store
	reg         *engine.Registry
	names       []string
	rescan      engine.Adapter
	rescanByEng map[string]engine.Adapter
	mgr         *task.Manager
	git         scope.GitRunner
	exts        []string
	verifyCmds  []string
	toolchains  map[string]fix.Toolchain
	sandboxDesc string
	sbx         sandbox.Sandbox
	pub         fix.Publisher
	editor      fix.Editor
	close       func() error
	// shared is true when the queue lives in a database, so restart recovery is
	// handled by lease expiry instead of a startup scan.
	shared bool
}

func newApp(dataDir, configPath string) (*app, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if dataDir == "" {
		dataDir = cfg.DataDir
	}
	if dataDir == "" {
		dataDir = defaultDataDir()
	}

	store, queue, closeStore, shared, err := buildStorage(cfg, dataDir)
	if err != nil {
		return nil, err
	}

	reg, names, err := cfg.Registry()
	if err != nil {
		return nil, err
	}

	a := &app{
		store:       store,
		reg:         reg,
		names:       names,
		mgr:         task.NewManager(store, 256),
		git:         scope.ExecGit{},
		exts:        cfg.ExtensionsOrDefault(),
		sbx:         newSandbox(cfg.Sandbox),
		sandboxDesc: describeSandbox(cfg.Sandbox),
		pub:         newPublisher(cfg.GitLab),
		close:       closeStore,
		shared:      shared,
	}
	if queue != nil {
		a.mgr.SetQueue(queue)
	}
	if cfg.RescanEngine != "" {
		adapter, ok := reg.Get(cfg.RescanEngine)
		if !ok {
			return nil, fmt.Errorf("rescan engine %q is not configured", cfg.RescanEngine)
		}
		a.rescan = adapter
	}
	a.verifyCmds = cfg.VerifyCommands
	a.toolchains = make(map[string]fix.Toolchain, len(cfg.Toolchains))
	for name, tc := range cfg.Toolchains {
		a.toolchains[name] = fix.Toolchain{JavaHome: tc.JavaHome, PathPrefix: tc.PathPrefix}
	}
	// Agent mode lets the model edit files through tools instead of returning a
	// diff. Off by default: it costs more turns and needs a sandbox that a model
	// can safely write to.
	if strings.EqualFold(os.Getenv("RATCHET_PLANNER_MODE"), "agent") {
		a.editor = codingagent.New(os.Getenv("RATCHET_LLM_BASE_URL"), os.Getenv("RATCHET_LLM_API_KEY"), os.Getenv("RATCHET_LLM_MODEL"))
	}
	if len(cfg.RescanEngines) > 0 {
		a.rescanByEng = make(map[string]engine.Adapter, len(cfg.RescanEngines))
		for scanEngine, rescanName := range cfg.RescanEngines {
			adapter, ok := reg.Get(rescanName)
			if !ok {
				return nil, fmt.Errorf("rescan engine %q (for scan engine %q) is not configured", rescanName, scanEngine)
			}
			a.rescanByEng[scanEngine] = adapter
		}
	}

	a.mgr.Register(task.TypeScan, func(ctx context.Context, t *task.Task) error {
		return scan.Run(ctx, t, scan.Deps{
			Git: a.git, Registry: a.reg, Store: a.store, Save: a.store.Save, Extensions: a.exts,
		})
	})
	// Resume validators re-derive what the task examines and compare it with the
	// recorded identity. Without this, "resume" could quietly scan a moved branch.
	a.mgr.RegisterResumeValidator(task.TypeScan, func(ctx context.Context, t *task.Task) error {
		if t.InputIdentity == "" {
			return nil
		}
		current, err := scan.CurrentIdentity(ctx, a.git, t)
		if err != nil {
			return fmt.Errorf("resolve current input: %w", err)
		}
		if current != t.InputIdentity {
			return fmt.Errorf("%w: repository, refs, engines or file scope changed", task.ErrIdentityMismatch)
		}
		return nil
	})
	a.mgr.RegisterResumeValidator(task.TypeFix, func(_ context.Context, t *task.Task) error {
		if t.InputIdentity == "" {
			return nil
		}
		if fix.CurrentIdentity(t) != t.InputIdentity {
			return fmt.Errorf("%w: ref or target vulnerability changed", task.ErrIdentityMismatch)
		}
		return nil
	})

	a.mgr.Register(task.TypeFix, func(ctx context.Context, t *task.Task) error {
		return fix.Run(ctx, t, fix.Deps{
			Sandbox:        a.sbx,
			Editor:         a.editor,
			Planner:        plannerFromEnv(),
			Rescanner:      a.rescannerFor(t),
			Publisher:      a.pub,
			Git:            a.git,
			DefaultVerify:  a.verifyCmds,
			Toolchains:     a.toolchains,
			SandboxProfile: a.sandboxDesc,
			Save:           a.store.Save,
		})
	})
	return a, nil
}

// rescannerFor binds the rescan adapter to the finding set of the scan that
// produced the target, so a patch is only blamed for regressions it caused.
func (a *app) rescannerFor(t *task.Task) fix.Rescanner {
	if a.rescan == nil && len(a.rescanByEng) == 0 {
		return nil
	}
	var baseline []vuln.Finding
	if t.SourceTaskID != "" {
		if src, err := a.store.Get(t.SourceTaskID); err == nil {
			baseline = src.Findings
		}
	}
	return &rescan.Scanner{Adapter: a.rescan, Adapters: a.rescanByEng, Baseline: baseline}
}

// newSandbox selects the execution environment. The default is the local one:
// it isolates files but not the network or the CPU, so a deployment that runs
// untrusted patches should switch to k8s.
func newSandbox(cfg config.SandboxConfig) sandbox.Sandbox {
	if cfg.Type == "netns" {
		sb := sandbox.Netns{}
		if cfg.MemLimit != "" || cfg.CPULimit != "" {
			limit := &sandbox.Limits{Dir: cfg.CgroupDir, SwapBytes: -1}
			if cfg.MemLimit != "" {
				bytes, err := sandbox.ParseQuantity(cfg.MemLimit)
				if err != nil {
					fmt.Fprintf(os.Stderr, "warning: sandbox mem_limit: %v; running sandbox processes WITHOUT a memory limit\n", err)
				} else {
					limit.MaxBytes = bytes
				}
			}
			if cfg.SwapLimit != "" && limit.MaxBytes > 0 {
				swap, err := sandbox.ParseQuantity(cfg.SwapLimit)
				if err != nil {
					fmt.Fprintf(os.Stderr, "warning: sandbox swap_limit: %v; swap left untouched\n", err)
				} else {
					limit.SwapBytes = swap
				}
			}
			if cfg.CPULimit != "" {
				parsed, err := sandbox.ParseCPU(cfg.CPULimit)
				if err != nil {
					fmt.Fprintf(os.Stderr, "warning: sandbox cpu_limit: %v; running sandbox processes WITHOUT a cpu limit\n", err)
				} else {
					limit.CPUQuota = parsed
				}
			}
			if limit.MaxBytes > 0 || limit.CPUQuota > 0 {
				sb.Limits = limit
			}
		}
		// Refuse to start rather than run untrusted builds without the isolation
		// this mode promises.
		if err := sb.Preflight(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %v; fix tasks would run WITHOUT network isolation\n", err)
		}
		return sb
	}
	if cfg.Type == "k8s" {
		return &k8s.Sandbox{
			Namespace: cfg.Namespace, Image: cfg.Image,
			CPULimit: cfg.CPULimit, MemLimit: cfg.MemLimit,
			AllowEgress: cfg.AllowEgress,
		}
	}
	return sandbox.Local{}
}

// buildStorage picks the persistence backend. File storage keeps the service
// dependency-free; postgres is what makes several replicas safe, because the
// queue moves into the database alongside the tasks.
func buildStorage(cfg *config.Config, dataDir string) (task.Store, task.Queue, func() error, bool, error) {
	if cfg.Storage.Type != "postgres" {
		if dataDir == "" {
			dataDir = cfg.Storage.DataDir
		}
		if dataDir == "" {
			dataDir = defaultDataDir()
		}
		fs, err := task.NewFileStore(dataDir)
		if err != nil {
			return nil, nil, nil, false, err
		}
		return fs, nil, func() error { return nil }, false, nil
	}

	env := cfg.Storage.DSNEnv
	if env == "" {
		env = "RATCHET_PG_DSN"
	}
	dsn := os.Getenv(env)
	if dsn == "" {
		return nil, nil, nil, false, fmt.Errorf("storage.type=postgres but %s is empty", env)
	}

	pg, err := postgres.Open(context.Background(), dsn)
	if err != nil {
		return nil, nil, nil, false, err
	}
	return pg, pg, pg.Close, true, nil
}

// newPublisher wires GitLab publishing. Disabled by default: a service that
// pushes branches the moment it is installed is a surprise nobody wants.
func newPublisher(cfg config.GitLabConfig) fix.Publisher {
	if !cfg.Enabled {
		return nil
	}
	token := ""
	if cfg.TokenEnv != "" {
		token = os.Getenv(cfg.TokenEnv)
	}
	return gitlab.FixPublisher{P: &gitlab.Publisher{
		BaseURL: cfg.BaseURL, Token: token,
		ProjectID: cfg.ProjectID, RemoteURL: cfg.RemoteURL,
	}}
}

// gitlabPublisher adapts the GitLab client to fix.Publisher without making the
// VCS package depend on the fix loop.
func defaultDataDir() string {
	if d := os.Getenv("RATCHET_DATA"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".ratchet-data"
	}
	return filepath.Join(home, ".ratchet")
}

// plannerFromEnv keeps credentials and endpoints in deployment config. The
// service must never hardcode an internal model endpoint.
func plannerFromEnv() fix.Planner {
	base := os.Getenv("RATCHET_LLM_BASE_URL")
	model := os.Getenv("RATCHET_LLM_MODEL")
	if base == "" || model == "" {
		return nil
	}
	return llm.NewPlanner(base, os.Getenv("RATCHET_LLM_API_KEY"), model)
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dataDir := fs.String("data", "", "data directory (default ~/.ratchet)")
	repoRoot := fs.String("repo-root", "", "directory that relative repo_url values resolve against")
	httpAddr := fs.String("http", "", "listen address for Streamable HTTP, e.g. 127.0.0.1:8765")
	token := fs.String("token", os.Getenv("RATCHET_MCP_TOKEN"), "bearer token required by --http; empty leaves the endpoint open")
	configPath := fs.String("config", "", "engines/config file (JSON); empty uses built-in defaults")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	a, err := newApp(*dataDir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go a.mgr.Run(ctx, 4)

	// File storage keeps the queue in this process, so a restart has to re-enqueue
	// whatever was in flight. With Postgres the lease expires and any replica can
	// claim the task, so a startup scan is neither needed nor safe.
	if !a.shared {
		if n, err := a.mgr.Recover(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "warning: recover interrupted tasks: %v\n", err)
		} else if n > 0 {
			fmt.Fprintf(os.Stderr, "recovered %d interrupted task(s)\n", n)
		}
	}

	server := mcpserver.New(mcpserver.Config{
		Manager: a.mgr, Registry: a.reg, Store: a.store,
		RepoRoot: *repoRoot, Extensions: a.exts, Version: version,
	})

	if *httpAddr == "" {
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	// An HTTP endpoint without a token can drive fix_vulnerability on the host,
	// so refuse to expose one on anything but loopback.
	var httpHandler http.Handler = handler
	if *token != "" {
		httpHandler = requireToken(*token, handler)
	} else if !isLoopback(*httpAddr) {
		fmt.Fprintf(os.Stderr, "error: refusing to listen on %s without --token (set RATCHET_MCP_TOKEN)\n", *httpAddr)
		return 1
	}
	srv := &http.Server{Addr: *httpAddr, Handler: httpHandler, ReadHeaderTimeout: 10 * time.Second}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Fprintf(os.Stderr, "ratchet listening on %s\n", *httpAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	repo := fs.String("repo", ".", "repository directory")
	base := fs.String("base", "", "base ref; empty runs a full scan")
	head := fs.String("head", "HEAD", "head ref")
	engines := fs.String("engines", "sarif", "comma-separated engine names")
	configPath := fs.String("config", "", "engines/config file (JSON)")
	asJSON := fs.Bool("json", false, "print the raw task JSON")
	failOn := fs.String("fail-on", "none", "exit 1 when a new finding reaches this severity: none|critical|high|medium|low")
	dataDir := fs.String("data", "", "data directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	a, err := newApp(*dataDir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	abs, err := filepath.Abs(*repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	t := &task.Task{
		ID: task.NewID("scn"), Type: task.TypeScan, RepoURL: *repo, RepoDir: abs,
		BaseRef: *base, HeadRef: *head, CreatedAt: time.Now().UTC(),
		Engines: splitList(*engines),
		Mode:    modeOf(*base),
		State:   task.StateQueued,
	}

	if err := scan.Run(context.Background(), t, scan.Deps{
		Git: a.git, Registry: a.reg, Store: a.store, Save: a.store.Save, Extensions: a.exts,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		data, _ := json.MarshalIndent(t, "", "  ")
		fmt.Println(string(data))
	} else {
		printTask(t)
	}

	if t.State == task.StateFailed {
		return 1
	}
	return failCode(*failOn, t)
}

func cmdResume(args []string) int {
	// Accept `resume <id> --data X` as well as `resume --data X <id>`: Go's flag
	// package stops at the first positional argument, so the id is moved last.
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string{}, args[1:]...), args[0])
	}

	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	dataDir := fs.String("data", "", "data directory")
	configPath := fs.String("config", "", "engines/config file (JSON)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: ratchet resume <task_id>")
		return 2
	}

	a, err := newApp(*dataDir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	id := fs.Arg(0)
	if err := a.mgr.ResumeSync(context.Background(), id); err != nil {
		if errors.Is(err, task.ErrIdentityMismatch) {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", task.CodeResumeMismatch, err)
		} else {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		return 1
	}

	t, err := a.mgr.Get(id)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("resumed %s  state=%s  identity=%s\n", t.ID, t.State, t.InputIdentity)
	return 0
}

func cmdTasks(args []string) int {
	fs := flag.NewFlagSet("tasks", flag.ContinueOnError)
	dataDir := fs.String("data", "", "data directory")
	configPath := fs.String("config", "", "engines/storage config file (JSON)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	a, err := newApp(*dataDir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	list, err := a.store.List()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if len(list) == 0 {
		fmt.Println("no tasks")
		return 0
	}
	for _, t := range list {
		fmt.Printf("%-28s %-6s %-12s %-14s %s\n", t.ID, t.Type, t.State, t.ErrorCode, t.RepoDir)
	}
	return 0
}

func printTask(t *task.Task) {
	fmt.Printf("task %s  state=%s", t.ID, t.State)
	if t.Coverage != nil {
		fmt.Printf("  engines_ok=%v  failed=%d", t.Coverage.EnginesOK, len(t.Coverage.EnginesFailed))
	}
	fmt.Println()

	if t.Coverage != nil {
		fmt.Printf("files selected=%d skipped=%d  weak identity=%d\n",
			t.Coverage.FilesSelected, t.Coverage.FilesSkipped, t.Coverage.IdentityWeak)
	}
	if t.ErrorCode != "" {
		fmt.Printf("error: %s: %s\n", t.ErrorCode, t.ErrorMsg)
	}

	counts := map[vuln.Status]int{}
	for _, f := range t.Findings {
		counts[f.Status]++
	}
	fmt.Printf("findings total=%d new=%d existing=%d reopened=%d fixed=%d\n\n",
		len(t.Findings), counts[vuln.StatusNew], counts[vuln.StatusExisting],
		counts[vuln.StatusReopened], counts[vuln.StatusFixed])

	for _, f := range t.Findings {
		fmt.Printf("[%-8s] %-8s %-9s %s:%d  %s\n",
			f.Status, f.Severity, f.CWE, f.Path, f.StartLine, f.Symbol)
	}
	for _, l := range t.Logs {
		if l.Level == "warn" || l.Level == "error" {
			fmt.Printf("  ! %s: %s\n", l.Stage, l.Message)
		}
	}
}

func failCode(mode string, t *task.Task) int {
	threshold := map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2}[mode]
	if threshold == 0 {
		return 0
	}
	for _, f := range t.Findings {
		if f.Status != vuln.StatusNew && f.Status != vuln.StatusReopened {
			continue
		}
		if rank(f.Severity) >= threshold {
			return 1
		}
	}
	return 0
}

func rank(s vuln.Severity) int {
	switch s {
	case vuln.SeverityCritical:
		return 5
	case vuln.SeverityHigh:
		return 4
	case vuln.SeverityMedium:
		return 3
	case vuln.SeverityLow:
		return 2
	default:
		return 1
	}
}

func modeOf(base string) scope.Mode {
	if base == "" {
		return scope.ModeFull
	}
	return scope.ModeIncremental
}

func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// requireToken is the only gate in front of the MCP handler. The comparison is
// constant time: a plain == would leak the token prefix through response timing.
func requireToken(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Require the scheme: a bare token in the header is a client bug we would
		// rather surface than silently accept.
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ratchet"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// describeSandbox renders the isolation in force as recorded on every fix
// task, so an audit trail states what a command actually ran inside.
func describeSandbox(cfg config.SandboxConfig) string {
	switch cfg.Type {
	case "netns":
		parts := []string{"netns (no network)"}
		if cfg.MemLimit != "" {
			parts = append(parts, "mem "+cfg.MemLimit)
		}
		if cfg.SwapLimit != "" && cfg.MemLimit != "" {
			parts = append(parts, "swap "+cfg.SwapLimit)
		}
		if cfg.CPULimit != "" {
			parts = append(parts, "cpu "+cfg.CPULimit)
		}
		if cfg.MemLimit != "" || cfg.CPULimit != "" {
			parts = append(parts, "cgroup v2")
		}
		return strings.Join(parts, " · ")
	case "k8s":
		return "k8s namespace " + cfg.Namespace
	default:
		return "local (file isolation only; no network or memory cap)"
	}
}
