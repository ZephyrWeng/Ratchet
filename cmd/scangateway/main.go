package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ratchet/internal/gateway"
)

var version = "0.1.0"

func main() {
	addr := flag.String("addr", env("SCAN_ADDR", "127.0.0.1:18088"), "listen address")
	token := flag.String("token", os.Getenv("SCAN_TOKEN"), "bearer token; empty disables auth (local use only)")
	work := flag.String("work", env("SCAN_WORK", "/var/lib/scangateway"), "workspace for clones and reports")
	workers := flag.Int("workers", envInt("SCAN_WORKERS", 1), "concurrent scans")
	roots := flag.String("allow-roots", os.Getenv("SCAN_ALLOW_ROOTS"), "comma-separated directories a path source may point at")
	hosts := flag.String("git-allow-hosts", os.Getenv("SCAN_GIT_ALLOW_HOSTS"), "comma-separated git hosts; empty allows any")
	semgrepBin := flag.String("semgrep", env("SCAN_SEMGREP", "/usr/local/bin/semgrep"), "semgrep binary")
	trivyBin := flag.String("trivy", env("SCAN_TRIVY", "/usr/local/bin/trivy"), "trivy binary")
	trivyCache := flag.String("trivy-cache", env("TRIVY_CACHE_DIR", "/var/lib/trivy"), "trivy cache dir holding the vulnerability DB")
	semgrepCfg := flag.String("semgrep-configs", env("SCAN_SEMGREP_CONFIGS", "p/java"), "comma-separated semgrep configs")
	timeout := flag.Duration("timeout", 15*time.Minute, "hard limit for one scan")
	flag.Parse()

	if *token == "" {
		log.Print("warning: no token configured, the API is open")
	}
	if err := os.MkdirAll(*work, 0o755); err != nil {
		log.Fatalf("create work dir: %v", err)
	}

	runner := &gateway.CLIRunner{
		SemgrepBin:     *semgrepBin,
		TrivyBin:       *trivyBin,
		TrivyCacheDir:  *trivyCache,
		SemgrepConfigs: splitList(*semgrepCfg),
	}

	mgr := gateway.NewManager(gateway.Config{
		WorkDir:        *work,
		Workers:        *workers,
		MaxQueued:      envInt("SCAN_MAX_QUEUE", 32),
		AllowRoots:     splitList(*roots),
		GitAllowHosts:  splitList(*hosts),
		DefaultTimeout: *timeout,
	}, runner)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	mgr.Start(ctx)

	srv := &gateway.Server{
		Manager:        mgr,
		Token:          *token,
		Version:        version,
		EngineVersions: gateway.ProbeVersions(map[string]string{"semgrep": *semgrepBin, "trivy": *trivyBin}),
	}
	log.Printf("scangateway %s listening on %s (workers=%d, work=%s)", version, *addr, *workers, *work)
	if err := srv.ListenAndServe(*addr); err != nil {
		log.Fatalf("serve: %v", err)
	}
	log.Print("stopped")
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
