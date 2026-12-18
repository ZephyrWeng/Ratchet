package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ratchet/internal/task"
	"ratchet/internal/webui"
)

// cmdUI serves the read-only audit view over the task store. It opens the same
// data directory the service writes and never modifies it.
func cmdUI(args []string) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	dataDir := fs.String("data", "", "data directory (default ~/.ratchet)")
	addr := fs.String("addr", "127.0.0.1:18091", "listen address for the read-only audit UI")
	pwEnv := fs.String("password-env", "RATCHET_UI_PASSWORD",
		"environment variable holding the basic-auth password; empty or unset serves without auth")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	dir := *dataDir
	if dir == "" {
		dir = defaultDataDir()
	}
	store, err := task.NewFileStore(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	password := ""
	if *pwEnv != "" {
		password = os.Getenv(*pwEnv)
	}
	if password == "" {
		fmt.Fprintln(os.Stderr, "warning: no UI password configured; the audit page shows diffs and is served WITHOUT authentication")
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           webui.Handler(store, webui.Options{Password: password}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	fmt.Fprintf(os.Stderr, "ratchet ui listening on %s (data %s)\n", *addr, dir)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
