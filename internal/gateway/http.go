package gateway

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Server exposes the manager over HTTP. It holds no state of its own, so a test
// can build one around a fake runner without touching the filesystem.
type Server struct {
	Manager *Manager
	Token   string
	Version string

	// EngineVersions is filled once at startup. Callers use it to decide whether
	// a stored baseline is still comparable after a rules upgrade.
	EngineVersions map[string]string
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.health)
	mux.Handle("GET /v1/engines", s.auth(http.HandlerFunc(s.engines)))
	mux.Handle("POST /v1/scans", s.auth(http.HandlerFunc(s.createScan)))
	mux.Handle("GET /v1/scans", s.auth(http.HandlerFunc(s.listScans)))
	mux.Handle("GET /v1/scans/{id}", s.auth(http.HandlerFunc(s.getScan)))
	mux.Handle("DELETE /v1/scans/{id}", s.auth(http.HandlerFunc(s.cancelScan)))
	mux.Handle("GET /v1/scans/{id}/sarif/{engine}", s.auth(http.HandlerFunc(s.sarif)))

	return logRequests(mux)
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Token == "" {
			next.ServeHTTP(w, r)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		// Constant time: a token compared with == leaks its prefix through timing.
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid bearer token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.Version,
		"engines": s.EngineVersions,
		"time":    time.Now().UTC(),
	})
}

func (s *Server) engines(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"engines": knownEngines})
}

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	var req Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}

	job, err := s.Manager.Submit(req)
	switch {
	case errors.Is(err, ErrQueueFull):
		// 429 with Retry-After tells a client to back off instead of retrying
		// immediately and making the backlog worse.
		w.Header().Set("Retry-After", "30")
		writeError(w, http.StatusTooManyRequests, "QUEUE_FULL", err.Error())
		return
	case errors.Is(err, ErrUnknownEngine), errors.Is(err, ErrBadSource),
		errors.Is(err, ErrPathDenied), errors.Is(err, ErrHostDenied):
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}

	w.Header().Set("Location", "/v1/scans/"+job.ID)
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.Manager.List(limit)})
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	job, ok := s.Manager.Get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "no such scan")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request) {
	if !s.Manager.Cancel(r.PathValue("id")) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "no such scan, or it already finished")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sarif(w http.ResponseWriter, r *http.Request) {
	path, ok := s.Manager.SARIFPath(r.PathValue("id"), r.PathValue("engine"))
	if !ok {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "no report for that engine")
		return
	}
	w.Header().Set("Content-Type", "application/sarif+json")
	http.ServeFile(w, r, path)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		// One line per request is enough to answer "who scanned what" later.
		log.Printf("%s %s %s %s", r.RemoteAddr, r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}

// ListenAndServe keeps the server construction in one place so the CLI stays a
// flag parser.
func (s *Server) ListenAndServe(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// Scans are long but the response itself is small; a 60s write timeout
		// only protects against a stalled client, not against scan duration.
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
