// Package postgres stores tasks and theirs baselines in PostgreSQL, and doubles
// as the shared queue via SELECT ... FOR UPDATE SKIP LOCKED.
//
// The queue is the reason this package exists: an in-memory channel works for
// one process, but "restart recovery" then only covers that process. With the
// queue in the database, any replica can pick up work left behind by another,
// and lease expiry replaces the startup scan.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"ratchet/internal/core/vuln"
	"ratchet/internal/task"
)

// Statements are constants so tests can assert the exact text that ships.
const (
	schemaTasks = `
CREATE TABLE IF NOT EXISTS tasks (
    id          text PRIMARY KEY,
    type        text NOT NULL,
    state       text NOT NULL,
    finished    boolean NOT NULL DEFAULT false,
    repo_dir    text NOT NULL DEFAULT '',
    identity    text NOT NULL DEFAULT '',
    payload     jsonb NOT NULL,
    claimed_by  text,
    claimed_at  timestamptz,
    lease_until timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
)`

	schemaTasksQueueIndex = `
CREATE INDEX IF NOT EXISTS tasks_queue_idx
    ON tasks (finished, lease_until, created_at)`

	schemaBaselines = `
CREATE TABLE IF NOT EXISTS baselines (
    repo_key   text PRIMARY KEY,
    payload    jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
)`

	upsertTask = `
INSERT INTO tasks (id, type, state, finished, repo_dir, identity, payload, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (id) DO UPDATE SET
    state      = EXCLUDED.state,
    finished   = EXCLUDED.finished,
    repo_dir   = EXCLUDED.repo_dir,
    identity   = EXCLUDED.identity,
    payload    = EXCLUDED.payload,
    updated_at = now()`

	selectTask = `SELECT payload FROM tasks WHERE id = $1`

	selectTasks = `SELECT payload FROM tasks ORDER BY created_at DESC LIMIT 500`

	enqueueTask = `
UPDATE tasks
SET state = 'queued', finished = false, claimed_by = NULL, claimed_at = NULL,
    lease_until = NULL, updated_at = now()
WHERE id = $1`

	// Claim leases one runnable task atomically. SKIP LOCKED is what makes
	// several replicas safe: two workers never receive the same row.
	claimTask = `
UPDATE tasks
SET claimed_by = $1, claimed_at = now(), lease_until = $2, updated_at = now()
WHERE id = (
    SELECT id FROM tasks
    WHERE finished = false
      AND (lease_until IS NULL OR lease_until < now())
    ORDER BY created_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
RETURNING id`

	heartbeatTask = `UPDATE tasks SET lease_until = $2 WHERE id = $1 AND claimed_by = $3`

	releaseTask = `UPDATE tasks SET claimed_by = NULL, claimed_at = NULL, lease_until = NULL WHERE id = $1`

	upsertBaseline = `
INSERT INTO baselines (repo_key, payload, updated_at) VALUES ($1, $2, now())
ON CONFLICT (repo_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = now()`

	selectBaseline = `SELECT payload FROM baselines WHERE repo_key = $1`
)

type Store struct {
	db    *sql.DB
	lease time.Duration
}

// Open connects, verifies the connection and applies the schema. Failing here
// beats failing on the first request.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	db.SetMaxOpenConns(20)
	db.SetConnMaxLifetime(30 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	s := &Store{db: db, lease: 5 * time.Minute}
	if err := s.Migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// NewWithDB is the seam tests use; it skips the connection check.
func NewWithDB(db *sql.DB, lease time.Duration) *Store {
	if lease <= 0 {
		lease = 5 * time.Minute
	}
	return &Store{db: db, lease: lease}
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Migrate(ctx context.Context) error {
	for _, stmt := range []string{schemaTasks, schemaTasksQueueIndex, schemaBaselines} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

func (s *Store) Save(t *task.Task) error {
	payload, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("encode task: %w", err)
	}
	created := t.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	_, err = s.db.ExecContext(context.Background(), upsertTask,
		t.ID, string(t.Type), string(t.State), t.State.Terminal(),
		t.RepoDir, t.InputIdentity, payload, created)
	if err != nil {
		return fmt.Errorf("save task %s: %w", t.ID, err)
	}
	return nil
}

func (s *Store) Get(id string) (*task.Task, error) {
	var payload []byte
	err := s.db.QueryRowContext(context.Background(), selectTask, id).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, task.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get task %s: %w", id, err)
	}
	return decodeTask(payload)
}

func (s *Store) List() ([]*task.Task, error) {
	rows, err := s.db.QueryContext(context.Background(), selectTasks)
	if err != nil {
		return nil, fmt.Errorf("list tasks: %w", err)
	}
	defer rows.Close()

	var out []*task.Task
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		t, err := decodeTask(payload)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) SaveBaseline(repoKey string, findings []vuln.Finding) error {
	payload, err := json.Marshal(findings)
	if err != nil {
		return fmt.Errorf("encode baseline: %w", err)
	}
	if _, err := s.db.ExecContext(context.Background(), upsertBaseline, repoKey, payload); err != nil {
		return fmt.Errorf("save baseline %s: %w", repoKey, err)
	}
	return nil
}

func (s *Store) LoadBaseline(repoKey string) ([]vuln.Finding, error) {
	var payload []byte
	err := s.db.QueryRowContext(context.Background(), selectBaseline, repoKey).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load baseline %s: %w", repoKey, err)
	}
	var findings []vuln.Finding
	if err := json.Unmarshal(payload, &findings); err != nil {
		return nil, fmt.Errorf("decode baseline: %w", err)
	}
	return findings, nil
}

func decodeTask(payload []byte) (*task.Task, error) {
	var t task.Task
	if err := json.Unmarshal(payload, &t); err != nil {
		return nil, fmt.Errorf("decode task: %w", err)
	}
	return &t, nil
}

// --- Queue -------------------------------------------------------------------

func (s *Store) Enqueue(ctx context.Context, id string) error {
	if _, err := s.db.ExecContext(ctx, enqueueTask, id); err != nil {
		return fmt.Errorf("enqueue %s: %w", id, err)
	}
	return nil
}

func (s *Store) Claim(ctx context.Context, worker string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, claimTask, worker, time.Now().UTC().Add(s.lease)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", task.ErrNoTask
	}
	if err != nil {
		return "", fmt.Errorf("claim: %w", err)
	}
	return id, nil
}

func (s *Store) Heartbeat(ctx context.Context, id, worker string) error {
	_, err := s.db.ExecContext(ctx, heartbeatTask, id, time.Now().UTC().Add(s.lease), worker)
	return err
}

func (s *Store) Release(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, releaseTask, id)
	return err
}
