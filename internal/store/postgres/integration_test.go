package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"ratchet/internal/task"
)

// TestIntegrationAgainstRealPostgres is the only test that proves the SQL is
// valid. It is skipped unless a database is provided, because the unit tests
// above can only verify the statements we wrote, not whether PostgreSQL accepts
// them.
//
//	RATCHET_PG_DSN='postgres://user:pass@localhost:5432/ratchet?sslmode=disable' go test ./internal/store/postgres/ -run Integration
func TestIntegrationAgainstRealPostgres(t *testing.T) {
	dsn := os.Getenv("RATCHET_PG_DSN")
	if dsn == "" {
		t.Skip("set RATCHET_PG_DSN to run the PostgreSQL integration test")
	}

	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Close is registered first so it runs last: cleanups are LIFO, and the
	// DELETE below would otherwise execute against a closed pool and be lost.
	t.Cleanup(func() { _ = s.Close() })

	prefix := "it_" + time.Now().UTC().Format("150405.000000")
	ids := []string{prefix + "_a", prefix + "_b"}
	t.Cleanup(func() {
		for _, id := range ids {
			if _, err := s.db.ExecContext(context.Background(), `DELETE FROM tasks WHERE id = $1`, id); err != nil {
				t.Logf("cleanup %s: %v", id, err)
			}
		}
	})

	// Save + Get round trip.
	tk := &task.Task{ID: ids[0], Type: task.TypeScan, State: task.StateQueued, RepoDir: "/repo", CreatedAt: time.Now().UTC()}
	if err := s.Save(tk); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.Get(ids[0])
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Type != task.TypeScan || got.State != task.StateQueued {
		t.Fatalf("round trip: %+v", got)
	}

	// A claimed task must not be handed out twice: that is what SKIP LOCKED buys.
	if err := s.Enqueue(ctx, ids[0]); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	first, err := s.Claim(ctx, "worker-a")
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	second, err := s.Claim(ctx, "worker-b")
	if err == nil && second == first {
		t.Fatalf("the same task was claimed twice: %s", first)
	}

	// Releasing makes it claimable again.
	if err := s.Release(ctx, first); err != nil {
		t.Fatalf("release: %v", err)
	}
	again, err := s.Claim(ctx, "worker-c")
	if err != nil || again != first {
		t.Fatalf("released task not claimable: %q %v", again, err)
	}
	if err := s.Release(ctx, first); err != nil {
		t.Fatalf("release: %v", err)
	}

	// Terminal tasks must never be claimed. Note that this one is *not*
	// enqueued: Enqueue is the explicit "make runnable again" path used by
	// resume, so it resets the finished flag on purpose.
	done := &task.Task{ID: ids[1], Type: task.TypeScan, State: task.StateCompleted, CreatedAt: time.Now().UTC()}
	if err := s.Save(done); err != nil {
		t.Fatalf("save terminal: %v", err)
	}
	if id, err := s.Claim(ctx, "worker-d"); err == nil && id == ids[1] {
		t.Fatal("a finished task was claimed again")
	}
}
