package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"ratchet/internal/core/vuln"
	"ratchet/internal/task"
)

func newMock(t *testing.T) (*Store, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewWithDB(db, time.Minute), mock
}

func taskPayload(t *testing.T, tk *task.Task) []byte {
	t.Helper()
	data, err := json.Marshal(tk)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSaveUpsertsAndMarksTerminal(t *testing.T) {
	s, mock := newMock(t)
	tk := &task.Task{ID: "t1", Type: task.TypeScan, State: task.StateCompleted, RepoDir: "/repo"}

	mock.ExpectExec(regexp.QuoteMeta(upsertTask)).
		WithArgs("t1", "scan", "completed", true, "/repo", "", sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	if err := s.Save(tk); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestGetReturnsErrNotFound(t *testing.T) {
	s, mock := newMock(t)
	mock.ExpectQuery(regexp.QuoteMeta(selectTask)).
		WithArgs("missing").
		WillReturnError(sql.ErrNoRows)

	if _, err := s.Get("missing"); !errors.Is(err, task.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestGetDecodesStoredTask(t *testing.T) {
	s, mock := newMock(t)
	tk := &task.Task{ID: "t1", Type: task.TypeScan, State: task.StatePartial, InputIdentity: "abc"}

	mock.ExpectQuery(regexp.QuoteMeta(selectTask)).
		WithArgs("t1").
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).AddRow(taskPayload(t, tk)))

	got, err := s.Get("t1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != task.StatePartial || got.InputIdentity != "abc" {
		t.Fatalf("round trip lost data: %+v", got)
	}
}

func TestListDecodesEveryRow(t *testing.T) {
	s, mock := newMock(t)
	a := &task.Task{ID: "a", Type: task.TypeScan, State: task.StateCompleted}
	b := &task.Task{ID: "b", Type: task.TypeFix, State: task.StateFailed}

	mock.ExpectQuery(regexp.QuoteMeta(selectTasks)).
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).
			AddRow(taskPayload(t, a)).
			AddRow(taskPayload(t, b)))

	got, err := s.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "b" {
		t.Fatalf("unexpected list: %+v", got)
	}
}

func TestClaimReturnsNoTaskWhenEmpty(t *testing.T) {
	s, mock := newMock(t)
	mock.ExpectQuery(regexp.QuoteMeta(claimTask)).
		WithArgs("w1", sqlmock.AnyArg()).
		WillReturnError(sql.ErrNoRows)

	if _, err := s.Claim(context.Background(), "w1"); !errors.Is(err, task.ErrNoTask) {
		t.Fatalf("expected ErrNoTask, got %v", err)
	}
}

func TestClaimLeasesATask(t *testing.T) {
	s, mock := newMock(t)
	mock.ExpectQuery(regexp.QuoteMeta(claimTask)).
		WithArgs("w1", sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow("t1"))

	id, err := s.Claim(context.Background(), "w1")
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if id != "t1" {
		t.Errorf("id = %q", id)
	}
}

// The claim statement is the whole multi-replica story; assert the two clauses
// that make it safe rather than trusting the SQL by eye.
func TestClaimStatementUsesSkipLockedAndLease(t *testing.T) {
	for _, want := range []string{"FOR UPDATE SKIP LOCKED", "lease_until < now()", "finished = false"} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(claimTask) {
			t.Errorf("claim statement lost %q", want)
		}
	}
}

func TestEnqueueReleaseAndHeartbeat(t *testing.T) {
	s, mock := newMock(t)

	mock.ExpectExec(regexp.QuoteMeta(enqueueTask)).WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta(heartbeatTask)).WithArgs("t1", sqlmock.AnyArg(), "w1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta(releaseTask)).WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))

	ctx := context.Background()
	if err := s.Enqueue(ctx, "t1"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if err := s.Heartbeat(ctx, "t1", "w1"); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if err := s.Release(ctx, "t1"); err != nil {
		t.Fatalf("release: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	s, mock := newMock(t)
	findings := []vuln.Finding{{VulnID: "v1", Status: vuln.StatusNew}}

	mock.ExpectExec(regexp.QuoteMeta(upsertBaseline)).
		WithArgs("repo", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	if err := s.SaveBaseline("repo", findings); err != nil {
		t.Fatalf("save baseline: %v", err)
	}

	body, _ := json.Marshal(findings)
	mock.ExpectQuery(regexp.QuoteMeta(selectBaseline)).
		WithArgs("repo").
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).AddRow(body))

	got, err := s.LoadBaseline("repo")
	if err != nil {
		t.Fatalf("load baseline: %v", err)
	}
	if len(got) != 1 || got[0].VulnID != "v1" {
		t.Fatalf("unexpected baseline: %+v", got)
	}
}

func TestMissingBaselineIsEmpty(t *testing.T) {
	s, mock := newMock(t)
	mock.ExpectQuery(regexp.QuoteMeta(selectBaseline)).
		WithArgs("repo").
		WillReturnError(sql.ErrNoRows)

	got, err := s.LoadBaseline("repo")
	if err != nil || got != nil {
		t.Fatalf("missing baseline should be empty, got %v %v", got, err)
	}
}

func TestMigrateRunsEveryStatement(t *testing.T) {
	s, mock := newMock(t)
	for i := 0; i < 3; i++ {
		mock.ExpectExec(".*").WillReturnResult(sqlmock.NewResult(0, 0))
	}
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
