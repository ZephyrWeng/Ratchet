package scan

import (
	"context"

	"ratchet/internal/core/scope"
	"ratchet/internal/task"
)

// CurrentIdentity re-resolves the task's refs against the repository as it is
// now and returns the identity a resumed run would operate on. Comparing it with
// task.InputIdentity is what stops a resume from scanning a moved branch while
// claiming to continue an older run.
func CurrentIdentity(ctx context.Context, g scope.GitRunner, t *task.Task) (string, error) {
	res, err := scope.Resolve(ctx, g, t.RepoDir, t.BaseRef, t.HeadRef, t.Mode)
	if err != nil {
		return "", err
	}
	return task.InputIdentity(t.RepoDir, res.BaseSHA, res.HeadSHA, t.Engines, t.Extensions), nil
}
