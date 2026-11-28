package fix

import "ratchet/internal/task"

// CurrentIdentity covers the fix path: the pinned ref and the target
// vulnerability are the two things that must not have drifted.
func CurrentIdentity(t *task.Task) string {
	return task.FixIdentity(t.RepoDir, t.Ref, t.VulnID)
}
