// Package scan wires the deterministic pieces into one run:
// resolve the change set, ask each engine, merge, compare to baseline, account
// for coverage. Every stage persists the task before moving on, so a crash
// leaves an inspectable partial result instead of nothing.
package scan

import (
	"context"
	"fmt"

	"ratchet/internal/core/baseline"
	"ratchet/internal/core/coverage"
	"ratchet/internal/core/dedup"
	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/task"
)

type Deps struct {
	Git        scope.GitRunner
	Registry   *engine.Registry
	Store      task.Store
	Save       func(*task.Task) error
	Extensions []string
}

// Run executes one scan and leaves the task in a terminal state. A returned
// error means the run could not even record its own failure; every expected
// failure (bad ref, engine down, empty scope) is written into the task.
func Run(ctx context.Context, t *task.Task, d Deps) error {
	save := d.Save
	if save == nil {
		save = func(*task.Task) error { return nil }
	}

	if err := t.Transition(task.StateScoping); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Log("info", "scoping", "resolving "+orDefault(t.HeadRef, "HEAD"))
	if err := save(t); err != nil {
		return err
	}

	res, err := scope.Resolve(ctx, d.Git, t.RepoDir, t.BaseRef, t.HeadRef, t.Mode)
	if err != nil {
		t.Fail(task.CodeRefNotFound, err.Error())
		return save(t)
	}
	t.Resolution = &res
	t.Log("info", "scoping", fmt.Sprintf("base=%s head=%s full=%v",
		short(res.BaseSHA), short(res.HeadSHA), res.IsFull))

	// The scope is part of the task's identity, so it must be recorded before it
	// is used — otherwise a config change would silently widen a resumed scan.
	if len(t.Extensions) == 0 {
		t.Extensions = append([]string(nil), d.Extensions...)
	}
	t.InputIdentity = task.InputIdentity(t.RepoDir, res.BaseSHA, res.HeadSHA, t.Engines, t.Extensions)

	kept, skipped := scope.Filter(res.Changes, t.Extensions)
	files := scope.Paths(kept)

	cov := &coverage.Coverage{
		EnginesRequested: append([]string(nil), t.Engines...),
		FilesSelected:    len(kept),
		FilesSkipped:     len(skipped),
	}

	if len(kept) == 0 {
		// An empty scope is a successful empty run, not a failure: a PR that only
		// touches README has nothing to scan. It must still be distinguishable
		// from a scan that found nothing because every engine died.
		if err := t.Transition(task.StateSkipped); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		t.Coverage = cov
		t.Findings = nil
		t.Log("info", "scoping", fmt.Sprintf("nothing to scan (%d change(s) filtered out)", len(skipped)))
		return save(t)
	}

	if err := t.Transition(task.StateScanning); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	t.Log("info", "scanning", fmt.Sprintf("%d file(s) selected, %d skipped", len(kept), len(skipped)))
	if err := save(t); err != nil {
		return err
	}

	var raws []vuln.Raw
	for _, name := range t.Engines {
		if err := ctx.Err(); err != nil {
			if err := t.Transition(task.StateCancelled); err != nil {
				t.Fail(task.CodeInternal, err.Error())
				return save(t)
			}
			t.Log("warn", "scanning", "cancelled before "+name)
			return save(t)
		}

		adapter, ok := d.Registry.Get(name)
		if !ok {
			cov.EnginesFailed = append(cov.EnginesFailed, coverage.EngineFailure{
				Engine: name, Code: string(task.CodeEngineUnavail), Reason: "engine not registered",
			})
			t.Log("warn", "scanning", name+": not registered")
			continue
		}

		artifact, err := adapter.Scan(ctx, engine.Request{
			RepoDir: t.RepoDir, BaseSHA: res.BaseSHA, HeadSHA: res.HeadSHA, Files: files,
		})
		if err != nil {
			cov.EnginesFailed = append(cov.EnginesFailed, coverage.EngineFailure{
				Engine: name, Code: string(task.CodeEngineUnavail), Reason: err.Error(),
			})
			t.Log("warn", "scanning", name+": "+err.Error())
			continue
		}

		batch, err := adapter.Normalize(artifact)
		if err != nil {
			cov.EnginesFailed = append(cov.EnginesFailed, coverage.EngineFailure{
				Engine: name, Code: string(task.CodeEngineUnavail), Reason: "normalize: " + err.Error(),
			})
			t.Log("warn", "scanning", name+": normalize failed: "+err.Error())
			continue
		}

		cov.EnginesOK = append(cov.EnginesOK, name)
		raws = append(raws, batch...)
		t.Log("info", "scanning", fmt.Sprintf("%s: %d raw finding(s)", name, len(batch)))
	}

	if err := t.Transition(task.StateAggregating); err != nil {
		t.Fail(task.CodeInternal, err.Error())
		return save(t)
	}
	if err := save(t); err != nil {
		return err
	}

	findings := dedup.Build(raws)

	prev, err := d.Store.LoadBaseline(t.RepoDir)
	if err != nil {
		t.Log("warn", "aggregating", "load baseline: "+err.Error())
	}
	bres, stamped := baseline.Apply(prev, findings)
	// A missing engine is not evidence of a fix. When coverage is incomplete,
	// findings only that engine used to report are still open — they simply were
	// not looked at this run — so they must not surface as "fixed".
	if !cov.Complete() {
		for i := range bres.Fixed {
			bres.Fixed[i].Status = vuln.StatusExisting
		}
	}
	next := baseline.Merge(stamped, bres.Fixed)

	cov.FilesWithFindings = countFiles(stamped)
	cov.IdentityWeak = countWeak(stamped)
	t.Coverage = cov
	t.Findings = next
	t.Progress = 95

	if cov.Complete() {
		if err := t.Transition(task.StateCompleted); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
		// Only a complete observation may become the baseline. Saving a partial
		// one makes the missing engine's findings vanish, and they come back as
		// "new" the moment that engine recovers — a false alarm that looks like
		// 89 fresh vulnerabilities rather than one outage.
		if err := d.Store.SaveBaseline(t.RepoDir, next); err != nil {
			t.Log("warn", "aggregating", "save baseline: "+err.Error())
		}
	} else if len(cov.EnginesOK) == 0 {
		// Nothing ran. "partial" would imply some results exist, and a platform
		// reading that would think the repository had been checked. Findings are
		// cleared too: they would only be baseline history carried forward, and a
		// failed task that still lists findings invites exactly the wrong reading.
		t.Findings = nil
		code := task.CodeEngineUnavail
		msg := "every engine failed; nothing was scanned"
		if len(cov.EnginesFailed) > 0 && cov.EnginesFailed[0].Code != "" {
			code = task.ErrorCode(cov.EnginesFailed[0].Code)
			msg = "every engine failed: " + cov.EnginesFailed[0].Reason
		}
		t.Fail(code, msg)
		return save(t)
	} else {
		// Partial is explicit: findings may exist, but the list is known to be
		// incomplete and the platform must not treat it as a clean bill.
		if err := t.Transition(task.StatePartial); err != nil {
			t.Fail(task.CodeInternal, err.Error())
			return save(t)
		}
	}
	t.Log("info", "aggregating", fmt.Sprintf(
		"new=%d existing=%d reopened=%d fixed=%d changed=%d (engines ok=%d failed=%d)",
		len(bres.New), len(bres.Existing), len(bres.Reopened), len(bres.Fixed), len(bres.Changed),
		len(cov.EnginesOK), len(cov.EnginesFailed)))

	if !cov.Complete() {
		// Incomplete: findings are still reported (they are real), but the
		// baseline stays where it was so the next complete scan diffs against
		// reality rather than against a hole.
		t.Log("warn", "aggregating", "coverage incomplete; baseline not advanced")
	}
	return save(t)
}

func countFiles(fs []vuln.Finding) int {
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.Path] = true
	}
	return len(seen)
}

func countWeak(fs []vuln.Finding) int {
	n := 0
	for _, f := range fs {
		if f.IdentityQuality == "weak" {
			n++
		}
	}
	return n
}

func short(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
