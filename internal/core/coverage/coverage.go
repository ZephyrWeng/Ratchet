package coverage

// Coverage is the structured answer to "how complete is this list?".
//
// It exists because an empty result and an incomplete result look identical to
// a caller. A scan whose SCA engine crashed must never be mistaken for a clean
// scan, so the failure travels in the payload rather than in a log line.
type Coverage struct {
	EnginesRequested  []string        `json:"engines_requested"`
	EnginesOK         []string        `json:"engines_ok"`
	EnginesFailed     []EngineFailure `json:"engines_failed"`
	FilesSelected     int             `json:"files_selected"`
	FilesSkipped      int             `json:"files_skipped"`
	FilesWithFindings int             `json:"files_with_findings"`
	IdentityWeak      int             `json:"identity_weak"`
}

type EngineFailure struct {
	Engine string `json:"engine"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// Complete reports whether every requested engine answered. Files skipped by
// the extension filter do not make a scan incomplete — that is scope, not
// failure — but an engine that did not run does.
func (c Coverage) Complete() bool {
	return len(c.EnginesFailed) == 0
}
