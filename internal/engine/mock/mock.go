// Package mock is a deterministic engine used by tests and by the offline demo.
// It reports exactly what it was constructed with, so a pipeline failure can
// never be blamed on the engine.
package mock

import (
	"context"
	"encoding/json"

	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
)

type Engine struct {
	ID         string
	KindHint   engine.Kind
	VersionStr string
	Findings   []vuln.Raw
	FailWith   error
}

func (e *Engine) Name() string {
	if e.ID == "" {
		return "mock"
	}
	return e.ID
}

func (e *Engine) Kind() engine.Kind {
	if e.KindHint == "" {
		return engine.KindSAST
	}
	return e.KindHint
}

func (e *Engine) Version(context.Context) (string, error) {
	if e.VersionStr == "" {
		return "mock-1.0", nil
	}
	return e.VersionStr, nil
}

func (e *Engine) Scan(ctx context.Context, req engine.Request) (engine.Artifact, error) {
	if e.FailWith != nil {
		return engine.Artifact{}, e.FailWith
	}
	data, err := json.Marshal(e.Findings)
	if err != nil {
		return engine.Artifact{}, err
	}
	return engine.Artifact{Ref: "mock:" + e.Name(), Data: data}, nil
}

func (e *Engine) Normalize(a engine.Artifact) ([]vuln.Raw, error) {
	var raws []vuln.Raw
	if err := json.Unmarshal(a.Data, &raws); err != nil {
		return nil, err
	}
	for i := range raws {
		if raws[i].Engine == "" {
			raws[i].Engine = e.Name()
		}
		if raws[i].RawRef == "" {
			raws[i].RawRef = a.Ref
		}
	}
	return raws, nil
}

// NewDemo returns an engine with a fixed, realistic pair of findings. It exists
// so the whole pipeline can be demonstrated and smoke-tested before any scanner
// is installed.
func NewDemo(id string) *Engine {
	if id == "" {
		id = "mock"
	}
	return &Engine{
		ID: id,
		Findings: []vuln.Raw{
			{
				Engine: id, RuleID: "java.demo.sql-injection", CWE: "CWE-89",
				Severity: vuln.SeverityHigh,
				Path:     "src/main/java/demo/UserService.java",
				Symbol:   "demo.UserService#findByName(String)", Line: 14,
				Sink: `ResultSet rs = st.executeQuery("select * from users where name = '" + name + "'");`,
			},
			{
				Engine: id, RuleID: "java.demo.hardcoded-password", CWE: "CWE-798",
				Severity: vuln.SeverityMedium,
				Path:     "src/main/java/demo/UserController.java",
				Symbol:   "demo.UserController#find(HttpServletRequest)", Line: 9,
				Sink: `String pwd = "admin123";`,
			},
		},
	}
}
