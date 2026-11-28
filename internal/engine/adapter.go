// Package engine defines the adapter contract every scanner implements.
// Adapters own vendor formats; core owns identity and dedup.
package engine

import (
	"context"

	"ratchet/internal/core/vuln"
)

// Kind separates the two axes a unified list has to hold at once: code
// locations (SAST) and component coordinates (SCA).
type Kind string

const (
	KindSAST Kind = "sast"
	KindSCA  Kind = "sca"
)

// Artifact is an engine's untouched output, archived before parsing so a
// normalizer bug never destroys the only copy of a scan.
type Artifact struct {
	Ref  string
	Data []byte
}

// Request is what a scan needs. Files is the already-filtered change set;
// adapters must not widen it on their own.
type Request struct {
	RepoDir string
	BaseSHA string
	HeadSHA string
	Files   []string
}

// Adapter is the only surface core knows about. Adding an engine must not
// require touching core — that is the acceptance test for this design.
type Adapter interface {
	Name() string
	Kind() Kind

	// Version feeds baseline comparability: a rule-pack or engine upgrade
	// invalidates an incremental diff, so the version has to be recorded.
	Version(ctx context.Context) (string, error)

	Scan(ctx context.Context, req Request) (Artifact, error)

	// Normalize converts the archived artifact into raw assertions. It must be
	// pure so it can be tested against recorded reports with no engine present.
	Normalize(a Artifact) ([]vuln.Raw, error)
}
