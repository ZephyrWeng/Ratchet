// Package sarif reads SARIF 2.1.0 reports and turns them into raw assertions.
//
// SARIF is the reason this project can swap engines: Semgrep, Trivy, CodeQL and
// Dependency-Check all emit it, and Fortify can export it too. One parser here
// is worth more than N vendor-specific ones.
package sarif

// Only the subset this normalizer reads is modelled. Unknown fields are ignored
// by encoding/json, which keeps the parser tolerant of newer producers.
type Log struct {
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool      Tool       `json:"tool"`
	Results   []Result   `json:"results"`
	Artifacts []Artifact `json:"artifacts"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	SemanticVersion string `json:"semanticVersion"`
	Rules           []Rule `json:"rules"`
}

type Rule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription Message        `json:"shortDescription"`
	Properties       map[string]any `json:"properties"`
	// DefaultConfiguration carries the severity when a producer omits it on each
	// result — semgrep does exactly that.
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
}

type Result struct {
	RuleID string `json:"ruleId"`
	// Pointer, not int: producers that omit ruleIndex would otherwise be read as
	// "rule 0", silently attributing every result to the first rule in the file.
	RuleIndex           *int              `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations"`
	RelatedLocations    []Location        `json:"relatedLocations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
	CodeFlows           []CodeFlow        `json:"codeFlows"`
}

type CodeFlow struct {
	ThreadFlows []ThreadFlow `json:"threadFlows"`
}

type ThreadFlow struct {
	Locations []ThreadFlowLocation `json:"locations"`
}

type ThreadFlowLocation struct {
	Location Location `json:"location"`
}

type Message struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type Location struct {
	PhysicalLocation *PhysicalLocation `json:"physicalLocation"`
	LogicalLocations []LogicalLocation `json:"logicalLocations"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine   int      `json:"startLine"`
	EndLine     int      `json:"endLine"`
	StartColumn int      `json:"startColumn"`
	Snippet     *Snippet `json:"snippet"`
}

type Snippet struct {
	Text string `json:"text"`
}

type LogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type Artifact struct {
	Location ArtifactLocation `json:"location"`
}
