package task

import "time"

// CommandRecord is one command a task ran inside its sandbox: what was run,
// what it printed on each stream, and how it ended. It is the per-command
// audit table behind the execution graph.
type CommandRecord struct {
	Seq        int       `json:"seq"`
	Stage      string    `json:"stage,omitempty"`
	Kind       string    `json:"kind"`
	Argv       []string  `json:"argv,omitempty"`
	StdinBytes int       `json:"stdin_bytes,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	DurationMs int64     `json:"duration_ms"`
	ExitCode   int       `json:"exit_code"`
	TimedOut   bool      `json:"timed_out,omitempty"`
	Stdout     string    `json:"stdout,omitempty"`
	Stderr     string    `json:"stderr,omitempty"`
	// Truncated reports that a stream was longer than the stored budget;
	// TotalBytes is what the command actually printed.
	Truncated  bool `json:"truncated,omitempty"`
	TotalBytes int  `json:"total_bytes,omitempty"`
}
