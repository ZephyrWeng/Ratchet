// Package config loads deployment configuration. Everything that differs
// between environments — which scanners exist, where they write, which model
// endpoint is reachable — lives here rather than in code.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"ratchet/internal/engine"
	"ratchet/internal/engine/external"
	"ratchet/internal/engine/mock"
	"ratchet/internal/engine/remote"
	"ratchet/internal/engine/sarifdir"
	"ratchet/internal/sandbox"
)

type Engine struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Argv       []string `json:"argv"`
	Out        string   `json:"out"`
	Timeout    string   `json:"timeout"`
	KeepReport bool     `json:"keep_report"`

	// Remote runs the engine on the shared scan gateway instead of locally.
	// It takes precedence over Argv: an entry with both is a configuration
	// mistake, not a fallback.
	Remote *RemoteEngine `json:"remote,omitempty"`
}

type RemoteEngine struct {
	Endpoint string `json:"endpoint"`
	// TokenEnv names the environment variable holding the token, so the secret
	// never appears in the config file.
	TokenEnv string `json:"token_env"`
	Engine   string `json:"engine"`
}

type SandboxConfig struct {
	Type        string `json:"type"`
	Namespace   string `json:"namespace"`
	Image       string `json:"image"`
	CPULimit    string `json:"cpu_limit"`
	MemLimit    string `json:"mem_limit"`
	SwapLimit   string `json:"swap_limit,omitempty"`
	CgroupDir   string `json:"cgroup_dir,omitempty"`
	AllowEgress bool   `json:"allow_egress"`
}

type Toolchain struct {
	JavaHome   string `json:"java_home"`
	PathPrefix string `json:"path_prefix,omitempty"`
}

type GitLabConfig struct {
	Enabled      bool   `json:"enabled"`
	BaseURL      string `json:"base_url"`
	ProjectID    string `json:"project_id"`
	RemoteURL    string `json:"remote_url"`
	TargetBranch string `json:"target_branch"`
	// TokenEnv names the environment variable holding the token, so the secret
	// never lands in the config file.
	TokenEnv string `json:"token_env"`
}

type StorageConfig struct {
	Type    string `json:"type"`    // file (default) or postgres
	DSNEnv  string `json:"dsn_env"` // name of the env var holding the DSN
	DataDir string `json:"data_dir"`
}

type Config struct {
	Engines      []Engine      `json:"engines"`
	Storage      StorageConfig `json:"storage"`
	Sandbox      SandboxConfig `json:"sandbox"`
	GitLab       GitLabConfig  `json:"gitlab"`
	RescanEngine string        `json:"rescan_engine"`
	// RescanEngines maps a scan engine to the engine used to verify its
	// findings after a patch. A scan engine that runs remotely cannot see the
	// sandbox, so the rescan usually points at a local binary of the same kind.
	RescanEngines map[string]string `json:"rescan_engines,omitempty"`

	// VerifyCommands is the default set run after a patch. Compile is the cheap
	// floor; a deployment that trusts its test suite should set mvn_offline_test.
	VerifyCommands []string `json:"verify_commands,omitempty"`

	// Toolchains are build environments an operator installs on the host. A
	// repository may name one in .ratchet/project.json; it can never define one,
	// because a path or a command supplied by the repo would be arbitrary
	// execution on the server.
	Toolchains map[string]Toolchain `json:"toolchains,omitempty"`
	Extensions []string             `json:"extensions"`
	Workers    int                  `json:"workers"`
	RepoRoot   string               `json:"repo_root"`
	DataDir    string               `json:"data_dir"`
}

// Load reads a config file. An empty path yields the built-in defaults, which
// are enough to run the service offline: the SARIF directory ingester plus a
// deterministic mock engine.
func Load(path string) (*Config, error) {
	cfg := &Config{Workers: 4}
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	return cfg, nil
}

// Registry builds the engine set. The SARIF directory ingester is always
// present because it is the zero-dependency path that makes an end-to-end run
// possible before any scanner is installed.
func (c *Config) Registry() (*engine.Registry, []string, error) {
	reg := engine.NewRegistry()
	reg.Register(sarifdir.New("sarif", ""))
	names := []string{"sarif"}

	// With no engine list configured, keep the offline demo engine available so
	// the service can be exercised end-to-end before any scanner is installed.
	if len(c.Engines) == 0 {
		reg.Register(mock.NewDemo("mock"))
		names = append(names, "mock")
	}

	for _, e := range c.Engines {
		if e.Name == "" {
			return nil, nil, fmt.Errorf("engine entry without a name")
		}

		kind, err := parseKind(e.Kind)
		if err != nil {
			return nil, nil, fmt.Errorf("engine %s: %w", e.Name, err)
		}

		if e.Remote != nil {
			if e.Remote.Endpoint == "" || e.Remote.Engine == "" {
				return nil, nil, fmt.Errorf("engine %s: remote needs endpoint and engine", e.Name)
			}
			token := ""
			if e.Remote.TokenEnv != "" {
				token = os.Getenv(e.Remote.TokenEnv)
			}
			adapter := remote.New(e.Remote.Endpoint, token, e.Remote.Engine, kind)
			// The adapter is addressed by the configured name, so a deployment can
			// run the same remote engine twice (different rulesets) without the
			// registry collapsing them into one entry.
			adapter.NameStr = e.Name
			reg.Register(adapter)
			names = append(names, e.Name)
			continue
		}

		// No argv means "built-in fixture engine", which is what the demo and
		// the tests use. Anything else must be an executable.
		if len(e.Argv) == 0 {
			reg.Register(mock.NewDemo(e.Name))
			names = append(names, e.Name)
			continue
		}

		timeout := 10 * time.Minute
		if e.Timeout != "" {
			parsed, err := time.ParseDuration(e.Timeout)
			if err != nil {
				return nil, nil, fmt.Errorf("engine %s: bad timeout %q", e.Name, e.Timeout)
			}
			timeout = parsed
		}

		reg.Register(&external.Engine{
			NameStr: e.Name, KindHint: kind, Argv: e.Argv,
			OutName: e.Out, Timeout: timeout, KeepReport: e.KeepReport,
		})
		names = append(names, e.Name)
	}

	for _, c := range c.VerifyCommands {
		if !sandbox.Allowed(sandbox.Command(c)) {
			return nil, nil, fmt.Errorf("verify command %q is not whitelisted", c)
		}
	}
	for _, q := range []string{c.Sandbox.MemLimit, c.Sandbox.SwapLimit} {
		if q == "" {
			continue
		}
		if _, err := sandbox.ParseQuantity(q); err != nil {
			return nil, nil, fmt.Errorf("sandbox memory quantity %q: %w", q, err)
		}
	}
	if c.Sandbox.CPULimit != "" && c.Sandbox.Type != "k8s" {
		if _, err := sandbox.ParseCPU(c.Sandbox.CPULimit); err != nil {
			return nil, nil, fmt.Errorf("sandbox cpu quantity %q: %w", c.Sandbox.CPULimit, err)
		}
	}
	for name, tc := range c.Toolchains {
		if strings.TrimSpace(tc.JavaHome) == "" {
			return nil, nil, fmt.Errorf("toolchain %q has no java_home", name)
		}
	}

	// Fail at load time rather than at the first fix attempt: a missing rescan
	// engine is a configuration error the operator can see immediately.
	for scanEngine, rescanName := range c.RescanEngines {
		if _, ok := reg.Get(rescanName); !ok {
			return nil, nil, fmt.Errorf("rescan engine %q (for %q) is not configured", rescanName, scanEngine)
		}
	}

	return reg, names, nil
}

func parseKind(raw string) (engine.Kind, error) {
	switch engine.Kind(raw) {
	case "", engine.KindSAST:
		return engine.KindSAST, nil
	case engine.KindSCA:
		return engine.KindSCA, nil
	}
	return "", fmt.Errorf("unknown kind %q (want sast or sca)", raw)
}

func (c *Config) ExtensionsOrDefault() []string {
	if len(c.Extensions) == 0 {
		return []string{".java", ".kt"}
	}
	return c.Extensions
}
