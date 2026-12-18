package config

import (
	"os"
	"path/filepath"
	"testing"

	"ratchet/internal/engine/external"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Workers <= 0 {
		t.Errorf("workers default missing")
	}
	reg, names, err := cfg.Registry()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	// The default set is the offline one: the SARIF ingester plus the demo
	// engine, so the service can be exercised with no scanner installed.
	if len(names) != 2 || names[0] != "sarif" || names[1] != "mock" {
		t.Errorf("unexpected default engines: %v", names)
	}
	if _, ok := reg.Get("sarif"); !ok {
		t.Error("sarif ingester not registered")
	}
	if _, ok := reg.Get("mock"); !ok {
		t.Error("demo engine not registered by default")
	}
}

func TestLoadParsesExternalEngine(t *testing.T) {
	path := writeConfig(t, `{
	  "workers": 2,
	  "extensions": [".java"],
	  "engines": [
	    {"name": "semgrep", "kind": "sast", "argv": ["semgrep", "--sarif", "{out}", "{dir}"], "out": "r.sarif", "timeout": "90s"}
	  ]
	}`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	reg, names, err := cfg.Registry()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	if len(names) != 2 {
		t.Fatalf("expected sarif + semgrep, got %v", names)
	}

	a, ok := reg.Get("semgrep")
	if !ok {
		t.Fatal("external engine not registered")
	}
	e, ok := a.(*external.Engine)
	if !ok {
		t.Fatalf("wrong adapter type %T", a)
	}
	if len(e.Argv) != 4 || e.OutName != "r.sarif" {
		t.Errorf("engine not built correctly: %+v", e)
	}
	if e.Timeout.Seconds() != 90 {
		t.Errorf("timeout not parsed: %v", e.Timeout)
	}
}

func TestEngineWithoutArgvBecomesFixture(t *testing.T) {
	path := writeConfig(t, `{"engines":[{"name":"mock"}]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	reg, _, err := cfg.Registry()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	if _, ok := reg.Get("mock"); !ok {
		t.Fatal("fixture engine not registered")
	}
}

func TestUnknownKindIsRejected(t *testing.T) {
	path := writeConfig(t, `{"engines":[{"name":"x","kind":"dast","argv":["x"]}]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, _, err := cfg.Registry(); err == nil {
		t.Fatal("unknown engine kind must be rejected at startup, not at scan time")
	}
}

func TestBadTimeoutIsRejected(t *testing.T) {
	path := writeConfig(t, `{"engines":[{"name":"x","argv":["x"],"timeout":"soon"}]}`)
	cfg, _ := Load(path)
	if _, _, err := cfg.Registry(); err == nil {
		t.Fatal("bad timeout must be rejected at startup")
	}
}

func TestExtensionsDefault(t *testing.T) {
	cfg := &Config{}
	if got := cfg.ExtensionsOrDefault(); len(got) == 0 {
		t.Fatal("expected default extensions")
	}
}

func TestRemoteEngineIsWiredFromConfig(t *testing.T) {
	t.Setenv("RATCHET_SCAN_TOKEN", "tok")
	cfg := &Config{Engines: []Engine{{
		Name: "semgrep-remote", Kind: "sast",
		Remote: &RemoteEngine{Endpoint: "http://127.0.0.1:1", TokenEnv: "RATCHET_SCAN_TOKEN", Engine: "semgrep"},
	}}}

	reg, names, err := cfg.Registry()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	if len(names) == 0 || names[len(names)-1] != "semgrep-remote" {
		t.Errorf("names = %v", names)
	}
	if _, ok := reg.Get("semgrep-remote"); !ok {
		t.Error("remote engine not registered")
	}
}

func TestRemoteEngineNeedsEndpointAndEngineName(t *testing.T) {
	cfg := &Config{Engines: []Engine{{
		Name: "broken", Kind: "sast", Remote: &RemoteEngine{Engine: "semgrep"},
	}}}
	if _, _, err := cfg.Registry(); err == nil {
		t.Fatal("expected a configuration error")
	}
}

func TestRescanEnginesAreResolved(t *testing.T) {
	cfg := &Config{
		RescanEngines: map[string]string{"semgrep": "semgrep-local"},
		Engines: []Engine{{
			Name: "semgrep-local", Kind: "sast",
			Argv: []string{"/bin/true", "{dir}"}, Out: "r.sarif",
		}},
	}
	if _, _, err := cfg.Registry(); err != nil {
		t.Fatalf("registry: %v", err)
	}
}

func TestUnknownRescanEngineIsRejected(t *testing.T) {
	cfg := &Config{RescanEngines: map[string]string{"semgrep": "ghost"}}
	if _, _, err := cfg.Registry(); err == nil {
		t.Fatal("expected an error for an unconfigured rescan engine")
	}
}

func TestVerifyCommandsMustBeWhitelisted(t *testing.T) {
	cfg := &Config{VerifyCommands: []string{"rm -rf /"}}
	if _, _, err := cfg.Registry(); err == nil {
		t.Fatal("a non-whitelisted verify command must be rejected at load")
	}
}

func TestVerifyCommandsAcceptWhitelistedValues(t *testing.T) {
	cfg := &Config{VerifyCommands: []string{"mvn_offline_test"}}
	if _, _, err := cfg.Registry(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestToolchainNeedsAJavaHome(t *testing.T) {
	cfg := &Config{Toolchains: map[string]Toolchain{"jdk25": {JavaHome: ""}}}
	if _, _, err := cfg.Registry(); err == nil {
		t.Fatal("a toolchain without java_home must be rejected at load")
	}
}

func TestToolchainWithJavaHomeLoads(t *testing.T) {
	cfg := &Config{Toolchains: map[string]Toolchain{"jdk25": {JavaHome: "/opt/jdks/25"}}}
	if _, _, err := cfg.Registry(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInvalidMemoryQuantityIsRejected(t *testing.T) {
	cfg := &Config{Sandbox: SandboxConfig{Type: "netns", MemLimit: "abc"}}
	if _, _, err := cfg.Registry(); err == nil {
		t.Fatal("an unparseable mem_limit must be rejected at load")
	}
}

func TestValidMemoryQuantitiesLoad(t *testing.T) {
	cfg := &Config{Sandbox: SandboxConfig{Type: "netns", MemLimit: "900Mi", SwapLimit: "128Mi"}}
	if _, _, err := cfg.Registry(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
