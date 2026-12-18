package fix

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

// Toolchain is one build environment the operator has installed on the host.
type Toolchain struct {
	JavaHome   string
	PathPrefix string
}

// ProjectConfig is the declaration a repository may carry at .ratchet/project.json.
//
// A repository is untrusted input. It can only *select* from what the server
// already provides: a toolchain name registered by the operator and verify
// commands on the sandbox whitelist. It can never supply a path, a binary or
// an argv, because anything the repository could define would be arbitrary
// execution on the server.
type ProjectConfig struct {
	Toolchain string   `json:"toolchain,omitempty"`
	Verify    []string `json:"verify,omitempty"`
}

const projectConfigPath = ".ratchet/project.json"

func loadProjectConfig(dir string) (ProjectConfig, error) {
	body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(projectConfigPath)))
	if os.IsNotExist(err) {
		return ProjectConfig{}, nil
	}
	if err != nil {
		return ProjectConfig{}, fmt.Errorf("read %s: %w", projectConfigPath, err)
	}
	var pc ProjectConfig
	if err := json.Unmarshal(body, &pc); err != nil {
		return ProjectConfig{}, fmt.Errorf("invalid %s: %w", projectConfigPath, err)
	}
	return pc, nil
}

// applyProject resolves the repository's declaration against server-owned
// registries and returns the session with the toolchain's environment applied.
//
// Precedence for verify commands: the request's explicit list, then the
// repository's declaration, then the deployment default.
func applyProject(session sandbox.Session, d Deps, t *task.Task) (sandbox.Session, error) {
	pc, err := loadProjectConfig(session.Dir)
	if err != nil {
		return session, err
	}

	if name := strings.TrimSpace(pc.Toolchain); name != "" {
		tc, ok := d.Toolchains[name]
		if !ok {
			return session, fmt.Errorf("%s names toolchain %q, which this server does not provide (available: %s)",
				projectConfigPath, name, strings.Join(toolchainNames(d.Toolchains), ", "))
		}
		prefix := tc.PathPrefix
		if prefix == "" {
			prefix = filepath.Join(tc.JavaHome, "bin")
		}
		// Inside the network namespace the process is mapped to uid 0, so Java
		// resolves user.home to /root and Maven looks for its repository there.
		// The real home is where the cache was warmed.
		home, _ := os.UserHomeDir()
		env := []string{
			"JAVA_HOME=" + tc.JavaHome,
			"PATH=" + prefix + string(os.PathListSeparator) + os.Getenv("PATH"),
		}
		if home != "" {
			env = append(env, "JAVA_TOOL_OPTIONS=-Duser.home="+home)
		}
		session.Env = append(session.Env, env...)
		t.Log("info", "preparing", "toolchain "+name)
	}

	if len(t.VerifyCommands) == 0 {
		switch {
		case len(pc.Verify) > 0:
			for _, c := range pc.Verify {
				if !sandbox.Allowed(sandbox.Command(c)) {
					return session, fmt.Errorf("%s declares verify command %q, which is not on the sandbox whitelist",
						projectConfigPath, c)
				}
			}
			t.VerifyCommands = pc.Verify
		case len(d.DefaultVerify) > 0:
			t.VerifyCommands = d.DefaultVerify
		default:
			t.VerifyCommands = []string{string(sandbox.CmdMavenOfflineCompile)}
		}
	}
	return session, nil
}

func toolchainNames(m map[string]Toolchain) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return []string{"none configured"}
	}
	return out
}
