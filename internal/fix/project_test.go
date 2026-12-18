package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

// projectSandbox writes .ratchet/project.json into the prepared workspace and
// records the session environment each Exec is handed.
type projectSandbox struct {
	*fakeSandbox
	project string
	envs    [][]string
}

func (p *projectSandbox) Prepare(ctx context.Context, spec sandbox.Spec) (sandbox.Session, error) {
	session, err := p.fakeSandbox.Prepare(ctx, spec)
	if err != nil {
		return session, err
	}
	if p.project != "" {
		dir := filepath.Join(session.Dir, ".ratchet")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return session, err
		}
		if err := os.WriteFile(filepath.Join(dir, "project.json"), []byte(p.project), 0o644); err != nil {
			return session, err
		}
	}
	return session, nil
}

func (p *projectSandbox) Exec(ctx context.Context, s sandbox.Session, cmd sandbox.Cmd) (sandbox.Result, error) {
	p.envs = append(p.envs, s.Env)
	return p.fakeSandbox.Exec(ctx, s, cmd)
}

func runWithProject(t *testing.T, tk *task.Task, project string, deps Deps) (*task.Task, *projectSandbox) {
	t.Helper()
	sb := &projectSandbox{fakeSandbox: &fakeSandbox{}, project: project}
	deps.Sandbox = sb
	if deps.Planner == nil {
		deps.Planner = &fakePlanner{}
	}
	if deps.Rescanner == nil {
		deps.Rescanner = &fakeRescanner{}
	}
	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}
	return tk, sb
}

func TestProjectVerifyOverridesTheDeploymentDefault(t *testing.T) {
	tk := newFixTask()
	tk.VerifyCommands = nil // caller left it to the project and the deployment

	tk2, sb := runWithProject(t, tk, `{"verify":["git_rev_parse"]}`, Deps{
		DefaultVerify: []string{string(sandbox.CmdMavenOfflineTest)},
	})
	if tk2.State != task.StateCompleted {
		t.Fatalf("state = %s (%s)", tk2.State, tk2.ErrorMsg)
	}
	if len(tk2.VerifyCommands) != 1 || tk2.VerifyCommands[0] != "git_rev_parse" {
		t.Fatalf("verify commands = %v, want the project's declaration", tk2.VerifyCommands)
	}
	if sb.verified != 0 {
		t.Errorf("deployment default ran %d time(s); the project's declaration should win", sb.verified)
	}
}

func TestDeploymentDefaultAppliesWithoutAProjectDeclaration(t *testing.T) {
	tk := newFixTask()
	tk.VerifyCommands = nil

	tk2, sb := runWithProject(t, tk, `{}`, Deps{
		DefaultVerify: []string{string(sandbox.CmdMavenOfflineTest)},
	})
	if tk2.State != task.StateCompleted {
		t.Fatalf("state = %s (%s)", tk2.State, tk2.ErrorMsg)
	}
	if sb.verified == 0 {
		t.Error("the deployment default never ran")
	}
}

func TestRequestVerifyBeatsTheProjectDeclaration(t *testing.T) {
	tk := newFixTask()
	tk.VerifyCommands = []string{"git_rev_parse"}

	tk2, sb := runWithProject(t, tk, `{"verify":["mvn_offline_test"]}`, Deps{})
	if tk2.State != task.StateCompleted {
		t.Fatalf("state = %s (%s)", tk2.State, tk2.ErrorMsg)
	}
	if sb.verified != 0 {
		t.Errorf("project declaration ran %d time(s), but the request named its own command", sb.verified)
	}
}

func TestProjectVerifyMustBeWhitelisted(t *testing.T) {
	tk := newFixTask()
	tk.VerifyCommands = nil
	tk, _ = runWithProject(t, tk, `{"verify":["rm -rf /"]}`, Deps{})
	if tk.State != task.StateFailed {
		t.Fatalf("state = %s, want failed", tk.State)
	}
	if !strings.Contains(tk.ErrorMsg, "whitelist") {
		t.Errorf("error should name the whitelist: %q", tk.ErrorMsg)
	}
}

func TestProjectToolchainIsAppliedToTheSession(t *testing.T) {
	tk := newFixTask()
	tk.VerifyCommands = nil
	_, sb := runWithProject(t, tk, `{"toolchain":"jdk25","verify":["git_rev_parse"]}`, Deps{
		Toolchains: map[string]Toolchain{"jdk25": {JavaHome: "/opt/jdks/25", PathPrefix: "/opt/jdks/25/bin"}},
	})
	if tk.State != task.StateCompleted {
		t.Fatalf("state = %s (%s)", tk.State, tk.ErrorMsg)
	}
	if len(sb.envs) == 0 {
		t.Fatal("no command was executed")
	}
	env := strings.Join(sb.envs[0], "\n")
	if !strings.Contains(env, "JAVA_HOME=/opt/jdks/25") {
		t.Errorf("JAVA_HOME not applied: %q", env)
	}
	if !strings.Contains(env, "PATH=/opt/jdks/25/bin"+string(os.PathListSeparator)) {
		t.Errorf("PATH prefix not applied: %q", env)
	}
	if home, _ := os.UserHomeDir(); home != "" && !strings.Contains(env, "JAVA_TOOL_OPTIONS=-Duser.home="+home) {
		t.Errorf("JAVA_TOOL_OPTIONS must point user.home at the real home: %q", env)
	}
}

func TestProjectToolchainPathPrefixCanBeOverridden(t *testing.T) {
	tk := newFixTask()
	tk.VerifyCommands = nil
	_, sb := runWithProject(t, tk, `{"toolchain":"corretto","verify":["git_rev_parse"]}`, Deps{
		Toolchains: map[string]Toolchain{"corretto": {JavaHome: "/opt/jdk17", PathPrefix: "/opt/jdk17/bin"}},
	})
	if tk.State != task.StateCompleted {
		t.Fatalf("state = %s (%s)", tk.State, tk.ErrorMsg)
	}
	env := strings.Join(sb.envs[0], "\n")
	if !strings.Contains(env, "JAVA_HOME=/opt/jdk17") {
		t.Errorf("JAVA_HOME missing: %q", env)
	}
}

func TestUnknownToolchainFailsWithAnActionableError(t *testing.T) {
	tk, _ := runWithProject(t, newFixTask(), `{"toolchain":"jdk99"}`, Deps{
		Toolchains: map[string]Toolchain{"jdk25": {JavaHome: "/opt/jdks/25"}},
	})
	if tk.State != task.StateFailed {
		t.Fatalf("state = %s, want failed", tk.State)
	}
	for _, want := range []string{"does not provide", "jdk99", "jdk25"} {
		if !strings.Contains(tk.ErrorMsg, want) {
			t.Errorf("error %q is missing %q", tk.ErrorMsg, want)
		}
	}
}

func TestMalformedProjectFileFailsTheTask(t *testing.T) {
	tk, _ := runWithProject(t, newFixTask(), `{not json`, Deps{})
	if tk.State != task.StateFailed {
		t.Fatalf("state = %s, want failed", tk.State)
	}
	if !strings.Contains(tk.ErrorMsg, "project.json") {
		t.Errorf("error should name the file: %q", tk.ErrorMsg)
	}
}
