package sandbox

import (
	"context"
	"strings"
	"testing"
)

func TestAllowedRejectsArbitraryCommands(t *testing.T) {
	if Allowed(Command("rm -rf /")) {
		t.Fatal("shell strings must never be whitelisted")
	}
	if Allowed(Command("bash")) {
		t.Fatal("interpreter must never be whitelisted")
	}
	if !Allowed(CmdMavenOfflineTest) {
		t.Fatal("enumerated command should be allowed")
	}
}

func TestArgvForNeverUsesAShell(t *testing.T) {
	argv, err := argvFor(CmdMavenOfflineTest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if argv[0] != "mvn" || strings.Contains(strings.Join(argv, " "), "sh -c") {
		t.Fatalf("unexpected argv: %v", argv)
	}
}

func TestArgvForRejectsOptionLikeBranch(t *testing.T) {
	if _, err := argvFor(CmdGitCheckoutBranch, []string{"--upload-pack=x"}); err == nil {
		t.Fatal("option-like branch name must be rejected")
	}
	if _, err := argvFor(CmdGitCheckoutBranch, []string{"a b"}); err == nil {
		t.Fatal("branch name with spaces must be rejected")
	}
}

func TestExecRejectsUnlistedCommandBeforeSpawning(t *testing.T) {
	s := Local{}
	res, err := s.Exec(context.Background(), Session{Dir: t.TempDir()}, Cmd{Kind: Command("curl")})
	if err == nil {
		t.Fatalf("expected rejection, got %+v", res)
	}
	if !strings.Contains(err.Error(), "not whitelisted") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPrepareRequiresSHA(t *testing.T) {
	if _, err := (Local{}).Prepare(context.Background(), Spec{RepoDir: t.TempDir()}); err == nil {
		t.Fatal("prepare without a SHA must fail")
	}
}
