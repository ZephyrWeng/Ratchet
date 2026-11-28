package vuln

import "testing"

func TestVulnIDIgnoresLine(t *testing.T) {
	before := Raw{CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()", Line: 10, Sink: "execute(q)"}
	after := Raw{CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()", Line: 47, Sink: "execute(q)"}

	id1, _, q1 := BuildIdentity(before)
	id2, _, q2 := BuildIdentity(after)

	if id1 != id2 {
		t.Fatalf("line move changed identity: %s != %s", id1, id2)
	}
	if q1 != "strong" || q2 != "strong" {
		t.Fatalf("expected strong identity, got %s/%s", q1, q2)
	}
}

func TestContentFPFollowsTheCode(t *testing.T) {
	before := Raw{CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()", Sink: `execute("select * from t where a=" + a)`}
	after := Raw{CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()", Sink: `execute("select * from t where b=" + b)`}

	id1, fp1, _ := BuildIdentity(before)
	id2, fp2, _ := BuildIdentity(after)

	if id1 != id2 {
		t.Fatalf("rewriting the sink should not create a new finding")
	}
	if fp1 == fp2 {
		t.Fatalf("different sinks must produce different fingerprints")
	}
}

func TestContentFPIgnoresFormattingAndComments(t *testing.T) {
	a := `ResultSet rs = st.executeQuery("select * from users where name = '" + name + "'");`
	b := "ResultSet rs = st.executeQuery(\"select * from users where name = '\" + name + \"'\");  // NOSONAR\n"
	c := "ResultSet   rs =\n\tst.executeQuery(\"select * from users where name = '\" + name + \"'\");"

	if ContentFP(a) != ContentFP(b) || ContentFP(a) != ContentFP(c) {
		t.Fatalf("formatting or trailing comments must not move the fingerprint")
	}
}

func TestWeakIdentityKeepsSameFileFindingsApart(t *testing.T) {
	first := Raw{CWE: "CWE-89", Path: "src/A.java", Sink: `execute("... a")`}
	second := Raw{CWE: "CWE-89", Path: "src/A.java", Sink: `execute("... b")`}

	id1, _, q1 := BuildIdentity(first)
	id2, _, q2 := BuildIdentity(second)

	if q1 != "weak" || q2 != "weak" {
		t.Fatalf("missing symbol must be reported as weak identity")
	}
	if id1 == id2 {
		t.Fatalf("weak identity collapsed two distinct findings in one file")
	}
}

func TestIdentityIsEngineAgnostic(t *testing.T) {
	fortify := Raw{Engine: "fortify", RuleID: "SQL_Injection", CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()"}
	semgrep := Raw{Engine: "semgrep", RuleID: "java.sql-string", CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()"}

	id1, _, _ := BuildIdentity(fortify)
	id2, _, _ := BuildIdentity(semgrep)

	if id1 != id2 {
		t.Fatalf("same CWE at the same location must dedup across engines")
	}
}

func TestNormalizePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"./src/main/java/A.java", "src/main/java/A.java"},
		{"/abs/path/A.java", "abs/path/A.java"},
		{"file:///repo/src/A.java", "repo/src/A.java"},
		{`src\main\java\A.java`, "src/main/java/A.java"},
	}
	for _, c := range cases {
		if got := NormalizePath(c.in); got != c.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestProducerFingerprintBeatsContentFallback(t *testing.T) {
	before := Raw{CWE: "CWE-89", Path: "src/A.java", RuleID: "r", Sink: `execute(a)`, ProducerFP: "matchBasedId/v1=abc"}
	after := Raw{CWE: "CWE-89", Path: "src/A.java", RuleID: "r", Sink: `execute(b)`, ProducerFP: "matchBasedId/v1=abc"}

	id1, fp1, q1 := BuildIdentity(before)
	id2, fp2, _ := BuildIdentity(after)

	if id1 != id2 {
		t.Fatal("the engine's own fingerprint should keep the identity stable across an edit")
	}
	if fp1 == fp2 {
		t.Error("the content fingerprint must still change")
	}
	if q1 != QualityMedium {
		t.Errorf("quality = %s, want %s", q1, QualityMedium)
	}
}

func TestSCAIdentityExcludesTheInstalledVersion(t *testing.T) {
	old := Raw{RuleID: "CVE-2021-44228", Path: "pom.xml", Sink: "Installed Version: 2.14.1"}
	upgraded := Raw{RuleID: "CVE-2021-44228", Path: "pom.xml", Sink: "Installed Version: 2.15.0"}

	id1, fp1, q := BuildIdentity(old)
	id2, fp2, _ := BuildIdentity(upgraded)

	if id1 != id2 {
		t.Fatal("upgrading the dependency must not create a new vulnerability")
	}
	if fp1 == fp2 {
		t.Error("the version change must be visible in the fingerprint")
	}
	if q != QualityComponent {
		t.Errorf("quality = %s, want %s", q, QualityComponent)
	}
}

func TestDifferentCVEsOnTheSameManifestStayApart(t *testing.T) {
	a := Raw{RuleID: "CVE-2021-44228", Path: "pom.xml", Sink: "x"}
	b := Raw{RuleID: "CVE-2015-7501", Path: "pom.xml", Sink: "x"}

	id1, _, _ := BuildIdentity(a)
	id2, _, _ := BuildIdentity(b)
	if id1 == id2 {
		t.Fatal("two different CVEs on one pom must not collapse")
	}
}
