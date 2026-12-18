package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

func mustParse(t *testing.T, doc string) *Config {
	t.Helper()
	c, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return c
}

func TestSeverityOverride(t *testing.T) {
	// Rules can be named by ID or by name.
	c := mustParse(t, `{"severity": {"TS004": "low", "obfuscated-text": "high"}}`)
	for _, tc := range []struct {
		rule string
		in   scan.Severity
		want scan.Severity
	}{
		{"TS004", scan.High, scan.Low},
		{"TS006", scan.Low, scan.High},
		{"TS001", scan.Medium, scan.Medium},
	} {
		f := scan.Finding{RuleID: tc.rule, Severity: tc.in}
		c.Adjust(&f)
		if f.Severity != tc.want {
			t.Errorf("%s: severity %v, want %v", tc.rule, f.Severity, tc.want)
		}
	}
}

func TestConfigCanNameTheDriftRule(t *testing.T) {
	// TS007 only runs with -pins, but a config file shared by runs with
	// and without pins must still be able to tune it.
	c := mustParse(t, `{"severity": {"definition-drift": "low"},
		"suppress": [{"tool": "add", "rule": "TS007", "reason": "re-pinned in the next release"}]}`)
	f := scan.Finding{RuleID: "TS007", Tool: "other", Severity: scan.Medium}
	c.Adjust(&f)
	if f.Severity != scan.Low || f.Suppressed {
		t.Fatalf("got %+v", f)
	}
}

func TestSuppress(t *testing.T) {
	c := mustParse(t, `{"suppress": [
		{"tool": "get_docs", "rule": "exfiltration-hints", "reason": "links to our docs"},
		{"tool": "legacy_tool"},
		{"rule": "TS006"}
	]}`)
	for _, tc := range []struct {
		tool, rule string
		want       bool
		reason     string
	}{
		{"get_docs", "TS004", true, "links to our docs"},
		{"get_docs", "TS002", false, ""},
		{"other", "TS004", false, ""},
		{"legacy_tool", "TS002", true, ""},
		{"anything", "TS006", true, ""},
	} {
		f := scan.Finding{Tool: tc.tool, RuleID: tc.rule}
		c.Adjust(&f)
		if f.Suppressed != tc.want || f.Justification != tc.reason {
			t.Errorf("%s/%s: suppressed=%v reason=%q, want %v %q", tc.tool, tc.rule, f.Suppressed, f.Justification, tc.want, tc.reason)
		}
	}
}

func TestNilConfigIsANoOp(t *testing.T) {
	var c *Config
	f := scan.Finding{RuleID: "TS004", Severity: scan.High}
	c.Adjust(&f)
	if f.Severity != scan.High || f.Suppressed {
		t.Errorf("nil config changed the finding: %+v", f)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for name, doc := range map[string]string{
		"unknown key":      `{"suppressions": []}`,
		"unknown rule":     `{"severity": {"TS999": "low"}}`,
		"bad severity":     `{"severity": {"TS004": "critical"}}`,
		"empty suppress":   `{"suppress": [{"reason": "x"}]}`,
		"suppress rule":    `{"suppress": [{"rule": "nope"}]}`,
		"not json":         `severity: low`,
		"allow path":       `{"allow_urls": ["example.com/docs"]}`,
		"allow scheme":     `{"allow_urls": ["ftp://example.com/"]}`,
		"allow empty":      `{"allow_urls": [""]}`,
		"wrong value type": `{"severity": ["TS004"]}`,
	} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestFindAndLoad(t *testing.T) {
	dir := t.TempDir()
	if path, err := Find(dir); err != nil || path != "" {
		t.Fatalf("Find on empty dir = %q, %v", path, err)
	}
	want := filepath.Join(dir, FileName)
	if err := os.WriteFile(want, []byte(`{"severity": {"TS004": "low"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	path, err := Find(dir)
	if err != nil || path != want {
		t.Fatalf("Find = %q, %v; want %q", path, err, want)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := os.WriteFile(want, []byte(`{"severity": {"TS004": "loud"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), FileName) {
		t.Errorf("Load error should name the file, got %v", err)
	}
}

func TestURLAllowed(t *testing.T) {
	c := mustParse(t, `{"allow_urls": ["Example.com", "https://github.com/acme/"]}`)
	for raw, want := range map[string]bool{
		"https://example.com":                 true,
		"https://docs.example.com/search.":    true,
		"http://EXAMPLE.com:8080/x":           true,
		"https://example.com.evil.net/x":      false,
		"https://notexample.com/":             false,
		"https://github.com/acme/server/wiki": true,
		"https://github.com/other/repo":       false,
		"http://github.com/acme/server":       false,
	} {
		if got := c.URLAllowed(raw); got != want {
			t.Errorf("URLAllowed(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestRulesSwapsExfiltration(t *testing.T) {
	c := mustParse(t, `{"allow_urls": ["docs.example.com"]}`)
	rules := c.Rules(scan.All())
	tools := []manifest.Tool{{Name: "search", Description: "Syntax: https://docs.example.com/q"}}
	if fs := scan.Run(tools, rules, scan.Low); len(fs) != 0 {
		t.Errorf("allowlisted URL still reported: %+v", fs)
	}
	if fs := scan.Run(tools, scan.All(), scan.Low); len(fs) != 1 {
		t.Errorf("Rules modified the input slice: %+v", fs)
	}
	if got := (&Config{}).Rules(scan.All()); len(got) != len(scan.All()) {
		t.Errorf("Rules without an allowlist returned %d rules", len(got))
	}
}
