package scan

import (
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
)

func TestParseSeverity(t *testing.T) {
	for in, want := range map[string]Severity{"low": Low, "MEDIUM": Medium, " high ": High, "med": Medium} { //nolint:gocritic // the padded key checks that input is trimmed
		got, err := ParseSeverity(in)
		if err != nil || got != want {
			t.Errorf("ParseSeverity(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseSeverity("critical"); err == nil {
		t.Error("expected error for unknown severity")
	}
}

type fakeRule struct{ findings []Finding }

func (fakeRule) ID() string                        { return "FAKE" }
func (fakeRule) Name() string                      { return "fake" }
func (fakeRule) Description() string               { return "" }
func (r fakeRule) Check([]manifest.Tool) []Finding { return r.findings }

func TestRunFiltersAndSorts(t *testing.T) {
	r := fakeRule{findings: []Finding{
		{RuleID: "A", Severity: Low, Tool: "a"},
		{RuleID: "B", Severity: High, Tool: "b"},
		{RuleID: "C", Severity: Medium, Tool: "a"},
	}}
	r.findings = append(r.findings, Finding{RuleID: "D", Severity: High, Tool: "a"})
	got := Run(nil, []Rule{r}, Medium)
	if len(got) != 3 || got[0].RuleID != "D" || got[1].RuleID != "C" || got[2].RuleID != "B" {
		t.Fatalf("got %+v", got)
	}
}

func TestRunWithAdjustsBeforeTheFloor(t *testing.T) {
	r := fakeRule{findings: []Finding{
		{RuleID: "A", Severity: Low, Tool: "a"},
		{RuleID: "B", Severity: High, Tool: "a"},
	}}
	// Raising A above the floor keeps it, lowering B below the floor drops
	// it, and the result is sorted by the adjusted severity.
	got := RunWith(nil, []Rule{r}, Medium, func(f *Finding) {
		switch f.RuleID {
		case "A":
			f.Severity = High
		case "B":
			f.Severity = Low
		}
	})
	if len(got) != 1 || got[0].RuleID != "A" || got[0].Severity != High {
		t.Fatalf("got %+v", got)
	}
}

func TestExcerpt(t *testing.T) {
	s := "aaaa bbbb\ncccc dddd"
	if got := excerpt(s, 10, 9); got != "…bbb cccc…" {
		t.Errorf("excerpt = %q", got)
	}
	if got := excerpt("short", 0, 40); got != "short" {
		t.Errorf("excerpt = %q", got)
	}
}
