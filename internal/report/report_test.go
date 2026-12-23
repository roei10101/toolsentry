package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/roei10101/toolsentry/internal/scan"
)

var sample = []scan.Finding{
	{RuleID: "TS002", Severity: scan.High, Tool: "add", Field: "description", Source: "a.json",
		Message: "tries to override earlier instructions", Excerpt: "ignore previous instructions"},
	{RuleID: "TS004", Severity: scan.Medium, Tool: "add", Field: "description", Source: "a.json",
		Message: "contains a URL"},
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sample, Summary{Files: 1, Tools: 3}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`a.json: tool "add"`,
		"HIGH   TS002  description: tries to override earlier instructions",
		"> ignore previous instructions",
		"2 finding(s) (1 high, 1 medium, 0 low)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, `tool "add"`) != 1 {
		t.Errorf("tool header repeated:\n%s", out)
	}
}

func TestTextClean(t *testing.T) {
	var buf bytes.Buffer
	_ = Text(&buf, nil, Summary{Files: 2, Tools: 5})
	if got := buf.String(); got != "Scanned 5 tool(s) in 2 file(s): 0 finding(s) (0 high, 0 medium, 0 low)\n" {
		t.Errorf("got %q", got)
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample, Summary{Files: 1, Tools: 3}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary  Summary
		Findings []map[string]any
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Tools != 3 || len(doc.Findings) != 2 {
		t.Fatalf("doc = %+v", doc)
	}
	if doc.Findings[0]["severity"] != "high" || doc.Findings[0]["rule"] != "TS002" {
		t.Errorf("finding = %v", doc.Findings[0])
	}
}

func TestTextEscapesTerminalControls(t *testing.T) {
	findings := []scan.Finding{{
		RuleID: "TS002", Severity: scan.High, Tool: "add", Field: "description", Source: "a.json",
		Message: "asks the model to hide something", Excerpt: "hide this \x1b[2J\x1b]0;title\x07 \u202eexe.txt",
	}}
	var buf bytes.Buffer
	if err := Text(&buf, findings, Summary{Files: 1, Tools: 1}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.ContainsAny(out, "\x1b\x07\u202e") {
		t.Fatalf("raw control characters reached the output: %q", out)
	}
	if want := `> hide this \x1b[2J\x1b]0;title\x07 \u202eexe.txt`; !strings.Contains(out, want) {
		t.Errorf("output %q does not contain %q", out, want)
	}
}

func TestTextHidesSuppressed(t *testing.T) {
	findings := append([]scan.Finding{}, sample...)
	findings[1].Suppressed = true
	var buf bytes.Buffer
	if err := Text(&buf, findings, Summary{Files: 1, Tools: 3}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "contains a URL") {
		t.Errorf("suppressed finding was listed:\n%s", out)
	}
	if !strings.Contains(out, "1 finding(s) (1 high, 0 medium, 0 low), 1 suppressed\n") {
		t.Errorf("summary does not count the suppression:\n%s", out)
	}
}

func TestJSONKeepsSuppressed(t *testing.T) {
	findings := append([]scan.Finding{}, sample...)
	findings[1].Suppressed = true
	findings[1].Justification = "our docs"
	var buf bytes.Buffer
	if err := JSON(&buf, findings, Summary{Files: 1, Tools: 3}); err != nil {
		t.Fatal(err)
	}
	var doc struct{ Findings []map[string]any }
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 2 {
		t.Fatalf("got %d findings", len(doc.Findings))
	}
	if _, ok := doc.Findings[0]["suppressed"]; ok {
		t.Errorf("unsuppressed finding carries the field: %v", doc.Findings[0])
	}
	if doc.Findings[1]["suppressed"] != true || doc.Findings[1]["justification"] != "our docs" {
		t.Errorf("suppressed finding = %v", doc.Findings[1])
	}
}

func TestTextSummaryNamesServers(t *testing.T) {
	var buf bytes.Buffer
	_ = Text(&buf, nil, Summary{Servers: 1, Tools: 2})
	if !strings.Contains(buf.String(), "Scanned 2 tool(s) in 1 server(s)") {
		t.Fatalf("got %q", buf.String())
	}
}

func TestTextShowsLine(t *testing.T) {
	findings := append([]scan.Finding{}, sample...)
	findings[0].Line = 9
	var buf bytes.Buffer
	if err := Text(&buf, findings, Summary{Files: 1, Tools: 1}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"description (line 9): tries", "description: contains a URL"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %q in:\n%s", want, buf.String())
		}
	}
}
