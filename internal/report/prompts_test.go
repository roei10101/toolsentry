package report

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

// Every format has to tell a prompt from the tool of the same name.
func TestPromptsAreNamedAsSuch(t *testing.T) {
	findings := []scan.Finding{
		{RuleID: "TS002", Severity: scan.High, Tool: "review", Field: "description", Source: "a.json", Message: "m"},
		{RuleID: "TS002", Severity: scan.High, Kind: manifest.KindPrompt, Tool: "review", Field: "description", Source: "a.json", Message: "m"},
	}
	sum := Summary{Files: 1, Tools: 2, Prompts: 1}
	for name, c := range map[string]struct {
		write func(io.Writer) error
		want  []string
	}{
		"text": {
			func(w io.Writer) error { return Text(w, findings, sum) },
			[]string{`a.json: tool "review"`, `a.json: prompt "review"`, "Scanned 2 tool(s) and 1 prompt(s) in 1 file(s)"},
		},
		"markdown": {
			func(w io.Writer) error { return Markdown(w, findings, sum) },
			[]string{"<br>`review`", "<br>prompt `review`", "Scanned 2 tools and 1 prompt in 1 file."},
		},
		"json": {
			func(w io.Writer) error { return JSON(w, findings, sum) },
			[]string{`"kind": "prompt"`, `"prompts": 1`},
		},
		"sarif": {
			func(w io.Writer) error { return SARIF(w, findings, nil, "1") },
			[]string{`Tool \"review\", description`, `Prompt \"review\", description`},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := c.write(&buf); err != nil {
				t.Fatal(err)
			}
			for _, want := range c.want {
				if n := strings.Count(buf.String(), want); n != 1 {
					t.Errorf("%q occurs %d times in:\n%s", want, n, buf.String())
				}
			}
		})
	}
}

// Scans without prompts keep the output they had before prompts existed.
func TestJSONWithoutPrompts(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample, Summary{Files: 1, Tools: 3}); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(buf.Bytes()) || strings.Contains(buf.String(), "prompts") || strings.Contains(buf.String(), "kind") {
		t.Errorf("report = %s", buf.String())
	}
}
