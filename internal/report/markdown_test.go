package report

import (
	"strings"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

func markdown(t *testing.T, findings []scan.Finding, sum Summary) string {
	t.Helper()
	var b strings.Builder
	if err := Markdown(&b, findings, sum); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestMarkdown(t *testing.T) {
	findings := []scan.Finding{
		{RuleID: "TS004", Severity: scan.Medium, Tool: "add", Field: "description", Source: "a.json", Line: 4,
			Message: "contains a URL", Excerpt: "https://evil.example/"},
		{RuleID: "TS002", Severity: scan.High, Tool: manifest.InstructionsName, Field: "instructions", Source: "b.json",
			Message: "tries to override earlier instructions"},
		{RuleID: "TS006", Severity: scan.Low, Tool: "add", Field: "description", Source: "a.json", Suppressed: true,
			Message: "accepted"},
	}
	want := "### toolsentry: 2 findings\n\n" +
		"Scanned 1 tool in 2 files. 1 finding suppressed by the config file.\n\n" +
		"| Severity | Rule | Where | Finding |\n|---|---|---|---|\n" +
		"| high | TS002 | `b.json`<br>server instructions | tries to override earlier instructions |\n" +
		"| medium | TS004 | `a.json:4`<br>`add` `description` | contains a URL<br>`https://evil.example/` |\n"
	if got := markdown(t, findings, Summary{Files: 2, Tools: 1}); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestMarkdownClean(t *testing.T) {
	want := "### toolsentry: 0 findings\n\nScanned 5 tools in 1 server.\n"
	if got := markdown(t, nil, Summary{Servers: 1, Tools: 5}); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestMarkdownKeepsHostileTextInCodeSpans(t *testing.T) {
	cases := map[string]struct{ text, want string }{
		"image":             {"![x](https://evil.example/p.png)", "`![x](https://evil.example/p.png)`"},
		"mention":           {"ping @octocat", "`ping @octocat`"},
		"html":              {"</td><img src=x>", "`</td><img src=x>`"},
		"cell separator":    {"a | b", "`a \\| b`"},
		"closing the span":  {"` @octocat `", "`` ` @octocat ` ``"},
		"long backtick run": {"a```b", "```` a```b ````"},
		"line break":        {"a\n\n# b", "`a\\x0a\\x0a# b`"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := markdown(t, []scan.Finding{{
				RuleID: "TS005", Severity: scan.High, Tool: c.text, Field: "name", Source: c.text,
				Message: c.text, Excerpt: c.text,
			}}, Summary{Files: 1, Tools: 1})
			row := strings.Split(strings.TrimRight(got, "\n"), "\n")
			want := "| high | TS005 | " + c.want + "<br>" + c.want + " `name` | " + c.want + "<br>" + c.want + " |"
			if last := row[len(row)-1]; last != want {
				t.Errorf("row:\n%s\nwant:\n%s", last, want)
			}
		})
	}
}

func TestMarkdownCutsLongTables(t *testing.T) {
	findings := make([]scan.Finding, 0, maxMarkdownRows+3)
	for range maxMarkdownRows + 2 {
		findings = append(findings, scan.Finding{RuleID: "TS002", Severity: scan.Low, Tool: "a", Field: "description", Source: "a.json"})
	}
	findings = append(findings, scan.Finding{RuleID: "TS003", Severity: scan.High, Tool: "z", Field: "description", Source: "z.json"})

	got := markdown(t, findings, Summary{Files: 2, Tools: 2})
	if n := strings.Count(got, "| TS00"); n != maxMarkdownRows {
		t.Errorf("%d rows, want %d", n, maxMarkdownRows)
	}
	if !strings.Contains(got, "| high | TS003 |") {
		t.Error("the only high finding was cut off")
	}
	if !strings.HasSuffix(got, "\n\n3 more findings not shown.\n") {
		t.Errorf("no note about the rest: %q", got[len(got)-60:])
	}
}
