package main

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/report"
	"github.com/roei10101/toolsentry/internal/scan"
)

// source is the name findings are attributed to; the page has one input.
const source = "input"

// analyze scans pasted tool definitions with every built-in rule and returns
// the same JSON document as `toolsentry -format json`. When the input cannot
// be parsed it returns {"error": "..."} instead, so the page can show why.
func analyze(input string) string {
	tools, err := manifest.Parse(strings.NewReader(input), source)
	if err != nil {
		out, _ := json.Marshal(map[string]string{"error": err.Error()})
		return string(out)
	}
	findings := scan.Run(tools, scan.All(), scan.Low)

	var buf bytes.Buffer
	if err := report.JSON(&buf, findings, report.Summary{
		Files: 1, Tools: manifest.CountTools(tools), Prompts: manifest.CountPrompts(tools),
	}); err != nil {
		out, _ := json.Marshal(map[string]string{"error": err.Error()})
		return string(out)
	}
	return buf.String()
}
