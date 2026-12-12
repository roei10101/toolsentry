// Package report renders scan findings for people and machines.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/roei10101/toolsentry/internal/scan"
)

// Summary describes what was scanned.
type Summary struct {
	Files int `json:"files"`
	Tools int `json:"tools"`
}

// Text writes a human-readable report grouped by tool.
func Text(w io.Writer, findings []scan.Finding, sum Summary) error {
	var b strings.Builder
	last := ""
	for _, f := range findings {
		key := f.Source + "\x00" + f.Tool
		if key != last {
			if last != "" {
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "%s: tool %q\n", f.Source, f.Tool)
			last = key
		}
		fmt.Fprintf(&b, "  %-6s %s  %s: %s\n", strings.ToUpper(f.Severity.String()), f.RuleID, f.Field, f.Message)
		if f.Excerpt != "" {
			fmt.Fprintf(&b, "         > %s\n", f.Excerpt)
		}
	}
	if len(findings) > 0 {
		b.WriteString("\n")
	}
	counts := map[scan.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	fmt.Fprintf(&b, "Scanned %d tool(s) in %d file(s): %d finding(s) (%d high, %d medium, %d low)\n",
		sum.Tools, sum.Files, len(findings), counts[scan.High], counts[scan.Medium], counts[scan.Low])
	_, err := io.WriteString(w, b.String())
	return err
}

type jsonFinding struct {
	scan.Finding
	Severity string `json:"severity"`
}

// JSON writes findings and the summary as a single JSON document.
func JSON(w io.Writer, findings []scan.Finding, sum Summary) error {
	out := struct {
		Summary  Summary       `json:"summary"`
		Findings []jsonFinding `json:"findings"`
	}{Summary: sum, Findings: make([]jsonFinding, 0, len(findings))}
	for _, f := range findings {
		out.Findings = append(out.Findings, jsonFinding{Finding: f, Severity: f.Severity.String()})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
