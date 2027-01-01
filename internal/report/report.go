// Package report renders scan findings for people and machines.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

// Summary describes what was scanned.
type Summary struct {
	Files int `json:"files"`
	// Servers counts live servers scanned with -exec, -url or -servers.
	Servers int `json:"servers,omitempty"`
	Tools   int `json:"tools"`
	Prompts int `json:"prompts,omitempty"`
}

// Text writes a human-readable report grouped by tool. Suppressed findings
// are left out of the listing and only counted in the summary line.
func Text(w io.Writer, findings []scan.Finding, sum Summary) error {
	var b strings.Builder
	last := ""
	suppressed := 0
	for _, f := range findings {
		if f.Suppressed {
			suppressed++
			continue
		}
		key := f.Source + "\x00" + string(f.Kind) + "\x00" + f.Tool
		if key != last {
			if last != "" {
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "%s: %s\n", printable(f.Source), subject(f))
			last = key
		}
		field := printable(f.Field)
		if f.Line > 0 {
			field += fmt.Sprintf(" (line %d)", f.Line)
		}
		fmt.Fprintf(&b, "  %-6s %s  %s: %s\n", strings.ToUpper(f.Severity.String()), f.RuleID, field, printable(f.Message))
		if f.Excerpt != "" {
			fmt.Fprintf(&b, "         > %s\n", printable(f.Excerpt))
		}
	}
	shown := len(findings) - suppressed
	if shown > 0 {
		b.WriteString("\n")
	}
	counts := map[scan.Severity]int{}
	for _, f := range findings {
		if !f.Suppressed {
			counts[f.Severity]++
		}
	}
	where := fmt.Sprintf("%d file(s)", sum.Files)
	if sum.Servers > 0 {
		where = fmt.Sprintf("%d server(s)", sum.Servers)
	}
	what := fmt.Sprintf("%d tool(s)", sum.Tools)
	if sum.Prompts > 0 {
		what += fmt.Sprintf(" and %d prompt(s)", sum.Prompts)
	}
	fmt.Fprintf(&b, "Scanned %s in %s: %d finding(s) (%d high, %d medium, %d low)",
		what, where, shown, counts[scan.High], counts[scan.Medium], counts[scan.Low])
	if suppressed > 0 {
		fmt.Fprintf(&b, ", %d suppressed", suppressed)
	}
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// subject names what a finding is about: a tool, a prompt, or the
// instructions of the server itself.
func subject(f scan.Finding) string {
	if isInstructions(f) {
		return "server instructions"
	}
	if f.Kind == manifest.KindPrompt {
		return "prompt " + strconv.Quote(f.Tool)
	}
	return "tool " + strconv.Quote(f.Tool)
}

// isInstructions checks the field as well as the name, since a server can
// call a real tool anything it likes.
func isInstructions(f scan.Finding) bool {
	return f.Kind == "" && f.Tool == manifest.InstructionsName && f.Field == "instructions"
}

// printable escapes control and format characters so that text taken from a
// scanned file cannot drive the terminal: an ANSI sequence in a tool
// description could otherwise clear the screen or rewrite earlier findings,
// and bidi controls could reorder what the reader sees.
func printable(s string) string {
	if strings.IndexFunc(s, needsEscape) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case !needsEscape(r):
			b.WriteRune(r)
		case r <= 0xFF:
			fmt.Fprintf(&b, "\\x%02x", r)
		case r <= 0xFFFF:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			fmt.Fprintf(&b, "\\U%08x", r)
		}
	}
	return b.String()
}

func needsEscape(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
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
