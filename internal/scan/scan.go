// Package scan runs detection rules over MCP tool definitions.
package scan

import (
	"fmt"
	"sort"
	"strings"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// Severity ranks how likely a finding is to be a real attack.
type Severity int

// Severity levels, from hygiene issues to likely attacks.
const (
	Low Severity = iota + 1
	Medium
	High
)

// String returns the lowercase name used in reports and flags.
func (s Severity) String() string {
	switch s {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// ParseSeverity converts "low", "medium" or "high" to a Severity.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return Low, nil
	case "medium", "med":
		return Medium, nil
	case "high":
		return High, nil
	}
	return 0, fmt.Errorf("unknown severity %q (want low, medium or high)", s)
}

// Finding is one suspicious pattern in one tool.
type Finding struct {
	RuleID   string   `json:"rule"`
	Severity Severity `json:"-"`
	// Kind is empty for a finding in a tool or in server instructions, and
	// "prompt" when Tool is the name of a prompt.
	Kind   manifest.Kind `json:"kind,omitempty"`
	Tool   string        `json:"tool"`
	Field  string        `json:"field"`
	Source string        `json:"source"`
	// Line is where Field is in Source, counted from 1. It is 0 when the
	// tool did not come from a file.
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
	Excerpt string `json:"excerpt,omitempty"`
	// Suppressed marks a finding that a config file waived. It stays in
	// machine-readable output so the waiver is auditable, but it is not
	// shown in text reports and does not fail the run.
	Suppressed bool `json:"suppressed,omitempty"`
	// Justification is the reason recorded with the suppression, if any.
	Justification string `json:"justification,omitempty"`
}

// Rule is a single detection.
type Rule interface {
	ID() string
	Name() string
	Description() string
	Check(tools []manifest.Tool) []Finding
}

// Run applies every rule to tools and returns the findings at or above floor,
// grouped by source and tool, highest severity first within each tool.
func Run(tools []manifest.Tool, rules []Rule, floor Severity) []Finding {
	return RunWith(tools, rules, floor, nil)
}

// RunWith is Run with a hook that may change each finding, for example to
// override its severity or mark it suppressed, before the floor is applied.
// A nil adjust leaves findings unchanged.
func RunWith(tools []manifest.Tool, rules []Rule, floor Severity, adjust func(*Finding)) []Finding {
	var out []Finding
	for _, r := range rules {
		for _, f := range r.Check(tools) {
			if adjust != nil {
				adjust(&f)
			}
			if f.Severity >= floor {
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		return a.RuleID < b.RuleID
	})
	return out
}

// excerpt returns up to width runes of s around byte offset at, on one line.
func excerpt(s string, at, width int) string {
	if at < 0 || at > len(s) {
		at = 0
	}
	runes := []rune(s)
	pos := len([]rune(s[:at]))
	start := pos - width/2
	if start < 0 {
		start = 0
	}
	end := start + width
	if end > len(runes) {
		end = len(runes)
		if end-width > 0 {
			start = end - width
		} else {
			start = 0
		}
	}
	out := strings.Join(strings.Fields(string(runes[start:end])), " ")
	if start > 0 {
		out = "…" + out
	}
	if end < len(runes) {
		out += "…"
	}
	return out
}
