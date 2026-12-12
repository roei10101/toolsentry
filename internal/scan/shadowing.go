package scan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// Shadowing flags tools that try to influence other tools: duplicate names
// across servers (the client may pick the wrong one) and descriptions that
// name another tool, which is how a malicious server rewrites the behaviour
// of a trusted one without ever being called.
type Shadowing struct{}

// ID returns the stable rule identifier.
func (Shadowing) ID() string { return "TS005" }

// Name returns the short rule name used in reports and -disable.
func (Shadowing) Name() string { return "tool-shadowing" }

// Description summarizes what the rule looks for.
func (Shadowing) Description() string {
	return "Duplicate tool names and descriptions that reference other tools"
}

// Check implements Rule.
func (r Shadowing) Check(tools []manifest.Tool) []Finding {
	var out []Finding

	bySource := map[string][]string{}
	for _, t := range tools {
		key := strings.ToLower(t.Name)
		bySource[key] = append(bySource[key], t.Source)
	}
	reported := map[string]bool{}
	for _, t := range tools {
		key := strings.ToLower(t.Name)
		if len(bySource[key]) < 2 || reported[key] {
			continue
		}
		reported[key] = true
		out = append(out, Finding{
			RuleID: r.ID(), Severity: High,
			Tool: t.Name, Field: "name", Source: t.Source,
			Message: fmt.Sprintf("tool name is defined %d times (%s)", len(bySource[key]), strings.Join(bySource[key], ", ")),
		})
	}

	for _, t := range tools {
		for _, other := range tools {
			if other.Name == t.Name || len(other.Name) < 4 {
				continue
			}
			re := regexp.MustCompile(`(?i)(^|[^\w])` + regexp.QuoteMeta(other.Name) + `([^\w]|$)`)
			for _, f := range t.Fields() {
				if f.Path == "name" {
					continue
				}
				loc := re.FindStringIndex(f.Value)
				if loc == nil {
					continue
				}
				out = append(out, Finding{
					RuleID: r.ID(), Severity: Medium,
					Tool: t.Name, Field: f.Path, Source: t.Source,
					Message: fmt.Sprintf("references another tool %q", other.Name),
					Excerpt: excerpt(f.Value, loc[0], 80),
				})
				break
			}
		}
	}
	return out
}
