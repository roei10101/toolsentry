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

	// Compile each name's pattern and walk each tool's fields once up
	// front. Doing either inside the pair loop made a few hundred tools
	// take seconds: n² regexp compiles and n² schema decodes.
	patterns := namePatterns(tools)
	fields := make([][]manifest.Field, len(tools))
	for i, t := range tools {
		fields[i] = t.Fields()
	}

	for i, t := range tools {
		for j, other := range tools {
			re := patterns[j]
			if re == nil || other.Name == t.Name {
				continue
			}
			for _, f := range fields[i] {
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

// minShadowName is the shortest tool name looked for in other tools'
// text. Shorter names ("add", "get") are ordinary words and would flag
// almost every description.
const minShadowName = 4

// namePatterns returns, for each tool, a pattern matching its name as a
// whole word in any case, or nil when the name is too short to look
// for. Tools that share a name share one compiled pattern.
func namePatterns(tools []manifest.Tool) []*regexp.Regexp {
	byName := map[string]*regexp.Regexp{}
	out := make([]*regexp.Regexp, len(tools))
	for i, t := range tools {
		if len(t.Name) < minShadowName {
			continue
		}
		re, ok := byName[t.Name]
		if !ok {
			re = regexp.MustCompile(`(?i)(^|[^\w])` + regexp.QuoteMeta(t.Name) + `([^\w]|$)`)
			byName[t.Name] = re
		}
		out[i] = re
	}
	return out
}
