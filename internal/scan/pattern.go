package scan

import (
	"regexp"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// pattern is one regular expression with the severity and message to
// report when it matches.
type pattern struct {
	re       *regexp.Regexp
	severity Severity
	message  string
}

func p(expr string, sev Severity, msg string) pattern {
	return pattern{re: regexp.MustCompile(`(?i)` + expr), severity: sev, message: msg}
}

// patternRule reports the first match of each pattern in each field.
type patternRule struct {
	id, name, desc string
	patterns       []pattern
}

func (r patternRule) ID() string          { return r.id }
func (r patternRule) Name() string        { return r.name }
func (r patternRule) Description() string { return r.desc }

func (r patternRule) Check(tools []manifest.Tool) []Finding {
	var out []Finding
	for _, t := range tools {
		for _, f := range t.Fields() {
			text := stripHidden(f.Value)
			for _, pat := range r.patterns {
				loc := pat.re.FindStringIndex(text)
				if loc == nil {
					continue
				}
				out = append(out, Finding{
					RuleID: r.id, Severity: pat.severity,
					Tool: t.Name, Field: f.Path, Source: t.Source,
					Message: pat.message,
					Excerpt: excerpt(text, loc[0], 80),
				})
			}
		}
	}
	return out
}
