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
	// skip, when set, discards individual matches so a later match in
	// the same field can be reported instead.
	skip func(match string) bool
	// url marks the pattern that matches bare URLs, the one an allowlist
	// applies to.
	url bool
	// toolOnly marks wording that is suspicious in a tool definition but
	// ordinary in server instructions, which exist to address the model.
	toolOnly bool
}

func p(expr string, sev Severity, msg string) pattern {
	return pattern{re: regexp.MustCompile(`(?i)` + expr), severity: sev, message: msg}
}

// onTools limits a pattern to tool definitions; see pattern.toolOnly.
func onTools(pat pattern) pattern {
	pat.toolOnly = true
	return pat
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
				if pat.toolOnly && t.IsInstructions() {
					continue
				}
				loc := pat.find(text)
				if loc == nil {
					continue
				}
				out = append(out, Finding{
					RuleID: r.id, Severity: pat.severity,
					Kind: t.Kind, Tool: t.Name, Field: f.Path, Source: t.Source, Line: t.Line(f.Path),
					Message: pat.message,
					Excerpt: excerpt(text, loc[0], 80),
				})
			}
		}
	}
	return out
}

// find returns the location of the first match that skip does not discard.
func (pat pattern) find(text string) []int {
	if pat.skip == nil {
		return pat.re.FindStringIndex(text)
	}
	for _, loc := range pat.re.FindAllStringIndex(text, -1) {
		if !pat.skip(text[loc[0]:loc[1]]) {
			return loc
		}
	}
	return nil
}
