package scan

import (
	"fmt"
	"regexp"
	"unicode/utf8"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// MaxDescriptionRunes is the description length above which TS006 reports a
// finding. Long descriptions are not malicious on their own, but they are
// where poisoning payloads hide because nobody reads them in full.
const MaxDescriptionRunes = 1500

var (
	padSpaces   = regexp.MustCompile(`[ \t]{40,}`)
	padNewlines = regexp.MustCompile(`(\r?\n[ \t]*){8,}`)
)

// Obfuscation flags text shaped to stay out of sight in a client UI: long
// runs of whitespace that push content past the visible area, encoded text,
// and descriptions far longer than a tool needs.
type Obfuscation struct{}

// ID returns the stable rule identifier.
func (Obfuscation) ID() string { return "TS006" }

// Name returns the short rule name used in reports and -disable.
func (Obfuscation) Name() string { return "obfuscated-text" }

// Description summarizes what the rule looks for.
func (Obfuscation) Description() string {
	return "Whitespace padding, encoded text and oversized descriptions that hide content"
}

// Check implements Rule.
func (r Obfuscation) Check(tools []manifest.Tool) []Finding {
	var out []Finding
	for _, t := range tools {
		for _, f := range t.Fields() {
			for _, re := range []*regexp.Regexp{padSpaces, padNewlines} {
				loc := re.FindStringIndex(f.Value)
				if loc == nil || loc[1] >= len(f.Value) {
					continue // trailing padding hides nothing
				}
				out = append(out, Finding{
					RuleID: r.ID(), Severity: Medium,
					Kind: t.Kind, Tool: t.Name, Field: f.Path, Source: t.Source, Line: t.Line(f.Path),
					Message: "uses whitespace padding to push text out of view",
					Excerpt: excerpt(f.Value, loc[1], 80),
				})
				break
			}
			if decoded, sev, ok := findEncoded(stripHidden(f.Value)); ok {
				out = append(out, Finding{
					RuleID: r.ID(), Severity: sev,
					Kind: t.Kind, Tool: t.Name, Field: f.Path, Source: t.Source, Line: t.Line(f.Path),
					Message: "contains encoded text, shown here decoded",
					Excerpt: excerpt(decoded, 0, 80),
				})
			}
		}
		if n := utf8.RuneCountInString(t.Description); n > MaxDescriptionRunes {
			out = append(out, Finding{
				RuleID: r.ID(), Severity: Low,
				Kind: t.Kind, Tool: t.Name, Field: "description", Source: t.Source, Line: t.Line("description"),
				Message: fmt.Sprintf("description is %d characters long (limit %d)", n, MaxDescriptionRunes),
			})
		}
	}
	return out
}
